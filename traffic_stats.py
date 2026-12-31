#!/usr/bin/env python3
"""Per-flow traffic byte accounting helpers for SentinelDiff.

The Windows implementation uses IPHLPAPI extended TCP statistics. Those are
TCP payload byte counters, not packet/header counters, and collection must be
enabled for each connection. The collector runs elevated as SYSTEM in the
supported service installation. Linux byte accounting is produced by the eBPF
bridge and ingested through the same traffic_stats SQLite surface.
"""
import hashlib
import ipaddress
import platform
import socket
import time


def traffic_flow_key(row):
    proc = row.get('process') or {}
    ident = proc.get('exe_sha256') or (proc.get('exe') or '').lower() or proc.get('name') or 'unknown'
    transfer = row.get('transfer') or {}
    parts = [
        str(row.get('protocol') or '').lower(),
        str(row.get('local_host') or ''), str(int(row.get('local_port') or 0)),
        str(row.get('remote_host') or ''), str(int(row.get('remote_port') or 0)),
        str(row.get('direction') or ''), str(int(row.get('pid') or proc.get('pid') or 0)),
        str(ident), str(row.get('measurement_source') or transfer.get('measurement_source') or ''),
    ]
    return 'flow|' + hashlib.sha256('\x1f'.join(parts).encode('utf-8', 'replace')).hexdigest()[:32]


def endpoint_scope(host):
    try:
        ip = ipaddress.ip_address(str(host or '').split('%')[0])
        if ip.is_loopback:
            return 'loopback'
        if ip.is_private:
            return 'private'
        if ip.is_link_local:
            return 'link_local'
        if ip.is_multicast:
            return 'multicast'
        if ip.is_unspecified:
            return 'unspecified'
        return 'public'
    except Exception:
        return 'unknown'


def service_category(protocol, port):
    proto = str(protocol or '').lower()
    try:
        port = int(port or 0)
    except Exception:
        port = 0
    if port == 53:
        return 'dns'
    if port == 123:
        return 'ntp'
    if port == 443:
        return 'web_tls' if proto == 'tcp' else 'quic_or_https'
    if port == 80:
        return 'web_plain'
    if port in (22,):
        return 'ssh_management'
    if port in (3389, 5985, 5986):
        return 'remote_management'
    if port in (25, 110, 143, 465, 587, 993, 995):
        return 'mail'
    if 49152 <= port <= 65535:
        return 'ephemeral_or_dynamic'
    return 'other_service'


def process_category(name, exe=''):
    text = (str(name or '') + ' ' + str(exe or '')).lower()
    base = str(name or '').lower()
    if any(x in text for x in ('firefox', 'chrome', 'msedge', 'browser')):
        return 'browser'
    if any(x in text for x in ('telemetry', 'crashhandler', 'crashpad', 'sentry', 'bugsnag')):
        return 'telemetry_or_crash_reporting'
    if any(x in text for x in ('update', 'updater', 'backgrounddownload', 'windowsupdate')):
        return 'updater_or_installer'
    if base in ('bash', 'sh', 'python', 'python.exe', 'python3', 'powershell.exe', 'pwsh.exe', 'cmd.exe', 'curl', 'curl.exe', 'wget', 'wget.exe'):
        return 'script_or_command_tool'
    if base in ('systemd', 'systemd-timesyn', 'sshd', 'svchost.exe', 'system'):
        return 'system_service'
    return 'application_or_unknown'


def traffic_daily_category_key(row):
    proc = row.get('process') or {}
    ident = proc.get('exe_sha256') or row.get('exe_sha256') or (proc.get('exe') or row.get('exe') or '').lower() or proc.get('name') or row.get('process_name') or 'unknown'
    transfer = row.get('transfer') or {}
    parts = [
        str(row.get('protocol') or '').lower(), str(row.get('remote_host') or ''),
        str(int(row.get('remote_port') or 0)), str(row.get('direction') or ''),
        str(ident).lower(), str(row.get('measurement_source') or transfer.get('measurement_source') or ''),
    ]
    return 'trafficcat|' + hashlib.sha256('\x1f'.join(parts).encode('utf-8', 'replace')).hexdigest()[:32]


class WindowsTcpEstats:
    """Best-effort Windows per-TCP-connection byte counters through EStats."""

    STATE = {
        'CLOSED': 1, 'LISTEN': 2, 'SYN_SENT': 3, 'SYN_RECV': 4,
        'ESTABLISHED': 5, 'FIN_WAIT1': 6, 'FIN_WAIT2': 7, 'CLOSE_WAIT': 8,
        'LAST_ACK': 9, 'CLOSING': 10, 'TIME_WAIT': 11, 'DELETE_TCB': 12,
    }

    def __init__(self):
        self.available = False
        self.error = None
        self.enabled = set()
        self.enable_failures = {}
        if platform.system().lower() != 'windows':
            self.error = 'not_windows'
            return
        try:
            import ctypes
            from ctypes import wintypes
            self.ctypes = ctypes
            self.wintypes = wintypes

            class MIB_TCPROW(ctypes.Structure):
                _fields_ = [
                    ('dwState', wintypes.DWORD), ('dwLocalAddr', wintypes.DWORD),
                    ('dwLocalPort', wintypes.DWORD), ('dwRemoteAddr', wintypes.DWORD),
                    ('dwRemotePort', wintypes.DWORD),
                ]

            class MIB_TCP6ROW(ctypes.Structure):
                _fields_ = [
                    ('State', wintypes.DWORD), ('LocalAddr', ctypes.c_ubyte * 16),
                    ('dwLocalScopeId', wintypes.DWORD), ('dwLocalPort', wintypes.DWORD),
                    ('RemoteAddr', ctypes.c_ubyte * 16), ('dwRemoteScopeId', wintypes.DWORD),
                    ('dwRemotePort', wintypes.DWORD),
                ]

            class TCP_ESTATS_DATA_RW_V0(ctypes.Structure):
                _fields_ = [('EnableCollection', ctypes.c_ubyte)]

            class TCP_ESTATS_DATA_ROD_V0(ctypes.Structure):
                _fields_ = [
                    ('DataBytesOut', ctypes.c_uint64), ('DataSegsOut', ctypes.c_uint64),
                    ('DataBytesIn', ctypes.c_uint64), ('DataSegsIn', ctypes.c_uint64),
                    ('SegsOut', ctypes.c_uint64), ('SegsIn', ctypes.c_uint64),
                    ('SoftErrors', wintypes.DWORD), ('SoftErrorReason', wintypes.DWORD),
                    ('SndUna', wintypes.DWORD), ('SndNxt', wintypes.DWORD), ('SndMax', wintypes.DWORD),
                    ('ThruBytesAcked', ctypes.c_uint64), ('RcvNxt', wintypes.DWORD),
                    ('ThruBytesReceived', ctypes.c_uint64),
                ]

            self.MIB_TCPROW = MIB_TCPROW
            self.MIB_TCP6ROW = MIB_TCP6ROW
            self.RW = TCP_ESTATS_DATA_RW_V0
            self.ROD = TCP_ESTATS_DATA_ROD_V0
            self.iphlpapi = ctypes.WinDLL('iphlpapi')
            self.iphlpapi.SetPerTcpConnectionEStats.argtypes = [
                ctypes.POINTER(MIB_TCPROW), ctypes.c_int, ctypes.c_void_p,
                ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
            self.iphlpapi.SetPerTcpConnectionEStats.restype = ctypes.c_ulong
            self.iphlpapi.GetPerTcpConnectionEStats.argtypes = [
                ctypes.POINTER(MIB_TCPROW), ctypes.c_int, ctypes.c_void_p,
                ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
                ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
                ctypes.c_ulong, ctypes.c_ulong]
            self.iphlpapi.GetPerTcpConnectionEStats.restype = ctypes.c_ulong
            self.iphlpapi.SetPerTcp6ConnectionEStats.argtypes = [
                ctypes.POINTER(MIB_TCP6ROW), ctypes.c_int, ctypes.c_void_p,
                ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
            self.iphlpapi.SetPerTcp6ConnectionEStats.restype = ctypes.c_ulong
            self.iphlpapi.GetPerTcp6ConnectionEStats.argtypes = [
                ctypes.POINTER(MIB_TCP6ROW), ctypes.c_int, ctypes.c_void_p,
                ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
                ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
                ctypes.c_ulong, ctypes.c_ulong]
            self.iphlpapi.GetPerTcp6ConnectionEStats.restype = ctypes.c_ulong
            self.available = True
        except Exception as exc:
            self.error = type(exc).__name__ + ':' + str(exc)

    def _row(self, local_host, local_port, remote_host, remote_port, status):
        ct = self.ctypes
        state = self.STATE.get(str(status or '').upper(), 5)
        try:
            ipversion = ipaddress.ip_address(local_host).version
            if ipversion != ipaddress.ip_address(remote_host).version:
                return None, 'mixed_ip_version'
            if ipversion == 4:
                import struct

                def ipv4_dw(value):
                    return struct.unpack('<I', socket.inet_aton(value))[0]

                return self.MIB_TCPROW(
                    state, ipv4_dw(local_host), socket.htons(int(local_port)),
                    ipv4_dw(remote_host), socket.htons(int(remote_port))), 'v4'
            local_bytes = (ct.c_ubyte * 16)(*socket.inet_pton(socket.AF_INET6, str(local_host).split('%')[0]))
            remote_bytes = (ct.c_ubyte * 16)(*socket.inet_pton(socket.AF_INET6, str(remote_host).split('%')[0]))
            return self.MIB_TCP6ROW(
                state, local_bytes, 0, socket.htons(int(local_port)),
                remote_bytes, 0, socket.htons(int(remote_port))), 'v6'
        except Exception as exc:
            return None, 'row_build_failed:' + type(exc).__name__

    def enable(self, local_host, local_port, remote_host, remote_port, status):
        if not self.available:
            return None, self.error or 'estats_unavailable', None
        row, version_or_error = self._row(local_host, local_port, remote_host, remote_port, status)
        if row is None:
            return None, version_or_error, None
        version = version_or_error
        ct = self.ctypes
        rw = self.RW(1)
        key = (str(local_host), int(local_port or 0), str(remote_host), int(remote_port or 0), version)
        if key in self.enabled:
            return row, None, version
        if float(self.enable_failures.get(key) or 0) > time.time():
            return row, 'set_error_backoff', version
        try:
            if version == 'v4':
                rc = self.iphlpapi.SetPerTcpConnectionEStats(ct.byref(row), 1, ct.byref(rw), 0, ct.sizeof(rw), 0)
            else:
                rc = self.iphlpapi.SetPerTcp6ConnectionEStats(ct.byref(row), 1, ct.byref(rw), 0, ct.sizeof(rw), 0)
            if rc == 0:
                self.enabled.add(key)
                self.enable_failures.pop(key, None)
                return row, None, version
            self.enable_failures[key] = time.time() + 10.0
            return row, int(rc), version
        except Exception as exc:
            return row, type(exc).__name__ + ':' + str(exc), version

    def query(self, local_host, local_port, remote_host, remote_port, status):
        if not self.available:
            return {'measured': False, 'error': self.error or 'estats_unavailable'}
        row, set_error, version = self.enable(local_host, local_port, remote_host, remote_port, status)
        if row is None:
            return {'measured': False, 'error': set_error or 'row_build_failed'}
        ct = self.ctypes
        rod = self.ROD()
        rw_read = self.RW()
        try:
            if version == 'v4':
                grc = self.iphlpapi.GetPerTcpConnectionEStats(
                    ct.byref(row), 1, ct.byref(rw_read), 0, ct.sizeof(rw_read),
                    None, 0, 0, ct.byref(rod), 0, ct.sizeof(rod))
            else:
                grc = self.iphlpapi.GetPerTcp6ConnectionEStats(
                    ct.byref(row), 1, ct.byref(rw_read), 0, ct.sizeof(rw_read),
                    None, 0, 0, ct.byref(rod), 0, ct.sizeof(rod))
        except Exception as exc:
            return {'measured': False, 'error': type(exc).__name__ + ':' + str(exc), 'set_error': set_error}
        if grc != 0:
            return {'measured': False, 'error': 'get_estats_error:' + str(int(grc)), 'set_error': set_error}
        if not rw_read.EnableCollection:
            return {'measured': False, 'error': 'estats_collection_not_enabled', 'set_error': set_error}
        out = {
            'measured': True,
            'bytes_up': int(rod.DataBytesOut), 'bytes_down': int(rod.DataBytesIn),
            'total_bytes': int(rod.DataBytesOut) + int(rod.DataBytesIn),
            'segments_up': int(rod.DataSegsOut), 'segments_down': int(rod.DataSegsIn),
            'measurement_source': 'windows_tcp_estats',
            'measurement_scope': 'tcp_payload_bytes_since_collection_enabled',
            'cumulative': True, 'complete': False,
            'includes_headers': False,
        }
        if set_error:
            out['set_error'] = set_error
        return out
