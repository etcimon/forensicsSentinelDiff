#!/usr/bin/env python3
"""Linux eBPF/bpftrace producer for SentinelDiff.

bpftrace supplies low-latency syscall events; this bridge enriches them from
/proc immediately and appends normalized JSON to SentinelDiff's spool. It is a
small userspace bridge only — the kernel event source is the eBPF tracepoint.
"""
import datetime as dt
import hashlib
import ipaddress
import json
import os
import select
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

VERSION = '0.1.0'
STOP = False


def utcnow():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='milliseconds')


def handle_stop(signum, frame):
    global STOP
    STOP = True


def sha256_file(path, limit=32 * 1024 * 1024):
    try:
        if os.path.getsize(path) > limit:
            return ''
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            for block in iter(lambda: f.read(1024 * 1024), b''):
                h.update(block)
        return h.hexdigest()
    except Exception:
        return ''


def proc_enrich(pid, comm):
    out = {'pid': pid, 'name': comm}
    try:
        exe = os.readlink(f'/proc/{pid}/exe')
        out['exe'] = exe
        out['exe_sha256'] = sha256_file(exe)
    except Exception:
        pass
    try:
        raw = open(f'/proc/{pid}/cmdline', 'rb').read().split(b'\0')
        out['cmdline'] = [x.decode('utf-8', 'replace') for x in raw if x]
    except Exception:
        pass
    try:
        stat = open(f'/proc/{pid}/stat').read().split()
        out['ppid'] = int(stat[3])
    except Exception:
        pass
    return out


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else '/opt/anomaly-detection/sentineldiff')
    script = Path(sys.argv[2] if len(sys.argv) > 2 else root / 'packaging' / 'sentineldiff-ebpf.bt')
    spool = root / 'spool'
    spool.mkdir(parents=True, exist_ok=True)
    errpath = root / 'logs' / 'linux-ebpf-bridge.log'
    errpath.parent.mkdir(parents=True, exist_ok=True)
    signal.signal(signal.SIGTERM, handle_stop)
    signal.signal(signal.SIGINT, handle_stop)
    err = errpath.open('a', encoding='utf-8', buffering=1)
    out = None
    outday = ''

    def output():
        nonlocal out, outday
        day = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d')
        if out is None or day != outday:
            if out is not None:
                out.close()
            out = (spool / ('linux-ebpf-' + day + '.jsonl')).open('a', encoding='utf-8', buffering=1)
            outday = day
        return out

    def emit(obj):
        obj.setdefault('ts', utcnow())
        obj.setdefault('source', 'linux-ebpf')
        obj.setdefault('version', VERSION)
        output().write(json.dumps(obj, separators=(',', ':'), ensure_ascii=True) + '\n')

    emit({'event_type': 'heartbeat', 'message': 'bridge starting'})
    bpftrace = shutil.which('bpftrace') or 'bpftrace'
    stdbuf = shutil.which('stdbuf')
    cmd = ([stdbuf, '-oL', bpftrace] if stdbuf else [bpftrace]) + [str(script)]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    last_hb = time.time()
    seq = 0
    fdmap = {}
    traffic = {}

    def remember_fd(pid, fd, proto, ip, port, procinfo):
        if len(fdmap) > 20000 and (pid, fd) not in fdmap:
            fdmap.clear()
        fdmap[(pid, fd)] = {'protocol': proto, 'ip': ip, 'port': port, 'process': procinfo}

    def note_bytes(pid, fd, direction, size):
        meta = fdmap.get((pid, fd))
        if not meta or size <= 0:
            return
        key = (pid, meta['protocol'], meta['ip'], int(meta['port']))
        item = traffic.setdefault(key, {
            'pid': pid, 'protocol': meta['protocol'], 'ip': meta['ip'], 'port': int(meta['port']),
            'process': meta.get('process') or {'pid': pid}, 'bytes_up': 0, 'bytes_down': 0, 'dirty': False,
        })
        if direction == 'up':
            item['bytes_up'] += size
        else:
            item['bytes_down'] += size
        item['dirty'] = True

    def flush_traffic():
        for key, item in list(traffic.items()):
            if not item.get('dirty'):
                continue
            pid, proto, ip, port = key
            event = {
                'event_type': 'traffic_update',
                'backend_event_id': f'ebpf-traffic-{int(time.time())}-{pid}-{port}',
                'pid': pid,
                'process': item.get('process') or {'pid': pid},
                'socket': {
                    'protocol': proto,
                    'destination_ip': ip,
                    'destination_port': port,
                },
                'transfer': {
                    'measured': True,
                    'bytes_up': int(item.get('bytes_up') or 0),
                    'bytes_down': int(item.get('bytes_down') or 0),
                    'measurement_source': 'linux_ebpf_syscall_bytes',
                    'measurement_scope': 'userspace_payload_bytes_observed_since_backend_start',
                    'cumulative': True,
                    'complete': False,
                    'includes_headers': False,
                },
                'kernel_mechanism': 'bpftrace syscall byte accounting',
            }
            emit(event)
            item['dirty'] = False

    try:
        while not STOP and proc.poll() is None:
            if time.time() - last_hb >= 10:
                flush_traffic()
                emit({'event_type': 'heartbeat', 'bpftrace_pid': proc.pid, 'traffic_flows': len(traffic)})
                last_hb = time.time()
            ready, _, _ = select.select([proc.stdout], [], [], 1.0)
            if not ready:
                continue
            line = proc.stdout.readline()
            if not line:
                time.sleep(0.1)
                continue
            line = line.strip()
            if not (line.startswith('SD|') or line.startswith('SD6|') or line.startswith('SB|') or line.startswith('SR|')):
                if line and not line.startswith('Attaching'):
                    err.write(utcnow() + ' ' + line + '\n')
                continue
            parts = line.split('|')
            if parts[0] == 'SR':
                if len(parts) != 5:
                    continue
                try:
                    rpid, rproto, rfam = int(parts[1]), int(parts[3]), int(parts[4])
                except ValueError:
                    continue
                seq += 1
                rcomm = parts[2]
                rprocinfo = proc_enrich(rpid, rcomm)
                emit({
                    'event_type': 'raw_socket_create',
                    'backend_event_id': f'ebpf-{int(time.time())}-{seq}',
                    'pid': rpid,
                    'operation': 'socket_create',
                    'process': rprocinfo,
                    'socket': {
                        'protocol': 'raw',
                        'ip_protocol': rproto,
                        'address_family': 'inet6' if rfam == 10 else 'inet',
                        'source_ip': '', 'source_port': 0,
                        'destination_ip': '', 'destination_port': 0,
                    },
                    'kernel_mechanism': 'bpftrace sys_enter_socket tracepoint',
                })
                continue
            if parts[0] == 'SB':
                if len(parts) != 5:
                    continue
                try:
                    note_bytes(int(parts[2]), int(parts[3]), parts[1], int(parts[4]))
                except Exception:
                    pass
                continue
            if len(parts) != 7:
                continue
            marker, op, pid_s, comm, ip, port_s, fd_s = parts
            if marker == 'SD6':
                try:
                    ip = str(ipaddress.IPv6Address(bytes(int(x, 16) for x in ip.split(':'))))
                except Exception:
                    continue
            try:
                pid, port, fd = int(pid_s), int(port_s), int(fd_s)
            except ValueError:
                continue
            seq += 1
            proto = 'udp' if op == 'sendto' else 'tcp'
            procinfo = proc_enrich(pid, comm)
            remember_fd(pid, fd, proto, ip, port, procinfo)
            event = {
                'event_type': 'network_connect',
                'backend_event_id': f'ebpf-{int(time.time())}-{seq}',
                'pid': pid,
                'operation': op,
                'fd': fd,
                'process': procinfo,
                'socket': {
                    'protocol': proto,
                    'source_ip': '', 'source_port': 0,
                    'destination_ip': ip, 'destination_port': port,
                },
                'kernel_mechanism': 'bpftrace syscall tracepoint',
            }
            emit(event)
    finally:
        try:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        flush_traffic()
        emit({'event_type': 'heartbeat', 'message': 'bridge stopping', 'traffic_flows': len(traffic)})
        if out is not None:
            out.close()
        err.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
