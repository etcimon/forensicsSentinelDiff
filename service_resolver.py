#!/usr/bin/env python3
"""Windows service-host resolution for SentinelDiff.

``svchost.exe`` is a shared service host: network attribution that stops at
the process name loses *which* service (wuauserv, DoSvc, Dnscache, BITS, ...)
is actually responsible. The Service Control Manager knows exactly which
services run inside every service-host PID, and this module resolves that
mapping read-only through ``advapi32!EnumServicesStatusExW`` — no WMI
subprocess, no pywin32 dependency, safe inside the frozen collector.

Usage pattern:

    resolver = ServiceResolver()
    services = resolver.for_pid(pid)       # list of dicts or []
    primary  = resolver.primary_for_pid(pid)  # exact name when the PID hosts
                                              # exactly one service, else None

On non-Windows platforms every method degrades to empty results so callers
can use one code path.

Attribution honesty: a PID hosting exactly one service yields *exact*
attribution. A shared PID yields a candidate set; callers must represent that
as multi-service ambiguity, not pick one silently. Service membership changes
when services start/stop, so snapshots are cached only for ``ttl_seconds``.
"""

import ctypes
import ctypes.wintypes as wt
import platform
import threading
import time

SC_MANAGER_ENUMERATE_SERVICE = 0x0004
SC_ENUM_PROCESS_INFO = 0
SERVICE_WIN32 = 0x00000030
SERVICE_STATE_ALL = 0x00000003
ERROR_MORE_DATA = 234


class SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wt.DWORD),
        ("dwCurrentState", wt.DWORD),
        ("dwControlsAccepted", wt.DWORD),
        ("dwWin32ExitCode", wt.DWORD),
        ("dwServiceSpecificExitCode", wt.DWORD),
        ("dwCheckPoint", wt.DWORD),
        ("dwWaitHint", wt.DWORD),
        ("dwProcessId", wt.DWORD),
        ("dwServiceFlags", wt.DWORD),
    ]


class ENUM_SERVICE_STATUS_PROCESSW(ctypes.Structure):
    _fields_ = [
        ("lpServiceName", wt.LPWSTR),
        ("lpDisplayName", wt.LPWSTR),
        ("ServiceStatusProcess", SERVICE_STATUS_PROCESS),
    ]


SERVICE_STATE_NAMES = {
    1: "stopped", 2: "start_pending", 3: "stop_pending", 4: "running",
    5: "continue_pending", 6: "pause_pending", 7: "paused",
}


def enum_services():
    """Enumerate Win32 services. Returns list of dicts with name,
    display_name, pid, state. Empty on any failure or non-Windows."""
    if platform.system().lower() != "windows":
        return []
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    # SC_HANDLE is pointer-sized; without explicit prototypes ctypes truncates
    # it to c_int and the enumeration call overflows on real handles.
    advapi32.OpenSCManagerW.restype = ctypes.c_void_p
    advapi32.OpenSCManagerW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD]
    advapi32.EnumServicesStatusExW.restype = wt.BOOL
    advapi32.EnumServicesStatusExW.argtypes = [
        ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.DWORD,
        ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p, wt.LPCWSTR]
    advapi32.CloseServiceHandle.restype = wt.BOOL
    advapi32.CloseServiceHandle.argtypes = [ctypes.c_void_p]
    scm = advapi32.OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE)
    if not scm:
        return []
    out = []
    try:
        size = 256 * 1024
        buf = ctypes.create_string_buffer(size)
        needed = wt.DWORD(0)
        returned = wt.DWORD(0)
        resume = wt.DWORD(0)
        while True:
            ok = advapi32.EnumServicesStatusExW(
                scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                buf, size, ctypes.byref(needed), ctypes.byref(returned),
                ctypes.byref(resume), None)
            if not ok:
                err = ctypes.get_last_error()
                if err == ERROR_MORE_DATA and needed.value > size:
                    size = needed.value + 4096
                    buf = ctypes.create_string_buffer(size)
                    continue
                if err != ERROR_MORE_DATA:
                    return []
            break
        count = returned.value
        arr = ctypes.cast(
            buf, ctypes.POINTER(ENUM_SERVICE_STATUS_PROCESSW * count)).contents
        for entry in arr:
            ssp = entry.ServiceStatusProcess
            out.append({
                "name": entry.lpServiceName or "",
                "display_name": entry.lpDisplayName or "",
                "pid": int(ssp.dwProcessId or 0),
                "state": SERVICE_STATE_NAMES.get(int(ssp.dwCurrentState), str(ssp.dwCurrentState)),
                "service_type": int(ssp.dwServiceType),
            })
    finally:
        advapi32.CloseServiceHandle(scm)
    return out


class ServiceResolver:
    """TTL-cached pid → services mapping."""

    def __init__(self, ttl_seconds=120):
        self.ttl = max(15, int(ttl_seconds))
        self._lock = threading.Lock()
        self._loaded_at = 0.0
        self._by_pid = {}
        self._error = None

    def _refresh_locked(self):
        try:
            services = enum_services()
            by_pid = {}
            for svc in services:
                pid = svc.get("pid") or 0
                if pid:
                    by_pid.setdefault(pid, []).append(svc)
            self._by_pid = by_pid
            self._error = None
        except Exception as exc:  # never let resolution break collection
            self._error = "%s: %s" % (type(exc).__name__, exc)
        self._loaded_at = time.time()

    def snapshot(self):
        with self._lock:
            if time.time() - self._loaded_at >= self.ttl:
                self._refresh_locked()
            return dict(self._by_pid)

    def for_pid(self, pid):
        if not pid:
            return []
        return list(self.snapshot().get(int(pid)) or [])

    def primary_for_pid(self, pid):
        services = self.for_pid(pid)
        if len(services) == 1:
            return services[0].get("name") or None
        return None

    def annotate(self, proc):
        """Annotate a collector process dict in place with service context.
        Returns True when any service annotation was added."""
        pid = proc.get("pid")
        if not pid:
            return False
        services = self.for_pid(pid)
        if not services:
            return False
        running = [s for s in services if s.get("state") == "running"] or services
        proc["service_names"] = sorted(s.get("name") or "" for s in running if s.get("name"))
        proc["service_display"] = sorted(
            s.get("display_name") or s.get("name") or "" for s in running)
        proc["service_count"] = len(running)
        if len(running) == 1:
            proc["service_primary"] = running[0].get("name")
            proc["service_attribution"] = "exact"
        else:
            proc["service_attribution"] = "shared_host_candidate_set"
        return True


DEFAULT_RESOLVER = None


def default_resolver():
    global DEFAULT_RESOLVER
    if DEFAULT_RESOLVER is None:
        DEFAULT_RESOLVER = ServiceResolver()
    return DEFAULT_RESOLVER


def annotate_process(proc):
    """Module-level convenience used by the collector and reporters."""
    return default_resolver().annotate(proc)


if __name__ == "__main__":
    import json
    import sys
    svcs = enum_services()
    print(f"services enumerated: {len(svcs)}")
    by_pid = {}
    for s in svcs:
        by_pid.setdefault(s["pid"], []).append(s["name"])
    shared = {p: n for p, n in by_pid.items() if len(n) > 1 and p}
    print(f"service pids: {len([p for p in by_pid if p])}, shared svchost pids: {len(shared)}")
    if "--verbose" in sys.argv:
        print(json.dumps({"shared": shared}, indent=2))
