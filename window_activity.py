#!/usr/bin/env python3
"""Best-effort foreground/background window activity attribution.

Windows uses User32 window ownership. Titles are deliberately not collected because
they often contain sensitive document/page names. Linux currently reports unsupported;
headless/server processes are already effectively background activity.
"""
import ctypes
import platform
from ctypes import wintypes

try:
    import psutil
except Exception:
    psutil = None


def _process_identity(pid):
    if not psutil:
        return {'pid': pid}
    try:
        p = psutil.Process(pid)
        return {'pid': pid, 'name': p.name(), 'exe': p.exe()}
    except Exception:
        return {'pid': pid}


def snapshot_windows():
    if platform.system().lower() != 'windows':
        return {'supported': False, 'method': 'unsupported_platform', 'windows': {}, 'foreground_pid': 0}
    try:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        enumproc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        user32.EnumWindows.argtypes = [enumproc, wintypes.LPARAM]
        user32.EnumWindows.restype = wintypes.BOOL
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.IsWindowVisible.restype = wintypes.BOOL
        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD
        user32.GetForegroundWindow.argtypes = []
        user32.GetForegroundWindow.restype = wintypes.HWND
        kernel32.GetCurrentProcessId.argtypes = []
        kernel32.GetCurrentProcessId.restype = wintypes.DWORD

        foreground_hwnd = user32.GetForegroundWindow()
        foreground_pid = 0
        if foreground_hwnd:
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(foreground_hwnd, ctypes.byref(pid))
            foreground_pid = int(pid.value or 0)
        counts = {}

        def cb(hwnd, lparam):
            if not user32.IsWindowVisible(hwnd):
                return True
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value:
                counts[int(pid.value)] = counts.get(int(pid.value), 0) + 1
            return True

        user32.EnumWindows(enumproc(cb), 0)
        rows = {}
        all_pids = set(counts)
        if foreground_pid:
            all_pids.add(foreground_pid)
        for pid in sorted(all_pids):
            row = _process_identity(pid)
            row['visible_window_count'] = counts.get(pid, 0)
            row['foreground'] = pid == foreground_pid
            rows[str(pid)] = row
        return {'supported': True, 'method': 'windows_user32_visible_top_level', 'foreground_pid': foreground_pid,
                'foreground_hwnd_present': bool(foreground_hwnd), 'windows': rows}
    except Exception as e:
        return {'supported': False, 'method': 'windows_user32_visible_top_level', 'error': type(e).__name__ + ':' + str(e),
                'windows': {}, 'foreground_pid': 0}


def _norm(value):
    return str(value or '').replace('/', '\\').lower()


def activity_for_process(snapshot, pid, name=None, exe=None):
    pid = int(pid or 0)
    if not snapshot or not snapshot.get('supported'):
        return {'state': 'unsupported', 'method': (snapshot or {}).get('method') or 'unavailable',
                'supported': False, 'backgrounded': None}
    rows = snapshot.get('windows') or {}
    exact = rows.get(str(pid)) or {}
    proc_key = _norm(exe) or _norm(name)
    same_visible = []
    same_foreground = []
    foreground_rows = []
    for row in rows.values():
        row_key = _norm(row.get('exe')) or _norm(row.get('name'))
        if row.get('foreground'):
            foreground_rows.append(row)
        if proc_key and row_key == proc_key:
            if int(row.get('visible_window_count') or 0):
                same_visible.append(row)
            if row.get('foreground'):
                same_foreground.append(row)
    exact_foreground = bool(exact.get('foreground'))
    app_foreground = exact_foreground or bool(same_foreground)
    app_visible = bool(same_visible) or exact_foreground
    foreground_identity = None
    if foreground_rows:
        fr = foreground_rows[0]
        foreground_identity = {'pid': fr.get('pid'), 'name': fr.get('name'), 'exe': fr.get('exe')}
    if exact_foreground:
        state = 'active_foreground'
    elif same_foreground:
        state = 'application_foreground'
    elif app_visible:
        state = 'backgrounded_window'
    elif proc_key:
        state = 'no_visible_window'
    else:
        state = 'unattributed'
    return {
        'supported': True,
        'method': snapshot.get('method'),
        'state': state,
        'pid': pid,
        'window_active': exact_foreground,
        'application_active': app_foreground,
        'backgrounded': not app_foreground,
        'application_visible': app_visible,
        'visible_window_count': int(exact.get('visible_window_count') or 0),
        'same_application_window_processes': len(same_visible),
        'foreground_identity': foreground_identity,
        'privacy': 'window_titles_not_collected',
    }
