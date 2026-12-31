#!/usr/bin/env python3
"""Portable best-effort process privilege and service-sandbox attribution."""
import ctypes
import os
import platform
from pathlib import Path

try:
    import grp
    import pwd
except Exception:
    grp = None
    pwd = None

SERVICE_ROLES = {
    'webserver': {'nginx', 'www-data', 'apache', 'apache2', 'httpd', 'php-fpm', 'php-cgi', 'iis apppool', 'iis_iusrs', 'caddy', 'lighttpd', 'haproxy', 'traefik'},
    'database_server': {'postgres', 'postgresql', 'mysql', 'mariadb', 'mongodb', 'redis', 'valkey', 'couchdb', 'influxdb', 'elasticsearch', 'sqlserver'},
    'mail_server': {'postfix', 'dovecot', 'exim', 'mail', 'opendkim', 'rspamd'},
    'dns_server': {'named', 'bind', 'unbound', 'dnsmasq', 'adguardhome', 'knot', 'powerdns', 'pdns', 'systemd-resolve', 'systemd-resolved'},
    'remote_admin': {'sshd', 'sshguard'},
    'monitoring_or_management': {'snmpd', 'zabbix', 'prometheus', 'node_exporter', 'telegraf', 'sentineldiff'},
    'application_server': {'pm2', 'node', 'nodejs', 'bun', 'deno', 'next-server', 'vite', 'uvicorn', 'gunicorn', '/opt/'},
}


def read_proc_status(pid):
    out = {}
    try:
        for line in Path('/proc/%s/status' % int(pid)).read_text(errors='replace').splitlines():
            if ':' in line:
                k, v = line.split(':', 1)
                out[k.strip()] = v.strip()
    except Exception:
        pass
    return out


def first_id(value):
    try:
        return int(str(value or '').split()[0])
    except Exception:
        return None


def user_name(uid):
    try:
        return pwd.getpwuid(uid).pw_name if pwd and uid is not None else ''
    except Exception:
        return ''


def group_name(gid):
    try:
        return grp.getgrgid(gid).gr_name if grp and gid is not None else ''
    except Exception:
        return ''


def service_role(*values):
    text = ' '.join(str(x or '').lower() for x in values)
    for role, needles in SERVICE_ROLES.items():
        if any(n in text for n in needles):
            return role
    return ''


def linux_privilege(pid, username=None, proc_name=None, exe=None):
    st = read_proc_status(pid)
    uid = first_id(st.get('Uid'))
    gid = first_id(st.get('Gid'))
    groups = []
    for raw in str(st.get('Groups') or '').split():
        try:
            gid2 = int(raw)
            groups.append({'gid': gid2, 'name': group_name(gid2)})
        except Exception:
            pass
    user = str(username or user_name(uid) or '')
    primary_group = group_name(gid)
    try:
        cmdline = Path('/proc/%s/cmdline' % int(pid)).read_bytes().replace(bytes([0]), b' ').decode(errors='replace')[:2000]
    except Exception:
        cmdline = ''
    role = service_role(user, primary_group, ' '.join(x.get('name') or '' for x in groups), proc_name, exe, cmdline)
    superuser = uid == 0 or user == 'root'
    service_account = bool(role) or (uid is not None and 0 < uid < 1000)
    main_user = uid is not None and uid >= 1000
    if superuser:
        privilege_class = 'superuser_kernel_capable'
        access_scope = 'kernel_or_system_wide_access_possible'
    elif service_account:
        privilege_class = 'sandboxed_service_account'
        access_scope = 'service_scoped_data_access'
    elif main_user:
        privilege_class = 'main_user_context'
        access_scope = 'main_user_file_access'
    else:
        privilege_class = 'unknown_context'
        access_scope = 'unknown'
    return {
        'platform': 'linux', 'pid': pid, 'uid': uid, 'gid': gid, 'username': user,
        'primary_group': primary_group, 'groups': groups[:16], 'service_role': role or None,
        'privilege_class': privilege_class, 'sandboxed': bool(service_account and not superuser),
        'elevated': bool(superuser), 'superuser': bool(superuser), 'main_user': bool(main_user),
        'access_scope': access_scope, 'source': 'proc_status_ids',
    }


def windows_token_elevation(pid):
    # Best effort only. Access denied is evidence-poor and therefore represented as unknown.
    try:
        kernel32 = ctypes.windll.kernel32
        advapi32 = ctypes.windll.advapi32
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        TOKEN_QUERY = 0x0008
        TokenElevation = 20
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return None
        try:
            token = ctypes.c_void_p()
            if not advapi32.OpenProcessToken(handle, TOKEN_QUERY, ctypes.byref(token)):
                return None
            try:
                value = ctypes.c_ulong(0)
                size = ctypes.c_ulong(0)
                ok = advapi32.GetTokenInformation(token, TokenElevation, ctypes.byref(value), ctypes.sizeof(value), ctypes.byref(size))
                return bool(value.value) if ok else None
            finally:
                kernel32.CloseHandle(token)
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return None


def windows_privilege(pid, username=None, proc_name=None, exe=None):
    user = str(username or '')
    low = user.lower()
    name = str(proc_name or '').lower()
    elevated_token = windows_token_elevation(pid)
    system = low.endswith('\\system') or low in ('system', 'nt authority\\system')
    service_identity = any(x in low for x in ('local service', 'network service')) or low.startswith('iis apppool\\')
    role = service_role(user, name, exe)
    if low.startswith('iis apppool\\') and not role:
        role = 'webserver'
    if system:
        privilege_class = 'system_kernel_capable'
        access_scope = 'kernel_or_system_wide_access_possible'
    elif service_identity:
        privilege_class = 'sandboxed_service_account'
        access_scope = 'service_scoped_data_access'
    elif user:
        privilege_class = 'main_user_context'
        access_scope = 'main_user_file_access'
    else:
        privilege_class = 'unknown_context'
        access_scope = 'unknown'
    return {
        'platform': 'windows', 'pid': pid, 'username': user, 'primary_group': None, 'groups': [],
        'service_role': role or None, 'privilege_class': privilege_class,
        'sandboxed': bool(service_identity and not system), 'elevated': bool(system or elevated_token),
        'superuser': bool(system), 'main_user': bool(user and not system and not service_identity),
        'token_elevated': elevated_token, 'access_scope': access_scope,
        'source': 'windows_token_and_username',
    }


def process_privilege(pid, username=None, proc_name=None, exe=None):
    try:
        if platform.system().lower() == 'windows':
            return windows_privilege(pid, username, proc_name, exe)
        return linux_privilege(pid, username, proc_name, exe)
    except Exception as e:
        return {'platform': platform.system().lower(), 'pid': pid, 'privilege_class': 'unknown_context',
                'sandboxed': None, 'elevated': None, 'superuser': None, 'access_scope': 'unknown',
                'error': type(e).__name__ + ':' + str(e)}
