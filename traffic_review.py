#!/usr/bin/env python3
"""Passive high-transfer process review for SentinelDiff.

Groups measured traffic by process and escalates read-only diagnostics as the
process becomes more suspicious. It never blocks traffic or terminates processes.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import sqlite3
import subprocess
from pathlib import Path

UTC = dt.timezone.utc
SCRIPT_NAMES = {'python', 'python3', 'python3.13', 'curl', 'wget', 'bash', 'sh', 'php', 'perl', 'node', 'pip3'}
SERVICE_MAP = {
    'webserver': ('nginx', 'php-fpm', 'php-cgi', 'apache', 'httpd', 'caddy'),
    'database_server': ('valkey', 'redis', 'postgres', 'mysql', 'mariadb', 'mongodb'),
    'mail_server': ('postfix', 'smtpd', 'dovecot', 'imap-login', 'opendkim', 'spamd', 'spamc'),
    'dns_server': ('named', 'unbound', 'dnsmasq', 'adguardhome', 'systemd-resolve'),
    'monitoring_or_management': ('sentineldiff', 'routine_analysis.py'),
    'application_server': ('pm2', 'node', 'nodejs', 'bun', 'deno', 'next-server', 'vite', 'uvicorn', 'gunicorn', '/opt/testharness/', '/opt/'),
}


def sha256(path):
    try:
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b''):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def readlink(path):
    try:
        return os.readlink(path)
    except Exception:
        return None


def run_quiet(argv, timeout=3):
    try:
        r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=timeout)
        return r.stdout.strip()[:4000]
    except Exception:
        return ''



def process_family(name, exe, cmdline, parent_cmdline=''):
    primary = ' '.join(str(x or '').lower() for x in (name, exe, cmdline))
    combined = primary + ' ' + str(parent_cmdline or '').lower()
    if 'routine_analysis.py' in primary:
        return 'sentineldiff_routine_analysis'
    if 'sentineldiff.py' in primary:
        return 'sentineldiff_collector'
    if '/etc/cron.hourly/blacklist' in combined or 'firehol_level' in primary or 'emerging-block-ips' in primary or 'blocklist.de/downloads' in primary:
        return 'cron_security_feed_update'
    if 'pip3' in primary or 'pip install' in primary:
        return 'package_installer'
    if str(cmdline or '').strip() in ('python3 -', 'python -'):
        return 'embedded_or_heredoc_python'
    return 'general_process'

def load_rows(db_path, hours):
    cutoff = (dt.datetime.now(UTC) - dt.timedelta(hours=hours)).isoformat(timespec='seconds')
    db = sqlite3.connect(str(db_path))
    db.row_factory = sqlite3.Row
    rows = [dict(x) for x in db.execute('select * from traffic_stats where last_seen>=? order by last_seen desc', (cutoff,))]
    db.close()
    return rows


def proc_payload(row):
    try:
        j = json.loads(row.get('json') or '{}')
    except Exception:
        j = {}
    return j.get('process') if isinstance(j.get('process'), dict) else {}


def service_role(name, exe, username, cmdline):
    text = ' '.join(str(x or '').lower() for x in (name, exe, username, cmdline))
    for role, needles in SERVICE_MAP.items():
        if any(n in text for n in needles):
            return role
    return 'application_or_unknown'


def live_diagnostics(pid, exe):
    out = {'live': False}
    try:
        pid = int(pid or 0)
    except Exception:
        pid = 0
    if pid <= 0 or not Path('/proc/%d' % pid).exists():
        return out
    out['live'] = True
    for name, file in [('exe_link', 'exe'), ('cwd_link', 'cwd')]:
        out[name] = readlink('/proc/%d/%s' % (pid, file))
    try:
        raw = Path('/proc/%d/cmdline' % pid).read_bytes().replace(b'\0', b' ').decode(errors='replace').strip()
        out['live_cmdline'] = raw[:2000]
    except Exception:
        pass
    try:
        cgroup = Path('/proc/%d/cgroup' % pid).read_text(errors='replace')
        out['cgroup'] = cgroup.strip()[:1000]
    except Exception:
        pass
    if exe and Path(exe).exists():
        out['exe_exists'] = True
        out['exe_sha256_live'] = sha256(exe)
        out['rpm_owner'] = run_quiet(['rpm', '-qf', exe]) if Path('/usr/bin/rpm').exists() else ''
    else:
        out['exe_exists'] = bool(exe and Path(exe).exists())
    unit = ''
    for line in str(out.get('cgroup') or '').splitlines():
        if '.service' in line:
            unit = line.rsplit('/', 1)[-1]
    if unit:
        out['systemd_unit'] = unit
        out['systemd_status'] = run_quiet(['systemctl', 'show', unit, '-p', 'Id,ActiveState,SubState,ExecMainPID,User,Group,FragmentPath'], timeout=4)
    return out


def review(db_path, hours=24, high_bytes=10 * 1024 * 1024):
    rows = load_rows(db_path, hours)
    groups = {}
    for row in rows:
        proc = proc_payload(row)
        name = row.get('process_name') or proc.get('name') or 'unknown'
        exe = row.get('exe') or proc.get('exe') or ''
        pid = row.get('pid') or proc.get('pid')
        cmd = proc.get('cmdline')
        cmdline = ' '.join(map(str, cmd)) if isinstance(cmd, list) else str(cmd or '')
        username = proc.get('username') or ''
        parent = proc.get('parent') if isinstance(proc.get('parent'), dict) else {}
        pcmd = parent.get('cmdline')
        parent_cmdline = ' '.join(map(str, pcmd)) if isinstance(pcmd, list) else str(pcmd or '')
        family = process_family(name, exe, cmdline, parent_cmdline)
        key = (name, exe, family)
        g = groups.setdefault(key, {'process_name': name, 'exe': exe, 'process_family': family, 'pids': set(), 'users': set(), 'cmdlines': set(), 'rows': 0,
                                    'bytes_up': 0, 'bytes_down': 0, 'ports': set(), 'destinations': set(), 'first_seen': '', 'last_seen': '', 'samples': [],
                                    'attribution_sources': set(), 'attribution_confidences': set()})
        g['rows'] += 1
        g['pids'].add(pid)
        if username:
            g['users'].add(username)
        attribution = proc.get('attribution') if isinstance(proc.get('attribution'), dict) else {}
        if attribution.get('source'):
            g['attribution_sources'].add(str(attribution.get('source')))
        if attribution.get('confidence'):
            g['attribution_confidences'].add(str(attribution.get('confidence')))
        if cmdline:
            g['cmdlines'].add(cmdline[:1000])
        g['bytes_up'] += int(row.get('bytes_up') or 0)
        g['bytes_down'] += int(row.get('bytes_down') or 0)
        if row.get('remote_port'):
            g['ports'].add(int(row.get('remote_port') or 0))
        if row.get('remote_host'):
            g['destinations'].add(str(row.get('remote_host')))
        g['first_seen'] = min(filter(None, [g['first_seen'], str(row.get('first_seen') or '')]), default=g['first_seen'])
        g['last_seen'] = max(filter(None, [g['last_seen'], str(row.get('last_seen') or '')]), default=g['last_seen'])
        if len(g['samples']) < 4:
            g['samples'].append({'remote_host': row.get('remote_host'), 'remote_port': row.get('remote_port'), 'bytes_up': row.get('bytes_up'), 'bytes_down': row.get('bytes_down'), 'last_seen': row.get('last_seen'), 'process': proc})
    results = []
    for (name, exe, family), g in groups.items():
        total = g['bytes_up'] + g['bytes_down']
        cmdline = next(iter(g['cmdlines']), '')
        user = next(iter(g['users']), '')
        role = service_role(name, exe, user, cmdline)
        if family == 'cron_security_feed_update':
            role = 'security_feed_update'
        elif family in ('sentineldiff_routine_analysis', 'sentineldiff_collector'):
            role = 'monitoring_or_management'
        scriptish = str(name).lower() in SCRIPT_NAMES or any(str(x).lower() in SCRIPT_NAMES for x in str(exe).split('/'))
        unusual_ports = sorted(x for x in g['ports'] if x not in (53, 80, 123, 443, 587, 993, 995, 6379, 8891, 5053))
        suspicion = 0
        reasons = []
        if total >= high_bytes:
            suspicion += 2; reasons.append('high measured transfer volume')
        if scriptish:
            suspicion += 2; reasons.append('script interpreter or command-line network tool')
        if role == 'application_or_unknown':
            suspicion += 1; reasons.append('no recognized service role')
        if unusual_ports:
            suspicion += 1; reasons.append('nonstandard remote port(s): ' + ','.join(map(str, unusual_ports[:8])))
        if g['bytes_up'] > max(1024 * 1024, g['bytes_down'] * 5):
            suspicion += 2; reasons.append('upload-dominant transfer pattern')
        tier = 'basic'
        if suspicion >= 2:
            tier = 'process_identity'
        if suspicion >= 5:
            tier = 'deep_live_and_package'
        diagnostics = {'tier': tier, 'reasons': reasons}
        if tier != 'basic':
            pid = next((x for x in g['pids'] if x), None)
            diagnostics.update(live_diagnostics(pid, exe))
            diagnostics['parent_samples'] = [((s.get('process') or {}).get('parent') or {}) for s in g['samples']]
            diagnostics['cmdline_samples'] = sorted(g['cmdlines'])[:5]
        results.append({
            'process_name': name, 'exe': exe, 'process_family': g.get('process_family') or family, 'service_role': role, 'suspicion_score': suspicion,
            'rows': g['rows'], 'pids': sorted(x for x in g['pids'] if x), 'users': sorted(g['users']),
            'bytes_up': g['bytes_up'], 'bytes_down': g['bytes_down'], 'total_bytes': total,
            'ports': sorted(g['ports']), 'destination_count': len(g['destinations']), 'destinations': sorted(g['destinations'])[:30],
            'attribution_sources': sorted(g['attribution_sources']), 'attribution_confidences': sorted(g['attribution_confidences']),
            'first_seen': g['first_seen'], 'last_seen': g['last_seen'], 'diagnostics': diagnostics, 'samples': g['samples'],
        })
    results.sort(key=lambda x: (x['suspicion_score'], x['total_bytes']), reverse=True)
    return {'generated_ts': dt.datetime.now(UTC).isoformat(timespec='seconds'), 'database': str(db_path), 'hours': hours,
            'high_bytes_threshold': high_bytes, 'process_count': len(results), 'manual_only': True,
            'firewall_applied': False, 'processes': results}


def markdown(report):
    lines = ['# SentinelDiff high-transfer process review', '', 'Passive diagnostic review only; no enforcement was applied.', '']
    for p in report['processes'][:30]:
        lines.append('## `%s` — score %d — up %d / down %d bytes' % (p['process_name'], p['suspicion_score'], p['bytes_up'], p['bytes_down']))
        lines.append('- role: `%s`; exe: `%s`; users: `%s`; destinations: %d' % (p['service_role'], p['exe'], ','.join(p['users']), p['destination_count']))
        lines.append('- diagnostic tier: `%s`; reasons: %s' % (p['diagnostics']['tier'], '; '.join(p['diagnostics']['reasons']) or 'none'))
        if p.get('attribution_sources'):
            lines.append('- short-lived attribution: `%s` / `%s`' % (','.join(p.get('attribution_sources') or []), ','.join(p.get('attribution_confidences') or [])))
        for cmd in (p['diagnostics'].get('cmdline_samples') or [])[:2]:
            lines.append('  - cmdline: `%s`' % cmd.replace('`', "'"))
        if p['diagnostics'].get('systemd_unit'):
            lines.append('  - unit: `%s`; exe hash: `%s`' % (p['diagnostics'].get('systemd_unit'), p['diagnostics'].get('exe_sha256_live')))
        lines.append('')
    return '\n'.join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--db', default='logs/sentineldiff.sqlite')
    ap.add_argument('--hours', type=float, default=24)
    ap.add_argument('--high-bytes', type=int, default=10 * 1024 * 1024)
    ap.add_argument('--outdir', default='logs/analysis')
    args = ap.parse_args()
    report = review(args.db, args.hours, args.high_bytes)
    outdir = Path(args.outdir); outdir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')
    jp = outdir / ('traffic-review-%s.json' % stamp)
    mp = outdir / ('traffic-review-%s.md' % stamp)
    jp.write_text(json.dumps(report, indent=2, sort_keys=True), encoding='utf-8')
    mp.write_text(markdown(report), encoding='utf-8')
    (outdir / 'latest-traffic-review.json').write_text(json.dumps(report, indent=2, sort_keys=True), encoding='utf-8')
    print(json.dumps({'json_report': str(jp), 'markdown_report': str(mp), 'process_count': report['process_count'], 'manual_only': True}, indent=2))


if __name__ == '__main__':
    main()
