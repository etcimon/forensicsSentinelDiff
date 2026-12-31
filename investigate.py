#!/usr/bin/env python3
"""SentinelDiff SQLite investigation/report generator.

Traces a suspicious event backward and sideways through categories, socket
instances, backend/Sysmon/eBPF evidence, and time-correlated events. The report
is deliberately evidence-first: it separates corroborated facts from heuristic
interpretation so a human or AI analyst can audit the reasoning.
"""
import argparse
import datetime as dt
import json
import os
import sqlite3
import sys
from collections import Counter


def parse_ts(value):
    if not value:
        return None
    try:
        return dt.datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except Exception:
        return None


def iso(value):
    return value.isoformat() if value else None


def load_json(text, default=None):
    try:
        return json.loads(text or '')
    except Exception:
        return default if default is not None else {}


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    return db


def one(db, sql, args=()):
    return db.execute(sql, args).fetchone()


def rows(db, sql, args=()):
    return list(db.execute(sql, args).fetchall())


def event_by_id(db, event_id):
    return one(db, 'select * from events where id=?', (event_id,))


def latest_interesting_event(db):
    return one(db, """select * from events
        where severity in ('warning','critical') and event not like 'service%'
        order by id desc limit 1""")


def event_window(ts, minutes):
    center = parse_ts(ts)
    if not center:
        return None, None
    delta = dt.timedelta(minutes=minutes)
    return iso(center - delta), iso(center + delta)


def compact_event(row):
    if not row:
        return None
    payload = load_json(row['json'])
    sock = payload.get('socket') or {}
    proc = sock.get('process') or payload.get('process') or {}
    return {
        'id': row['id'], 'ts': row['ts'], 'event': row['event'], 'severity': row['severity'],
        'novelty_score': row['novelty_score'], 'primary_kind': row['primary_kind'],
        'primary_category': row['primary_category'], 'object_key': row['object_key'],
        'local': sock.get('local'), 'remote': sock.get('remote'), 'status': sock.get('status'),
        'pid': sock.get('pid') or payload.get('pid') or proc.get('pid'),
        'process_name': proc.get('name') or payload.get('process_name'),
        'exe': proc.get('exe'), 'exe_sha256': proc.get('exe_sha256'),
        'parent': proc.get('parent'), 'username': proc.get('username'),
        'backend': payload.get('backend') or payload.get('backend_evidence'),
        'analysis_hint': payload.get('analysis_hint'), 'raw': payload,
    }


def compact_backend(row):
    payload = load_json(row['json'])
    return {
        'id': row['id'], 'ts': row['ts'], 'ingested_ts': row['ingested_ts'], 'source': row['source'],
        'event_type': row['event_type'], 'pid': row['pid'], 'process_name': row['process_name'],
        'remote': row['remote'], 'category_key': row['category_key'],
        'process': payload.get('process'), 'socket': payload.get('socket'), 'driver': payload.get('driver'),
        'raw': payload,
    }


def category_rows_for_terms(db, terms):
    found = []
    seen = set()
    for term in sorted(set(t for t in terms if t)):
        like = f'%{term}%'
        for r in rows(db, 'select * from categories where descriptor like ? order by first_seen limit 100', (like,)):
            if r['category_id'] not in seen:
                seen.add(r['category_id'])
                x = dict(r)
                x['descriptor'] = load_json(x.get('descriptor'))
                found.append(x)
    return found


def build_report(db, target, window_minutes):
    ev = compact_event(target)
    payload = ev['raw']
    sock = payload.get('socket') or {}
    proc = sock.get('process') or payload.get('process') or {}
    pid = ev.get('pid')
    proc_name = ev.get('process_name')
    exe = ev.get('exe')
    exe_hash = ev.get('exe_sha256')
    remote = ev.get('remote')
    remote_ip = (remote or '').rsplit(':', 1)[0] if remote else None
    start, end = event_window(ev['ts'], window_minutes)

    terms = [exe_hash, exe, proc_name, remote_ip, remote]
    categories = category_rows_for_terms(db, terms)

    backend = []
    if start and end:
        clauses, args = [], []
        if pid:
            clauses.append('pid=?'); args.append(pid)
        if proc_name:
            clauses.append('process_name=?'); args.append(proc_name)
        if remote:
            clauses.append('remote=?'); args.append(remote)
        elif remote_ip:
            clauses.append('remote like ?'); args.append(f'{remote_ip}:%')
        if exe_hash:
            clauses.append('json like ?'); args.append(f'%{exe_hash}%')
        if exe:
            clauses.append('json like ?'); args.append(f'%{exe}%')
        where = ' or '.join(clauses) if clauses else '1=0'
        backend = [compact_backend(r) for r in rows(db,
            f"""select * from backend_events where ts between ? and ? and ({where})
                order by ts limit 300""", (start, end, *args))]

    socket_clauses, socket_args = [], []
    for col, val in [('pid', pid), ('process_name', proc_name), ('remote', remote), ('exe_sha256', exe_hash)]:
        if val:
            socket_clauses.append(f'{col}=?'); socket_args.append(val)
    sockets = []
    if socket_clauses:
        sockets = [dict(r) for r in rows(db,
            f"select * from sockets where {' or '.join(socket_clauses)} order by first_seen limit 300", socket_args)]
        for s in sockets:
            s['json'] = load_json(s.get('json'))

    related_events = []
    if start and end:
        related_events = [compact_event(r) for r in rows(db,
            'select * from events where ts between ? and ? order by ts,id limit 300', (start, end))]

    same_identity_events = []
    if exe_hash or exe or proc_name:
        like_terms = [x for x in (exe_hash, exe, proc_name) if x]
        for term in like_terms:
            for r in rows(db, "select * from events where json like ? order by ts limit 200", (f'%{term}%',)):
                if all(x['id'] != r['id'] for x in same_identity_events):
                    same_identity_events.append(compact_event(r))

    counts = Counter()
    for s in sockets:
        if s.get('remote'):
            counts[s['remote']] += 1

    backend_types = Counter(x['event_type'] for x in backend)
    corroborated = any(x['event_type'] == 'network_connect' and (x.get('pid') == pid or x.get('process_name') == proc_name) for x in backend)
    first_seen_process = None
    first_seen_destination = None
    for c in categories:
        if c['kind'] == 'process_network_identity' and not first_seen_process:
            first_seen_process = c
        if c['kind'] in ('process_remote_ip_port', 'remote_ip_port') and not first_seen_destination:
            first_seen_destination = c

    hints = []
    if corroborated:
        hints.append('Kernel/elevated backend corroborates the network activity for this PID/process, reducing the likelihood of a userland-only artifact.')
    elif backend:
        hints.append('Backend evidence exists in the time window but does not directly corroborate the exact network connection; inspect PID reuse and event ordering.')
    else:
        hints.append('No elevated-backend corroboration was found in the selected window; evidence is primarily polling/socket-table based.')
    if first_seen_process:
        hints.append(f"Process network identity first seen at {first_seen_process['first_seen']} with {first_seen_process['sightings']} sightings.")
    if first_seen_destination:
        hints.append(f"Destination/process pair first seen at {first_seen_destination['first_seen']} with {first_seen_destination['sightings']} sightings.")
    if exe and ('\\temp\\' in exe.lower() or '\\appdata\\local\\temp\\' in exe.lower()):
        hints.append('Executable resides in a temporary directory; prioritize signer, installer lineage, hash reputation, and deletion/self-delete checks.')
    if proc.get('parent'):
        hints.append('Parent lineage is present in the target event; compare parent start time and command line against backend process_create rows.')
    if not hints:
        hints.append('No strong heuristic conclusion; inspect timeline and category novelty manually.')

    return {
        'target': ev,
        'window': {'minutes': window_minutes, 'start': start, 'end': end},
        'process_identity': {'pid': pid, 'name': proc_name, 'exe': exe, 'sha256': exe_hash, 'parent': proc.get('parent')},
        'backend_correlation': {'corroborated_network': corroborated, 'event_type_counts': dict(backend_types), 'events': backend[:80]},
        'socket_instances': {'count': len(sockets), 'top_remotes': counts.most_common(20), 'rows': sockets[:80]},
        'categories': categories[:80],
        'same_process_events': same_identity_events[:100],
        'time_window_events': related_events[:150],
        'interpretation': hints,
    }


def print_text(report):
    t = report['target']
    print(f"Target event #{t['id']}  {t['ts']}  {t['severity']}  {t['event']}  score={t['novelty_score']}")
    print(f"Primary category: {t['primary_kind']} / {t['primary_category']}")
    print(f"Process: pid={t['pid']} name={t['process_name']} exe={t['exe']} sha256={t['exe_sha256']}")
    print(f"Socket: {t['local']} -> {t['remote']} status={t['status']}")
    print('\nInterpretation:')
    for x in report['interpretation']:
        print(f'  - {x}')
    print('\nBackend correlation:')
    print(f"  corroborated_network={report['backend_correlation']['corroborated_network']} counts={report['backend_correlation']['event_type_counts']}")
    for x in report['backend_correlation']['events'][:12]:
        print(f"  [{x['ts']}] {x['source']} {x['event_type']} pid={x['pid']} proc={x['process_name']} remote={x['remote']}")
    print('\nRelevant categories:')
    for c in report['categories'][:20]:
        print(f"  {c['kind']} {c['category_id']} first={c['first_seen']} last={c['last_seen']} sightings={c['sightings']} trusted={c['trusted']}")
    print('\nSocket instances / repeated destinations:')
    print(f"  count={report['socket_instances']['count']} top={report['socket_instances']['top_remotes'][:8]}")
    print('\nSame-process events:')
    for x in report['same_process_events'][:15]:
        print(f"  #{x['id']} [{x['ts']}] {x['severity']} {x['event']} {x['remote'] or ''}")
    print('\nWindow timeline:')
    for x in report['time_window_events'][:40]:
        print(f"  #{x['id']} [{x['ts']}] {x['severity']} {x['event']} proc={x['process_name']} remote={x['remote'] or ''}")


def main():
    ap = argparse.ArgumentParser(description='Investigate SentinelDiff SQLite events')
    ap.add_argument('--db', default=os.path.join(os.path.dirname(__file__), 'logs', 'sentineldiff.sqlite'))
    ap.add_argument('--event', type=int, help='event id to investigate')
    ap.add_argument('--auto', action='store_true', help='investigate latest warning/critical event')
    ap.add_argument('--remote', help='investigate latest event involving remote IP or host:port')
    ap.add_argument('--exe-hash', help='investigate latest event involving executable sha256')
    ap.add_argument('--window-minutes', type=int, default=10)
    ap.add_argument('--json', action='store_true', help='emit machine-readable JSON')
    args = ap.parse_args()
    db = connect(args.db)
    target = None
    if args.event:
        target = event_by_id(db, args.event)
    elif args.remote:
        like = f'%{args.remote}%'
        target = one(db, 'select * from events where json like ? order by id desc limit 1', (like,))
    elif args.exe_hash:
        target = one(db, 'select * from events where json like ? order by id desc limit 1', (f'%{args.exe_hash}%',))
    else:
        target = latest_interesting_event(db)
    if not target:
        print('No matching event found', file=sys.stderr)
        return 2
    report = build_report(db, target, args.window_minutes)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print_text(report)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
