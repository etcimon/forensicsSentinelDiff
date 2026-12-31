import datetime as dt
import json


def jdump(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'))


def ensure_analysis_retention_schema(db):
    db.execute('''CREATE TABLE IF NOT EXISTS analysis_finding_daily(
        day TEXT NOT NULL,
        classification TEXT NOT NULL,
        severity TEXT NOT NULL,
        recommended_action TEXT NOT NULL,
        process_name TEXT,
        target TEXT,
        protocol TEXT,
        port INTEGER,
        direction TEXT,
        finding_count INTEGER NOT NULL DEFAULT 0,
        bytes_up INTEGER NOT NULL DEFAULT 0,
        bytes_down INTEGER NOT NULL DEFAULT 0,
        total_bytes INTEGER NOT NULL DEFAULT 0,
        first_ts TEXT,
        last_ts TEXT,
        compacted_rows INTEGER NOT NULL DEFAULT 0,
        deleted_rows INTEGER NOT NULL DEFAULT 0,
        json TEXT NOT NULL,
        PRIMARY KEY(day,classification,severity,recommended_action,process_name,target,protocol,port,direction)
    )''')
    db.execute('CREATE INDEX IF NOT EXISTS idx_analysis_daily_day ON analysis_finding_daily(day)')
    db.execute('CREATE INDEX IF NOT EXISTS idx_analysis_daily_class ON analysis_finding_daily(classification,day)')
    db.execute('CREATE INDEX IF NOT EXISTS idx_analysis_daily_process ON analysis_finding_daily(process_name,day)')


SECURITY_ANALYSIS_CLASSES = {'malware_suspected', 'trojan_like', 'suspicious', 'management_sensitive'}


def analysis_retention_settings(cfg):
    supplied = cfg.get('analysis_retention') if isinstance(cfg.get('analysis_retention'), dict) else {}
    return {
        'enabled': bool(supplied.get('enabled', True)),
        'operational_detail_hours': float(supplied.get('operational_detail_hours', 1)),
        'review_detail_hours': float(supplied.get('review_detail_hours', 6)),
        'security_detail_days': float(supplied.get('security_detail_days', 30)),
        'compact_retention_days': float(supplied.get('compact_retention_days', 1)),
        'aggregate_retention_days': float(supplied.get('aggregate_retention_days', 90)),
        'max_rows_per_cleanup': int(supplied.get('max_rows_per_cleanup', 20000)),
    }


def analysis_security_row(row):
    cls = str(row['classification'] or '')
    sev = str(row['severity'] or '')
    action = str(row['recommended_action'] or '')
    return cls in SECURITY_ANALYSIS_CLASSES or sev in ('warning', 'critical') or action in ('review_block_candidate', 'block_candidate', 'clean_candidate')


def compact_analysis_json(payload):
    proc = payload.get('process') or {}
    parent = proc.get('parent') or {}
    transfer = payload.get('transfer_bytes') or {}
    novelty = payload.get('novelty') or {}
    primary = novelty.get('primary') or {}
    traffic_daily = payload.get('traffic_daily') or {}
    compact_proc = {
        'name': proc.get('name'), 'exe': proc.get('exe'), 'pid': proc.get('pid'),
        'exe_sha256': proc.get('exe_sha256'),
        'cmdline': str(proc.get('cmdline') or '')[:400],
    }
    if parent:
        compact_proc['parent'] = {'name': parent.get('name'), 'exe': parent.get('exe'), 'pid': parent.get('pid')}
    compact = {
        'classification': payload.get('classification'),
        'classification_confidence': payload.get('classification_confidence'),
        'severity': payload.get('severity'),
        'recommended_action': payload.get('recommended_action'),
        'target': payload.get('target'), 'direction': payload.get('direction'),
        'protocol': payload.get('protocol'), 'port': payload.get('port'),
        'first_ts': payload.get('first_ts'), 'last_ts': payload.get('last_ts'),
        'event_count': payload.get('event_count'), 'risk_score': payload.get('risk_score'),
        'reason': str(payload.get('reason') or '')[:700],
        'process': compact_proc,
        'indicators': [str(x)[:180] for x in (payload.get('indicators') or [])[:10]],
        'novelty': {'score': novelty.get('score'), 'primary_kind': primary.get('kind'), 'primary_id': primary.get('id')},
        'backend_correlated': payload.get('backend_correlated'),
        'transfer_bytes': {k: transfer.get(k) for k in ('bytes_up','bytes_down','total_bytes','measured','source') if k in transfer},
        'traffic_daily': {k: traffic_daily.get(k) for k in ('bytes_up','bytes_down','total_bytes','rollup_count','matched') if k in traffic_daily},
        'compacted': True,
    }
    return jdump(compact)


def aggregate_analysis_rows(db, rows, cleanup_ts):
    grouped = {}
    for row in rows:
        day = str(row['ts'] or '')[:10] or 'unknown'
        key = (day, str(row['classification'] or ''), str(row['severity'] or ''), str(row['recommended_action'] or ''),
               str(row['process_name'] or ''), str(row['target'] or ''), str(row['protocol'] or ''), row['port'], str(row['direction'] or ''))
        g = grouped.setdefault(key, {'finding_count': 0, 'bytes_up': 0, 'bytes_down': 0, 'total_bytes': 0, 'first_ts': row['ts'], 'last_ts': row['ts'], 'run_ids': set()})
        g['finding_count'] += 1
        g['bytes_up'] += int(row['bytes_up'] or 0)
        g['bytes_down'] += int(row['bytes_down'] or 0)
        g['total_bytes'] += int(row['total_bytes'] or 0)
        g['first_ts'] = min(g['first_ts'] or row['ts'], row['ts'])
        g['last_ts'] = max(g['last_ts'] or row['ts'], row['ts'])
        g['run_ids'].add(row['run_id'])
    for key, g in grouped.items():
        day, cls, sev, action, proc, target, proto, port, direction = key
        meta = {'run_ids': sorted(g['run_ids']), 'aggregation_note': 'counts and byte totals preserved before detailed analysis rows are compacted or pruned', 'cleanup_ts': cleanup_ts}
        db.execute('''INSERT INTO analysis_finding_daily(day,classification,severity,recommended_action,process_name,target,protocol,port,direction,finding_count,bytes_up,bytes_down,total_bytes,first_ts,last_ts,compacted_rows,deleted_rows,json)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(day,classification,severity,recommended_action,process_name,target,protocol,port,direction) DO UPDATE SET
            finding_count=finding_count+excluded.finding_count,bytes_up=bytes_up+excluded.bytes_up,bytes_down=bytes_down+excluded.bytes_down,total_bytes=total_bytes+excluded.total_bytes,
            first_ts=min(first_ts,excluded.first_ts),last_ts=max(last_ts,excluded.last_ts),json=excluded.json''',
            (day, cls, sev, action, proc, target, proto, port, direction, g['finding_count'], g['bytes_up'], g['bytes_down'], g['total_bytes'], g['first_ts'], g['last_ts'], 0, 0, jdump(meta)))
    return len(grouped)


def cleanup_analysis_db(db, cfg, force=False):
    settings = analysis_retention_settings(cfg)
    if not settings['enabled'] and not force:
        return {'enabled': False}
    now = dt.datetime.now(dt.timezone.utc)
    operational_cutoff = (now - dt.timedelta(hours=settings['operational_detail_hours'])).isoformat(timespec='milliseconds')
    review_cutoff = (now - dt.timedelta(hours=settings['review_detail_hours'])).isoformat(timespec='milliseconds')
    security_cutoff = (now - dt.timedelta(days=settings['security_detail_days'])).isoformat(timespec='milliseconds')
    compact_cutoff = (now - dt.timedelta(days=settings['compact_retention_days'])).isoformat(timespec='milliseconds')
    aggregate_cutoff = (now - dt.timedelta(days=settings['aggregate_retention_days'])).date().isoformat()
    stats = {'enabled': True, 'aggregated_groups': 0, 'compacted': 0, 'deleted_compact_rows': 0, 'deleted_aggregate_rows': 0, 'preserved_security_rows': 0,
             'cutoffs': {'operational_detail': operational_cutoff, 'review_detail': review_cutoff, 'security_detail': security_cutoff, 'compact_retention': compact_cutoff, 'aggregate_retention': aggregate_cutoff}}
    rows = list(db.execute('select * from analysis_findings order by id'))
    compact_candidates = []
    delete_candidates = []
    aggregate_candidates = []
    security_count = 0
    for row in rows:
        if analysis_security_row(row):
            security_count += 1
            if str(row['ts'] or '') >= security_cutoff:
                continue
        cls = str(row['classification'] or '')
        detail_cutoff = operational_cutoff if cls == 'operational_or_benign' else review_cutoff
        already_compacted = '"compacted":true' in str(row['json'] or '')
        if str(row['ts'] or '') < compact_cutoff:
            delete_candidates.append(row)
            if not already_compacted:
                aggregate_candidates.append(row)
        elif str(row['ts'] or '') < detail_cutoff and not already_compacted:
            compact_candidates.append(row)
            aggregate_candidates.append(row)
    merge_rows = aggregate_candidates
    if merge_rows:
        stats['aggregated_groups'] = aggregate_analysis_rows(db, merge_rows, now.isoformat(timespec='milliseconds'))
    for row in compact_candidates[:settings['max_rows_per_cleanup']]:
        try:
            payload = json.loads(row['json'])
            compact = compact_analysis_json(payload)
            if len(compact) < len(row['json']):
                db.execute('update analysis_findings set json=? where id=?', (compact, row['id']))
                stats['compacted'] += 1
        except Exception:
            pass
    if len(compact_candidates) > settings['max_rows_per_cleanup']:
        stats['compact_backlog'] = len(compact_candidates) - settings['max_rows_per_cleanup']
    if delete_candidates:
        ids = [(row['id'],) for row in delete_candidates[:settings['max_rows_per_cleanup']]]
        db.executemany('delete from analysis_findings where id=?', ids)
        stats['deleted_compact_rows'] = len(ids)
        if len(delete_candidates) > len(ids):
            stats['delete_backlog'] = len(delete_candidates) - len(ids)
    stats['preserved_security_rows'] = security_count
    cur = db.execute('delete from analysis_finding_daily where day<?', (aggregate_cutoff,))
    stats['deleted_aggregate_rows'] = int(cur.rowcount or 0)
    return stats


