#!/usr/bin/env python3
# Copyright (c) 2026 Etienne Cimon — MIT License. See LICENSE file.
"""SentinelDiff: portable categorical host/network anomaly-diff service.

SentinelDiff compares live socket and security-object state with persistent
first-seen categories. Exact socket churn is treated as evidence, while alerts
focus on categorically new behavior: a newly network-active executable, a new
listener profile, a new process-to-destination pair, a new public destination,
or a new kernel object. JSONL is kept as a portable forensic export; SQLite is
the queryable system of record.

The collector intentionally uses portable userland telemetry plus platform
cross-checks. Continuous raw live-kernel-memory scanning is not portable or
safe without platform-specific kernel facilities; offline memory images remain
Volatility/drgn work.
"""
import argparse
import concurrent.futures
import copy
import datetime as dt
import gzip
import hashlib
import importlib.util
import ipaddress
import json
import mmap
import os
import platform
import queue
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
from collections import deque
from pathlib import Path

try:
    import psutil
except ImportError:
    psutil = None

try:
    from traffic_stats import WindowsTcpEstats, traffic_flow_key, traffic_daily_category_key, endpoint_scope, service_category, process_category
except Exception:
    WindowsTcpEstats = None
    traffic_flow_key = None
    traffic_daily_category_key = None
    endpoint_scope = None
    service_category = None
    process_category = None

try:
    from window_activity import snapshot_windows, activity_for_process
except Exception:
    snapshot_windows = None
    activity_for_process = None

try:
    from service_resolver import ServiceResolver
except Exception:
    ServiceResolver = None

try:
    from process_privilege import process_privilege
except Exception:
    process_privilege = None

try:
    import process_integrity
except Exception:
    process_integrity = None

try:
    import sqlite_query_log
except Exception:
    sqlite_query_log = None

try:
    import dovecot_monitor
except Exception:
    dovecot_monitor = None

try:
    import db_backend
except Exception:
    db_backend = None

try:
    import postgres_mirror
except Exception:
    postgres_mirror = None

VERSION = '0.2.0'
UTC = dt.timezone.utc


def nowiso():
    return dt.datetime.now(UTC).isoformat(timespec='milliseconds')


def jdump(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def cat_id(kind, descriptor):
    return hashlib.sha256((kind + '\x00' + canon(descriptor)).encode('utf-8')).hexdigest()[:24]


def split_ep(ep):
    if not ep:
        return '', 0
    if ep.startswith('['):
        end = ep.find(']')
        if end >= 0 and len(ep) > end + 2:
            return ep[1:end], int(ep[end + 2:])
        return ep.strip('[]'), 0
    host, sep, port = ep.rpartition(':')
    if not sep:
        return ep, 0
    try:
        return host, int(port)
    except ValueError:
        return ep, 0


def canonical_ip(value):
    try:
        return str(ipaddress.ip_address(str(value or '')))
    except Exception:
        return str(value or '')


def unspecified_ip(value):
    try:
        import ipaddress
        return ipaddress.ip_address(value).is_unspecified
    except Exception:
        return False


def infer_direction(row):
    explicit = str(row.get('direction') or '').lower()
    if explicit in ('inbound', 'outbound'):
        return explicit
    if row.get('status') == 'BACKEND_CONNECT':
        return 'outbound'
    try:
        lp = int(row.get('local_port') or 0)
        rp = int(row.get('remote_port') or 0)
    except Exception:
        lp = rp = 0
    if row.get('status') == 'LISTEN':
        return 'inbound'
    if lp and rp:
        if lp < 1024 and rp >= 1024:
            return 'inbound'
        if lp >= 1024 and rp < 1024:
            return 'outbound'
        if lp >= 32768 and rp < 32768:
            return 'outbound'
        if lp < 32768 and rp >= 32768:
            return 'inbound'
    return 'outbound'


def ipinfo(ip, cache=None, resolve=True):
    if cache is not None and ip in cache:
        return dict(cache[ip])
    out = {'ip': ip, 'ptr': None, 'private': None, 'loopback': None, 'multicast': None, 'scope': 'unknown'}
    try:
        import ipaddress
        addr = ipaddress.ip_address(ip)
        out.update(private=addr.is_private, loopback=addr.is_loopback,
                   multicast=addr.is_multicast, version=addr.version)
        if addr.is_loopback:
            out['scope'] = 'loopback'
        elif addr.is_multicast:
            out['scope'] = 'multicast'
        else:
            import ipaddress as _ipa
            private_nets = [_ipa.ip_network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','169.254.0.0/16','fc00::/7')]
            if any(addr in net for net in private_nets):
                out['scope'] = 'private'
            elif not addr.is_global:
                out['scope'] = 'reserved'
            else:
                out['scope'] = 'public'
    except Exception:
        pass
    try:
        if resolve and ip and out['scope'] in ('private', 'public'):
            out['ptr'] = socket.gethostbyaddr(ip)[0].rstrip('.').lower()
    except Exception:
        pass
    if cache is not None:
        cache[ip] = dict(out)
    return out


def sha256_file(path, limit=256 * 1024 * 1024):
    try:
        if not path or not os.path.isfile(path):
            return None
        size = os.path.getsize(path)
        if size > limit:
            return None
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            if size >= 1024 * 1024:
                # Executable/package files are opened read-only here. mmap avoids
                # repeated large read syscalls; it is deliberately not used for
                # append-only logs or spool files, whose contents are unstable.
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_COPY) as view:
                    h.update(view)
            else:
                for block in iter(lambda: f.read(1024 * 1024), b''):
                    h.update(block)
        return h.hexdigest()
    except Exception:
        return None


SQLiteEvidenceBase = db_backend.CollectorEvidenceBackend if db_backend else object


class SQLiteSink(SQLiteEvidenceBase):
    """SQLite collector evidence backend. WAL permits concurrent read-only analysis."""

    def __init__(self, path, debug=False, slow_query_settings=None, slow_query_log_path=None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        slow = slow_query_settings if isinstance(slow_query_settings, dict) else {}
        if sqlite_query_log:
            self.db = sqlite_query_log.connect(str(self.path), timeout=10, check_same_thread=False,
                                               log_path=slow_query_log_path,
                                               enabled=bool(slow.get('enabled', False)),
                                               threshold_ms=float(slow.get('threshold_ms', 250)),
                                               suppress_seconds=float(slow.get('suppress_seconds', 60)),
                                               source='sentineldiff-collector',
                                               row_factory=sqlite3.Row)
        else:
            self.db = sqlite3.connect(str(self.path), timeout=10, check_same_thread=False)
            self.db.row_factory = sqlite3.Row
        self.debug = debug
        if db_backend:
            self.endpoint = db_backend.DatabaseEndpoint(purpose='collector-evidence', dialect='sqlite', location=str(self.path))
        self.schema()

    def ensure_schema(self):
        self.schema()

    def execute_write(self, sql, params=()):
        with self.lock, self.db:
            cur = self.db.execute(sql, tuple(params))
        return cur.rowcount

    def health(self):
        try:
            with self.lock:
                row = self.db.execute('PRAGMA quick_check').fetchone()
                page_count = self.db.execute('PRAGMA page_count').fetchone()[0]
                freelist = self.db.execute('PRAGMA freelist_count').fetchone()[0]
            return {'dialect': 'sqlite', 'purpose': 'collector-evidence', 'healthy': row and row[0] == 'ok',
                    'quick_check': row[0] if row else 'unknown', 'page_count': page_count, 'freelist_count': freelist}
        except Exception as exc:
            return {'dialect': 'sqlite', 'purpose': 'collector-evidence', 'healthy': False, 'error': type(exc).__name__}

    def schema(self):
        with self.lock, self.db:
            self.db.execute('PRAGMA journal_mode=WAL')
            self.db.execute('PRAGMA synchronous=NORMAL')
            # Write-path tuning for hundred-MB evidence DBs: the SQLite default
            # page cache is ~2MB, which thrashes constantly when every inserted
            # row also updates several index B-trees at random page positions.
            # 128MB is cheap on any modern host and turns index maintenance into
            # memory operations. Larger autocheckpoint reduces mid-batch
            # checkpoint stalls; memory temp store accelerates analysis sorts.
            self.db.execute('PRAGMA cache_size=-131072')
            self.db.execute('PRAGMA temp_store=MEMORY')
            self.db.execute('PRAGMA wal_autocheckpoint=4000')
            # idx_backend_pid is fully covered by the leading column of
            # idx_backend_attr_pid_ts(pid,event_type,ts); dropping it removes
            # one B-tree of write amplification per inserted backend row.
            self.db.execute('DROP INDEX IF EXISTS idx_backend_pid')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS events(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    host TEXT,
                    event TEXT,
                    severity TEXT,
                    novelty_score INTEGER DEFAULT 0,
                    primary_category TEXT,
                    primary_kind TEXT,
                    object_key TEXT,
                    json TEXT NOT NULL
                )''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS categories(
                    category_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    descriptor TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    sightings INTEGER NOT NULL DEFAULT 0,
                    trusted INTEGER NOT NULL DEFAULT 0,
                    host TEXT
                )''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS sockets(
                    socket_key TEXT PRIMARY KEY,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    protocol TEXT,
                    local TEXT,
                    remote TEXT,
                    status TEXT,
                    pid INTEGER,
                    process_name TEXT,
                    exe_sha256 TEXT,
                    json TEXT NOT NULL
                )''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS traffic_stats(
                    flow_key TEXT PRIMARY KEY,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    protocol TEXT,
                    local_host TEXT,
                    local_port INTEGER,
                    remote_host TEXT,
                    remote_port INTEGER,
                    direction TEXT,
                    pid INTEGER,
                    process_name TEXT,
                    exe TEXT,
                    exe_sha256 TEXT,
                    bytes_up INTEGER NOT NULL DEFAULT 0,
                    bytes_down INTEGER NOT NULL DEFAULT 0,
                    measurement_source TEXT,
                    measurement_scope TEXT,
                    measurement_complete INTEGER NOT NULL DEFAULT 0,
                    sample_count INTEGER NOT NULL DEFAULT 0,
                    json TEXT NOT NULL
                )''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS traffic_daily(
                    day TEXT NOT NULL,
                    category_key TEXT NOT NULL,
                    protocol TEXT,
                    remote_host TEXT,
                    remote_port INTEGER,
                    direction TEXT,
                    process_name TEXT,
                    exe TEXT,
                    exe_sha256 TEXT,
                    endpoint_scope TEXT,
                    service_category TEXT,
                    process_category TEXT,
                    measurement_source TEXT,
                    bytes_up INTEGER NOT NULL DEFAULT 0,
                    bytes_down INTEGER NOT NULL DEFAULT 0,
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    flow_count INTEGER NOT NULL DEFAULT 0,
                    sample_count INTEGER NOT NULL DEFAULT 0,
                    detail_rows_truncated INTEGER NOT NULL DEFAULT 0,
                    first_seen TEXT,
                    last_seen TEXT,
                    first_rollup_ts TEXT,
                    last_rollup_ts TEXT,
                    day_basis TEXT,
                    json TEXT NOT NULL,
                    PRIMARY KEY(day,category_key)
                )''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS traffic_rollup_state(
                    flow_key TEXT PRIMARY KEY,
                    rolled_bytes_up INTEGER NOT NULL DEFAULT 0,
                    rolled_bytes_down INTEGER NOT NULL DEFAULT 0,
                    rollup_count INTEGER NOT NULL DEFAULT 0,
                    first_rollup_ts TEXT,
                    last_rollup_ts TEXT
                )''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS backend_events(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    ingested_ts TEXT NOT NULL,
                    source TEXT,
                    event_type TEXT,
                    pid INTEGER,
                    process_name TEXT,
                    remote TEXT,
                    category_key TEXT,
                    json TEXT NOT NULL
                )''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS event_retention_daily(
                    day TEXT NOT NULL DEFAULT '',
                    event TEXT NOT NULL DEFAULT '',
                    severity TEXT NOT NULL DEFAULT '',
                    primary_category TEXT NOT NULL DEFAULT '',
                    primary_kind TEXT NOT NULL DEFAULT '',
                    host TEXT NOT NULL DEFAULT '',
                    row_count INTEGER NOT NULL DEFAULT 0,
                    first_ts TEXT NOT NULL DEFAULT '',
                    last_ts TEXT NOT NULL DEFAULT '',
                    first_row_id INTEGER NOT NULL DEFAULT 0,
                    last_row_id INTEGER NOT NULL DEFAULT 0,
                    json TEXT NOT NULL,
                    PRIMARY KEY(day,event,severity,primary_category,primary_kind,host)
                )''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS backend_event_retention_daily(
                    day TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT '',
                    event_type TEXT NOT NULL DEFAULT '',
                    process_name TEXT NOT NULL DEFAULT '',
                    exe_sha256 TEXT NOT NULL DEFAULT '',
                    remote_host TEXT NOT NULL DEFAULT '',
                    remote_port INTEGER NOT NULL DEFAULT -1,
                    protocol TEXT NOT NULL DEFAULT '',
                    direction TEXT NOT NULL DEFAULT '',
                    category_key TEXT NOT NULL DEFAULT '',
                    row_count INTEGER NOT NULL DEFAULT 0,
                    first_ts TEXT NOT NULL DEFAULT '',
                    last_ts TEXT NOT NULL DEFAULT '',
                    first_row_id INTEGER NOT NULL DEFAULT 0,
                    last_row_id INTEGER NOT NULL DEFAULT 0,
                    json TEXT NOT NULL,
                    PRIMARY KEY(day,source,event_type,process_name,exe_sha256,remote_host,remote_port,protocol,direction,category_key)
                )''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS socket_retention_daily(
                    day TEXT NOT NULL DEFAULT '',
                    protocol TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT '',
                    process_name TEXT NOT NULL DEFAULT '',
                    exe_sha256 TEXT NOT NULL DEFAULT '',
                    remote_host TEXT NOT NULL DEFAULT '',
                    remote_port INTEGER NOT NULL DEFAULT -1,
                    direction TEXT NOT NULL DEFAULT '',
                    row_count INTEGER NOT NULL DEFAULT 0,
                    first_seen TEXT NOT NULL DEFAULT '',
                    last_seen TEXT NOT NULL DEFAULT '',
                    first_socket_key TEXT NOT NULL DEFAULT '',
                    last_socket_key TEXT NOT NULL DEFAULT '',
                    json TEXT NOT NULL,
                    PRIMARY KEY(day,protocol,status,process_name,exe_sha256,remote_host,remote_port,direction)
                )''')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)')
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_rollup_expiry ON traffic_rollup_state(coalesce(last_rollup_ts,first_rollup_ts,''))")
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_sockets_last_seen ON sockets(last_seen)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_events_event ON events(event)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_events_cat ON events(primary_category)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_events_event_ts ON events(event,ts)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_events_ts_id ON events(ts,id)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_backend_ts ON backend_events(ts)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_backend_source ON backend_events(source)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_backend_remote ON backend_events(remote)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_backend_type_ts ON backend_events(event_type,ts)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_backend_process ON backend_events(process_name)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_backend_attr_flow ON backend_events(event_type,pid,remote,ts)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_backend_attr_pid_ts ON backend_events(pid,event_type,ts)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_traffic_remote ON traffic_stats(remote_host,remote_port,protocol,direction)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_traffic_process ON traffic_stats(exe_sha256,process_name)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_traffic_remote_process ON traffic_stats(remote_host,remote_port,protocol,process_name)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_traffic_pid ON traffic_stats(pid)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_traffic_last_seen ON traffic_stats(last_seen)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_traffic_process_seen ON traffic_stats(process_name,last_seen)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_traffic_direction_remote ON traffic_stats(direction,remote_host)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_traffic_flow_identity ON traffic_stats(pid,protocol,local_host,local_port,remote_host,remote_port,direction,measurement_source)')
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_traffic_weak_identity ON traffic_stats(last_seen) WHERE coalesce(exe_sha256,'')='' AND coalesce(process_name,'')<>''")
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_traffic_daily_day ON traffic_daily(day)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_traffic_daily_remote ON traffic_daily(remote_host,remote_port,protocol,direction)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_traffic_daily_process ON traffic_daily(exe_sha256,process_name)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_traffic_daily_remote_process ON traffic_daily(remote_host,remote_port,protocol,process_name)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_traffic_daily_service ON traffic_daily(service_category,endpoint_scope,day)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_cat_kind ON categories(kind)')
            # Expression index matching the exact coalesce() shape used by the hot
            # attribution/flow queries — plain process_name indexes are unusable for
            # function-wrapped comparisons, forcing full scans ordered by last_seen.
            self.db.execute('''CREATE INDEX IF NOT EXISTS idx_traffic_procname_expr
                ON traffic_stats(coalesce(process_name,''), last_seen)''')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_events_severity_ts ON events(severity,ts)')
            # The planner needs real statistics on a multi-hundred-MB evidence DB:
            # without sqlite_stat1 it guesses scan costs blind (empirically absent
            # on production). Refresh at most once per day — ANALYZE is a full scan.
            try:
                self.db.execute('CREATE TABLE IF NOT EXISTS sd_meta(key TEXT PRIMARY KEY, value TEXT)')
                row = self.db.execute("select value from sd_meta where key='last_analyze_epoch'").fetchone()
                import time as _t
                last_analyze = float(row[0]) if row else 0.0
                if _t.time() - last_analyze > 86400:
                    self.db.execute('ANALYZE')
                    self.db.execute("insert or replace into sd_meta(key,value) values('last_analyze_epoch',?)", (str(_t.time()),))
            except Exception:
                pass
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_event_retention_day ON event_retention_daily(day)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_event_retention_event ON event_retention_daily(event,day)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_backend_retention_day ON backend_event_retention_daily(day)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_backend_retention_process ON backend_event_retention_daily(process_name,day)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_backend_retention_remote ON backend_event_retention_daily(remote_host,remote_port,day)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_socket_retention_day ON socket_retention_daily(day)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_socket_retention_process ON socket_retention_daily(process_name,day)')
            self.db.execute('CREATE INDEX IF NOT EXISTS idx_socket_retention_remote ON socket_retention_daily(remote_host,remote_port,day)')

    @staticmethod
    def event_values(obj):
        novelty = obj.get('novelty') or {}
        primary = novelty.get('primary') or {}
        return (
            obj.get('ts'), obj.get('host'), obj.get('event'), obj.get('severity'),
            int(novelty.get('score') or 0), primary.get('id'), primary.get('kind'),
            obj.get('object_key') or (obj.get('socket') or {}).get('key'), jdump(obj)
        )

    def insert_event(self, obj):
        with self.lock, self.db:
            self.db.execute('''INSERT INTO events
                (ts,host,event,severity,novelty_score,primary_category,primary_kind,object_key,json)
                VALUES(?,?,?,?,?,?,?,?,?)''', self.event_values(obj))

    def insert_events(self, objects):
        rows = [self.event_values(obj) for obj in objects if isinstance(obj, dict)]
        if not rows:
            return 0
        with self.lock, self.db:
            self.db.executemany('''INSERT INTO events
                (ts,host,event,severity,novelty_score,primary_category,primary_kind,object_key,json)
                VALUES(?,?,?,?,?,?,?,?,?)''', rows)
        return len(rows)

    def upsert_socket(self, row):
        proc = row.get('process') or {}
        now = nowiso()
        vals = (
            row['key'], now, now, row.get('protocol'), row.get('local'), row.get('remote'),
            row.get('status'), row.get('pid'), proc.get('name'), proc.get('exe_sha256'), jdump(row)
        )
        with self.lock, self.db:
            self.db.execute('''INSERT INTO sockets
                (socket_key,first_seen,last_seen,protocol,local,remote,status,pid,process_name,exe_sha256,json)
                VALUES(?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(socket_key) DO UPDATE SET
                    last_seen=excluded.last_seen,status=excluded.status,json=excluded.json''', vals)

    def merge_or_rename_traffic_flow(self, old_key, new_key, proc, traffic_obj):
        if not old_key or not new_key or old_key == new_key:
            return 'same'
        with self.lock, self.db:
            old = self.db.execute('select * from traffic_stats where flow_key=?', (old_key,)).fetchone()
            if not old:
                return 'missing'
            old = dict(old)
            existing = self.db.execute('select * from traffic_stats where flow_key=?', (new_key,)).fetchone()
            if existing:
                existing = dict(existing)
                bytes_up = max(int(old.get('bytes_up') or 0), int(existing.get('bytes_up') or 0))
                bytes_down = max(int(old.get('bytes_down') or 0), int(existing.get('bytes_down') or 0))
                first_seen = min(str(old.get('first_seen') or ''), str(existing.get('first_seen') or ''))
                last_seen = max(str(old.get('last_seen') or ''), str(existing.get('last_seen') or ''))
                merged_obj = copy.deepcopy(traffic_obj)
                transfer = dict(merged_obj.get('transfer') or {})
                transfer['bytes_up'] = bytes_up
                transfer['bytes_down'] = bytes_down
                transfer['total_bytes'] = bytes_up + bytes_down
                transfer['duplicate_measurement_rows_merged'] = True
                merged_obj['transfer'] = transfer
                self.db.execute('''UPDATE traffic_stats SET first_seen=?,last_seen=?,process_name=?,exe=?,exe_sha256=?,
                    bytes_up=?,bytes_down=?,measurement_complete=?,sample_count=?,json=? WHERE flow_key=?''',
                    (first_seen, last_seen, proc.get('name') or '', proc.get('exe') or '', proc.get('exe_sha256') or '',
                     bytes_up, bytes_down, max(int(old.get('measurement_complete') or 0), int(existing.get('measurement_complete') or 0)),
                     max(int(old.get('sample_count') or 1), int(existing.get('sample_count') or 1)), jdump(merged_obj), new_key))
                old_state = self.db.execute('select * from traffic_rollup_state where flow_key=?', (old_key,)).fetchone()
                if old_state:
                    old_state = dict(old_state)
                    new_state = self.db.execute('select * from traffic_rollup_state where flow_key=?', (new_key,)).fetchone()
                    if new_state:
                        new_state = dict(new_state)
                        self.db.execute('''UPDATE traffic_rollup_state SET rolled_bytes_up=?,rolled_bytes_down=?,rollup_count=?,first_rollup_ts=?,last_rollup_ts=? WHERE flow_key=?''',
                            (max(int(old_state.get('rolled_bytes_up') or 0), int(new_state.get('rolled_bytes_up') or 0)),
                             max(int(old_state.get('rolled_bytes_down') or 0), int(new_state.get('rolled_bytes_down') or 0)),
                             max(int(old_state.get('rollup_count') or 0), int(new_state.get('rollup_count') or 0)),
                             min(str(old_state.get('first_rollup_ts') or ''), str(new_state.get('first_rollup_ts') or '')),
                             max(str(old_state.get('last_rollup_ts') or ''), str(new_state.get('last_rollup_ts') or '')), new_key))
                        self.db.execute('delete from traffic_rollup_state where flow_key=?', (old_key,))
                    else:
                        self.db.execute('update traffic_rollup_state set flow_key=? where flow_key=?', (new_key, old_key))
                self.db.execute('delete from traffic_stats where flow_key=?', (old_key,))
                return 'merged_duplicate'
            obj = copy.deepcopy(traffic_obj)
            self.db.execute('''UPDATE traffic_stats SET flow_key=?,process_name=?,exe=?,exe_sha256=?,json=? WHERE flow_key=?''',
                (new_key, proc.get('name') or '', proc.get('exe') or '', proc.get('exe_sha256') or '', jdump(obj), old_key))
            self.db.execute('update traffic_rollup_state set flow_key=? where flow_key=?', (new_key, old_key))
            return 'renamed'

    def migrate_unattributed_traffic_flows(self, row, key, record):
        proc = row.get('process') or {}
        if not (proc.get('name') or proc.get('exe') or proc.get('exe_sha256')):
            return {'renamed': 0, 'merged_duplicate': 0}
        stats = {'renamed': 0, 'merged_duplicate': 0, 'missing': 0, 'same': 0}
        params = (row.get('protocol'), row.get('local_host') or '', int(row.get('local_port') or 0),
                  row.get('remote_host') or '', int(row.get('remote_port') or 0), int(row.get('pid') or proc.get('pid') or 0),
                  str(row.get('direction') or ''), key, row.get('measurement_source') or (row.get('transfer') or {}).get('measurement_source') or '',
                  str(proc.get('name') or '').lower(), str(proc.get('exe') or '').lower())
        with self.lock:
            rows = [dict(r) for r in self.db.execute('''SELECT flow_key FROM traffic_stats
                WHERE protocol=? AND local_host=? AND local_port=? AND remote_host=? AND remote_port=? AND pid=? AND direction=?
                  AND flow_key<>?
                  AND (measurement_source='' OR measurement_source=?)
                  AND (
                    coalesce(process_name,'') IN ('','unknown')
                    OR (coalesce(exe_sha256,'')='' AND lower(coalesce(process_name,''))=? AND (lower(coalesce(exe,''))=? OR coalesce(exe,'')=''))
                  )''', params)]
        for old in rows:
            result = self.merge_or_rename_traffic_flow(old.get('flow_key'), key, proc, record)
            stats[result] = stats.get(result, 0) + 1
        return stats

    def upsert_traffic(self, row):
        transfer = dict(row.get('transfer') or {})
        if not transfer.get('measured'):
            return False
        try:
            up = max(0, int(transfer.get('bytes_up') or 0))
            down = max(0, int(transfer.get('bytes_down') or 0))
        except Exception:
            return False
        proc = row.get('process') or {}
        now = nowiso()
        key = row.get('traffic_flow_key') or (traffic_flow_key(row) if traffic_flow_key else None)
        if not key:
            return False
        raw_up, raw_down = up, down
        rolled_up = rolled_down = 0
        with self.lock:
            state = self.db.execute('select rolled_bytes_up,rolled_bytes_down from traffic_rollup_state where flow_key=?', (key,)).fetchone()
        if state:
            rolled_up, rolled_down = int(state['rolled_bytes_up'] or 0), int(state['rolled_bytes_down'] or 0)
            if raw_up < rolled_up or raw_down < rolled_down:
                rolled_up = rolled_down = 0
            up = max(0, raw_up - rolled_up)
            down = max(0, raw_down - rolled_down)
        transfer['raw_cumulative_bytes_up'] = raw_up
        transfer['raw_cumulative_bytes_down'] = raw_down
        transfer['rolled_bytes_up'] = rolled_up
        transfer['rolled_bytes_down'] = rolled_down
        transfer['bytes_up'] = up
        transfer['bytes_down'] = down
        transfer['total_bytes'] = up + down
        if rolled_up or rolled_down:
            transfer['unrolled_delta_since_daily_rollup'] = True
        record = dict(row)
        record['transfer'] = transfer
        try:
            self.migrate_unattributed_traffic_flows(row, key, record)
        except Exception:
            pass
        vals = (
            key, now, now, row.get('protocol'), row.get('local_host') or '', int(row.get('local_port') or 0),
            row.get('remote_host') or '', int(row.get('remote_port') or 0), row.get('direction') or '',
            int(row.get('pid') or proc.get('pid') or 0), proc.get('name') or row.get('process_name') or '',
            proc.get('exe') or row.get('exe') or '', proc.get('exe_sha256') or row.get('exe_sha256') or '',
            up, down, transfer.get('measurement_source') or '', transfer.get('measurement_scope') or '',
            1 if transfer.get('complete') else 0, 1, jdump(record),
        )
        with self.lock, self.db:
            self.db.execute('''INSERT INTO traffic_stats
                (flow_key,first_seen,last_seen,protocol,local_host,local_port,remote_host,remote_port,direction,pid,process_name,exe,exe_sha256,bytes_up,bytes_down,measurement_source,measurement_scope,measurement_complete,sample_count,json)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(flow_key) DO UPDATE SET
                    last_seen=excluded.last_seen,
                    process_name=CASE WHEN excluded.process_name<>'' THEN excluded.process_name ELSE process_name END,
                    exe=CASE WHEN excluded.exe<>'' THEN excluded.exe ELSE exe END,
                    exe_sha256=CASE WHEN excluded.exe_sha256<>'' THEN excluded.exe_sha256 ELSE exe_sha256 END,
                    bytes_up=max(bytes_up,excluded.bytes_up),
                    bytes_down=max(bytes_down,excluded.bytes_down),
                    measurement_source=excluded.measurement_source,
                    measurement_scope=excluded.measurement_scope,
                    measurement_complete=excluded.measurement_complete,
                    sample_count=sample_count+1,
                    json=excluded.json''', vals)
        return True

    def rollup_traffic_daily(self, cutoff_s, retention_days=30):
        if not traffic_daily_category_key:
            return {'enabled': False, 'error': 'traffic_daily_helpers_unavailable'}
        now = nowiso()
        stats = {'enabled': True, 'cutoff': cutoff_s, 'detail_rows_truncated': 0, 'daily_rows_upserted': 0,
                 'bytes_up': 0, 'bytes_down': 0, 'ts': now}
        with self.lock, self.db:
            rows = [dict(r) for r in self.db.execute('select * from traffic_stats where last_seen<? order by last_seen', (cutoff_s,))]
            if not rows:
                return stats
            groups = {}
            for r in rows:
                row = {
                    'protocol': r.get('protocol'), 'remote_host': r.get('remote_host'), 'remote_port': r.get('remote_port'),
                    'direction': r.get('direction'), 'process_name': r.get('process_name'), 'exe': r.get('exe'),
                    'exe_sha256': r.get('exe_sha256'), 'measurement_source': r.get('measurement_source'),
                    'process': {'name': r.get('process_name'), 'exe': r.get('exe'), 'exe_sha256': r.get('exe_sha256')},
                }
                cat = traffic_daily_category_key(row)
                day = str(r.get('last_seen') or r.get('first_seen') or now)[:10]
                gkey = (day, cat)
                g = groups.setdefault(gkey, {
                    'day': day, 'category_key': cat, 'protocol': r.get('protocol'), 'remote_host': r.get('remote_host'),
                    'remote_port': int(r.get('remote_port') or 0), 'direction': r.get('direction'),
                    'process_name': r.get('process_name'), 'exe': r.get('exe'), 'exe_sha256': r.get('exe_sha256'),
                    'endpoint_scope': endpoint_scope(r.get('remote_host')) if endpoint_scope else 'unknown',
                    'service_category': service_category(r.get('protocol'), r.get('remote_port')) if service_category else 'unknown',
                    'process_category': process_category(r.get('process_name'), r.get('exe')) if process_category else 'unknown',
                    'measurement_source': r.get('measurement_source'), 'bytes_up': 0, 'bytes_down': 0,
                    'flow_keys': set(), 'sample_count': 0, 'detail_rows': 0,
                    'first_seen': str(r.get('first_seen') or now), 'last_seen': str(r.get('last_seen') or now),
                })
                up, down = int(r.get('bytes_up') or 0), int(r.get('bytes_down') or 0)
                g['bytes_up'] += up; g['bytes_down'] += down
                g['sample_count'] += int(r.get('sample_count') or 0)
                g['detail_rows'] += 1; g['flow_keys'].add(str(r.get('flow_key')))
                g['first_seen'] = min(g['first_seen'], str(r.get('first_seen') or g['first_seen']))
                g['last_seen'] = max(g['last_seen'], str(r.get('last_seen') or g['last_seen']))
                stats['bytes_up'] += up; stats['bytes_down'] += down
            for g in groups.values():
                flow_keys = sorted(g.pop('flow_keys'))
                detail_rows = int(g.pop('detail_rows'))
                payload = dict(g)
                payload.update({
                    'flow_count': len(flow_keys), 'sample_count': g['sample_count'], 'detail_rows_truncated': detail_rows,
                    'source_flow_keys': flow_keys[:100], 'source_flow_keys_truncated': len(flow_keys) > 100,
                    'aggregation': 'daily_categorical_rollup', 'caveat': 'bytes are unrolled cumulative payload deltas attributed to the UTC day of last_seen; they are not packet/header totals or exact per-day wire usage',
                })
                vals = (
                    g['day'], g['category_key'], g['protocol'], g['remote_host'], g['remote_port'], g['direction'],
                    g['process_name'], g['exe'], g['exe_sha256'], g['endpoint_scope'], g['service_category'],
                    g['process_category'], g['measurement_source'], g['bytes_up'], g['bytes_down'],
                    g['bytes_up'] + g['bytes_down'], len(flow_keys), g['sample_count'], detail_rows,
                    g['first_seen'], g['last_seen'], now, now, 'last_seen_utc', jdump(payload),
                )
                self.db.execute('''INSERT INTO traffic_daily
                    (day,category_key,protocol,remote_host,remote_port,direction,process_name,exe,exe_sha256,endpoint_scope,service_category,process_category,measurement_source,bytes_up,bytes_down,total_bytes,flow_count,sample_count,detail_rows_truncated,first_seen,last_seen,first_rollup_ts,last_rollup_ts,day_basis,json)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(day,category_key) DO UPDATE SET
                        bytes_up=bytes_up+excluded.bytes_up,
                        bytes_down=bytes_down+excluded.bytes_down,
                        total_bytes=total_bytes+excluded.total_bytes,
                        flow_count=flow_count+excluded.flow_count,
                        sample_count=sample_count+excluded.sample_count,
                        detail_rows_truncated=detail_rows_truncated+excluded.detail_rows_truncated,
                        first_seen=min(first_seen,excluded.first_seen),
                        last_seen=max(last_seen,excluded.last_seen),
                        last_rollup_ts=excluded.last_rollup_ts,
                        json=excluded.json''', vals)
                stats['daily_rows_upserted'] += 1
                for fk in flow_keys:
                    r = next((x for x in rows if str(x.get('flow_key')) == fk), None)
                    if not r:
                        continue
                    up, down = int(r.get('bytes_up') or 0), int(r.get('bytes_down') or 0)
                    self.db.execute('''INSERT INTO traffic_rollup_state(flow_key,rolled_bytes_up,rolled_bytes_down,rollup_count,first_rollup_ts,last_rollup_ts)
                        VALUES(?,?,?,?,?,?)
                        ON CONFLICT(flow_key) DO UPDATE SET
                            rolled_bytes_up=rolled_bytes_up+excluded.rolled_bytes_up,
                            rolled_bytes_down=rolled_bytes_down+excluded.rolled_bytes_down,
                            rollup_count=rollup_count+1,
                            last_rollup_ts=excluded.last_rollup_ts''', (fk, up, down, 1, now, now))
                self.db.executemany('delete from traffic_stats where flow_key=?', [(fk,) for fk in flow_keys])
                stats['detail_rows_truncated'] += detail_rows
        if int(retention_days or 0) > 0:
            oldest_day = (dt.datetime.now(UTC) - dt.timedelta(days=int(retention_days))).date().isoformat()
            with self.lock, self.db:
                stats['daily_rows_expired'] = self.db.execute('delete from traffic_daily where day<?', (oldest_day,)).rowcount
                stats['rollup_state_rows_expired'] = self.db.execute("delete from traffic_rollup_state where coalesce(last_rollup_ts,first_rollup_ts,'')<>'' AND coalesce(last_rollup_ts,first_rollup_ts,'')<?", (oldest_day,)).rowcount
            stats['retention_days'] = int(retention_days)
        return stats

    @staticmethod
    def backend_event_values(obj, category_key=None):
        proc = obj.get('process') or {}
        sock = obj.get('socket') or {}
        return (obj.get('ts'), nowiso(), obj.get('source'), obj.get('event_type'),
                obj.get('pid') or proc.get('pid') or 0, proc.get('name'), sock.get('remote'), category_key, jdump(obj))

    @staticmethod
    def retention_day(ts):
        return str(ts or '')[:10] or 'unknown'

    @staticmethod
    def retention_row_id(row):
        try:
            return int(row.get('retention_rowid') or row.get('rowid') or row.get('id') or 0)
        except Exception:
            return 0

    @staticmethod
    def sample_retention_value(values, value, limit=8):
        if value in (None, '', 0):
            return
        if value not in values and len(values) < limit:
            values.append(value)

    def aggregate_retention_batch(self, table, rows, group_keys=None):
        if not rows:
            return 0
        if table == 'events':
            return self.aggregate_event_retention(rows, group_keys)
        if table == 'backend_events':
            return self.aggregate_backend_event_retention(rows, group_keys)
        if table == 'sockets':
            return self.aggregate_socket_retention(rows, group_keys)
        return None

    def aggregate_event_retention(self, rows, group_keys=None):
        groups = {}
        for row in rows:
            ts = str(row.get('ts') or '')
            key = (self.retention_day(ts), str(row.get('event') or ''), str(row.get('severity') or ''),
                   str(row.get('primary_category') or ''), str(row.get('primary_kind') or ''), str(row.get('host') or ''))
            if group_keys is not None:
                group_keys.add(key)
            rid = self.retention_row_id(row)
            g = groups.setdefault(key, {'row_count': 0, 'first_ts': ts, 'last_ts': ts, 'first_row_id': rid,
                                        'last_row_id': rid, 'object_key_samples': []})
            g['row_count'] += 1
            g['first_ts'] = min(g['first_ts'] or ts, ts)
            g['last_ts'] = max(g['last_ts'] or ts, ts)
            g['first_row_id'] = min(g['first_row_id'] or rid, rid)
            g['last_row_id'] = max(g['last_row_id'] or rid, rid)
            self.sample_retention_value(g['object_key_samples'], row.get('object_key'))
        for key, g in groups.items():
            day, event, severity, category, kind, host = key
            meta = {'aggregation': 'pre_prune_daily_event', 'object_key_samples': g['object_key_samples'],
                    'rollup_ts': nowiso(), 'detail_locator': 'compressed events-*.jsonl.gz archives by UTC date and first/last timestamp'}
            self.db.execute('''INSERT INTO event_retention_daily
                (day,event,severity,primary_category,primary_kind,host,row_count,first_ts,last_ts,first_row_id,last_row_id,json)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(day,event,severity,primary_category,primary_kind,host) DO UPDATE SET
                    row_count=row_count+excluded.row_count,
                    first_ts=min(first_ts,excluded.first_ts),last_ts=max(last_ts,excluded.last_ts),
                    first_row_id=min(first_row_id,excluded.first_row_id),last_row_id=max(last_row_id,excluded.last_row_id),
                    json=excluded.json''',
                (day, event, severity, category, kind, host, g['row_count'], g['first_ts'], g['last_ts'],
                 g['first_row_id'], g['last_row_id'], jdump(meta)))
        return len(groups)

    def aggregate_backend_event_retention(self, rows, group_keys=None):
        groups = {}
        for row in rows:
            try:
                obj = json.loads(row.get('json') or '{}')
            except Exception:
                obj = {}
            proc = obj.get('process') or {}
            parent = proc.get('parent') or {}
            sock = obj.get('socket') or {}
            remote_value = row.get('remote') or sock.get('remote') or ''
            remote_host, remote_port = split_ep(remote_value)
            if not remote_host:
                remote_host = str(sock.get('destination_ip') or sock.get('remote_host') or '')
            try:
                remote_port = int(remote_port or sock.get('destination_port') or sock.get('remote_port') or 0)
            except Exception:
                remote_port = 0
            explicit_direction = str(sock.get('direction') or obj.get('direction') or '').lower()
            if explicit_direction in ('inbound', 'outbound'):
                direction = explicit_direction
            else:
                initiated = str(sock.get('initiated') or '').lower()
                if initiated == 'true':
                    direction = 'outbound'
                elif initiated == 'false':
                    direction = 'inbound'
                elif sock or remote_host or remote_port:
                    direction = infer_direction({'local_port': sock.get('source_port') or 0, 'remote_port': remote_port, 'status': sock.get('status') or ''})
                else:
                    direction = ''
            ts = str(row.get('ts') or obj.get('ts') or '')
            process_name = str(row.get('process_name') or proc.get('name') or '')
            exe_sha256 = str(proc.get('exe_sha256') or '')
            event_type = str(row.get('event_type') or obj.get('event_type') or '')
            key = (self.retention_day(ts), str(row.get('source') or obj.get('source') or ''), event_type,
                   process_name, exe_sha256, canonical_ip(remote_host), remote_port or -1,
                   str(sock.get('protocol') or obj.get('protocol') or ''), direction, str(row.get('category_key') or ''))
            if group_keys is not None:
                group_keys.add(key)
            rid = self.retention_row_id(row)
            g = groups.setdefault(key, {'row_count': 0, 'first_ts': ts, 'last_ts': ts, 'first_row_id': rid, 'last_row_id': rid,
                                        'pid_samples': [], 'parent_process_samples': [], 'backend_event_id_samples': [], 'exe_samples': []})
            g['row_count'] += 1
            g['first_ts'] = min(g['first_ts'] or ts, ts)
            g['last_ts'] = max(g['last_ts'] or ts, ts)
            g['first_row_id'] = min(g['first_row_id'] or rid, rid)
            g['last_row_id'] = max(g['last_row_id'] or rid, rid)
            self.sample_retention_value(g['pid_samples'], int(row.get('pid') or proc.get('pid') or 0))
            self.sample_retention_value(g['parent_process_samples'], parent.get('name'))
            self.sample_retention_value(g['backend_event_id_samples'], obj.get('backend_event_id'))
            self.sample_retention_value(g['exe_samples'], proc.get('exe'))
        for key, g in groups.items():
            day, source, event_type, process_name, exe_sha256, remote_host, remote_port, protocol, direction, category_key = key
            meta = {'aggregation': 'pre_prune_daily_backend_event', 'pid_samples': g['pid_samples'],
                    'parent_process_samples': g['parent_process_samples'], 'backend_event_id_samples': g['backend_event_id_samples'],
                    'exe_samples': g['exe_samples'],
                    'rollup_ts': nowiso(), 'detail_locator': 'compressed backend spool archives and events-*.jsonl.gz by UTC date and first/last timestamp'}
            self.db.execute('''INSERT INTO backend_event_retention_daily
                (day,source,event_type,process_name,exe_sha256,remote_host,remote_port,protocol,direction,category_key,row_count,first_ts,last_ts,first_row_id,last_row_id,json)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(day,source,event_type,process_name,exe_sha256,remote_host,remote_port,protocol,direction,category_key) DO UPDATE SET
                    row_count=row_count+excluded.row_count,
                    first_ts=min(first_ts,excluded.first_ts),last_ts=max(last_ts,excluded.last_ts),
                    first_row_id=min(first_row_id,excluded.first_row_id),last_row_id=max(last_row_id,excluded.last_row_id),
                    json=excluded.json''',
                (day, source, event_type, process_name, exe_sha256, remote_host, remote_port, protocol, direction, category_key,
                 g['row_count'], g['first_ts'], g['last_ts'], g['first_row_id'], g['last_row_id'], jdump(meta)))
        return len(groups)

    def aggregate_socket_retention(self, rows, group_keys=None):
        groups = {}
        for row in rows:
            remote_host, remote_port = split_ep(row.get('remote'))
            local_host, local_port = split_ep(row.get('local'))
            direction = infer_direction({'status': row.get('status'), 'local_port': local_port, 'remote_port': remote_port})
            first_seen = str(row.get('first_seen') or '')
            last_seen = str(row.get('last_seen') or first_seen)
            key = (self.retention_day(last_seen or first_seen), str(row.get('protocol') or ''), str(row.get('status') or ''),
                   str(row.get('process_name') or ''), str(row.get('exe_sha256') or ''), canonical_ip(remote_host),
                   int(remote_port or 0) or -1, direction)
            if group_keys is not None:
                group_keys.add(key)
            socket_key = str(row.get('socket_key') or '')
            g = groups.setdefault(key, {'row_count': 0, 'first_seen': first_seen, 'last_seen': last_seen,
                                        'first_socket_key': socket_key, 'last_socket_key': socket_key, 'local_endpoint_samples': []})
            g['row_count'] += 1
            g['first_seen'] = min(g['first_seen'] or first_seen, first_seen)
            g['last_seen'] = max(g['last_seen'] or last_seen, last_seen)
            if not g['first_socket_key']:
                g['first_socket_key'] = socket_key
            g['last_socket_key'] = socket_key or g['last_socket_key']
            self.sample_retention_value(g['local_endpoint_samples'], row.get('local'))
        for key, g in groups.items():
            day, protocol, status, process_name, exe_sha256, remote_host, remote_port, direction = key
            meta = {'aggregation': 'pre_prune_daily_socket', 'local_endpoint_samples': g['local_endpoint_samples'],
                    'rollup_ts': nowiso(), 'detail_locator': 'compressed events-*.jsonl.gz archives by UTC date and first/last timestamp'}
            self.db.execute('''INSERT INTO socket_retention_daily
                (day,protocol,status,process_name,exe_sha256,remote_host,remote_port,direction,row_count,first_seen,last_seen,first_socket_key,last_socket_key,json)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(day,protocol,status,process_name,exe_sha256,remote_host,remote_port,direction) DO UPDATE SET
                    row_count=row_count+excluded.row_count,
                    first_seen=min(first_seen,excluded.first_seen),last_seen=max(last_seen,excluded.last_seen),
                    last_socket_key=excluded.last_socket_key,json=excluded.json''',
                (day, protocol, status, process_name, exe_sha256, remote_host, remote_port, direction, g['row_count'],
                 g['first_seen'], g['last_seen'], g['first_socket_key'], g['last_socket_key'], jdump(meta)))
        return len(groups)

    def prune_retention_aggregates(self, aggregate_cutoff_day):
        stats = {}
        for table in ('event_retention_daily', 'backend_event_retention_daily', 'socket_retention_daily'):
            stats[table] = int(self.db.execute('DELETE FROM %s WHERE day<?' % table, (aggregate_cutoff_day,)).rowcount or 0)
        return stats
    def insert_backend_event(self, obj, category_key=None):
        with self.lock, self.db:
            self.db.execute('''INSERT INTO backend_events
                (ts,ingested_ts,source,event_type,pid,process_name,remote,category_key,json)
                VALUES(?,?,?,?,?,?,?,?,?)''', self.backend_event_values(obj, category_key))

    def insert_backend_events(self, rows):
        vals = [self.backend_event_values(obj, category_key) for obj, category_key in rows]
        if not vals:
            return 0
        with self.lock, self.db:
            self.db.executemany('''INSERT INTO backend_events
                (ts,ingested_ts,source,event_type,pid,process_name,remote,category_key,json)
                VALUES(?,?,?,?,?,?,?,?,?)''', vals)
        return len(vals)

    def get_category(self, cid):
        with self.lock:
            row = self.db.execute('SELECT * FROM categories WHERE category_id=?', (cid,)).fetchone()
        return dict(row) if row else None

    def add_category(self, kind, descriptor, trusted=False):
        cid = cat_id(kind, descriptor)
        now = nowiso()
        with self.lock, self.db:
            self.db.execute('''INSERT OR IGNORE INTO categories
                (category_id,kind,descriptor,first_seen,last_seen,sightings,trusted,host)
                VALUES(?,?,?,?,?,?,?,?)''',
                (cid, kind, canon(descriptor), now, now, 0, 1 if trusted else 0, socket.gethostname()))
        return cid

    def touch_category(self, cid):
        with self.lock, self.db:
            self.db.execute('UPDATE categories SET last_seen=?,sightings=sightings+1 WHERE category_id=?', (nowiso(), cid))

    def touch_categories(self, counts):
        rows = [(nowiso(), int(count), cid) for cid, count in counts.items() if int(count or 0) > 0]
        if not rows:
            return 0
        with self.lock, self.db:
            self.db.executemany('UPDATE categories SET last_seen=?,sightings=sightings+? WHERE category_id=?', rows)
        return len(rows)

    def category_count(self):
        with self.lock:
            return int(self.db.execute('SELECT count(*) FROM categories').fetchone()[0])

    def has_categories(self):
        # Existence probe for hot paths: a full count(*) scans the whole table
        # (100k+ rows in production) while the zero/nonzero answer only needs
        # one index probe.
        with self.lock:
            return bool(self.db.execute('SELECT 1 FROM categories LIMIT 1').fetchone())

    def close(self):
        with self.lock:
            self.db.close()


class Sentinel:
    def __init__(self, root, debug=False):
        self.root = Path(root)
        self.logdir = self.root / 'logs'
        self.basedir = self.root / 'baseline'
        self.logdir.mkdir(parents=True, exist_ok=True)
        self.basedir.mkdir(parents=True, exist_ok=True)
        self.debug = debug
        self.proccache = {}
        self.hashcache = {}
        self.ipcache = {}
        self.service_resolver = ServiceResolver() if ServiceResolver is not None else None
        self.last_deep = 0
        self.cfg = self.load_json(self.root / 'config.json', {})
        self.interval = float(self.cfg.get('interval_seconds', 2.0))
        self.deep_interval = float(self.cfg.get('deep_interval_seconds', 300))
        self.log_closed = bool(self.cfg.get('log_closed', False))
        self.log_exact_socket_new = bool(self.cfg.get('log_exact_socket_new', False))
        self.novelty_threshold = int(self.cfg.get('novelty_threshold', 35))
        self.statefile = self.basedir / 'state.json'
        self.spooldir = self.root / 'spool'
        self.spooldir.mkdir(parents=True, exist_ok=True)
        sqlite_slow_cfg = self.cfg.get('sqlite_slow_queries') if isinstance(self.cfg.get('sqlite_slow_queries'), dict) else {}
        self.sink = SQLiteSink(self.logdir / 'sentineldiff.sqlite', debug=debug,
                               slow_query_settings=sqlite_slow_cfg,
                               slow_query_log_path=self.logdir / 'sqlite-slow-queries.jsonl')
        self.database_selection = db_backend.configured_backend_selection(self.cfg) if db_backend else {'collector_backend': 'sqlite', 'fleet_mirror_backend': 'postgresql'}
        self.postgres_mirror = postgres_mirror.PostgresMirrorManager(self.root, self.sink, self.cfg) if postgres_mirror else None
        if self.postgres_mirror:
            try:
                self.postgres_mirror.install_capture()
            except Exception as e:
                print('postgres mirror capture error:', type(e).__name__ + ':' + str(e), file=sys.stderr)
        self.adaptive = bool(self.cfg.get('adaptive_polling', True))
        self.heightened_until = 0.0
        self.heightened_reason = None
        self.last_novel_monotonic = time.time()
        self.backend_seen = {}
        self.integrity_file = self.basedir / 'self-integrity.json'
        self.integrity_alerted = set()
        self.packet_probe_threads = []
        self.packet_probe_state_file = self.basedir / 'packet-probes.json'
        self.packet_ring = None
        self.packet_ring_thread = None
        self.packet_ring_error = None
        self.packet_probe_module = None
        self.control_file = self.basedir / 'collector-control.json'
        self.control_paused = False
        self.control_error_reported = False
        traffic_cfg = self.cfg.get('traffic_stats') if isinstance(self.cfg.get('traffic_stats'), dict) else {}
        self.traffic_stats_enabled = bool(traffic_cfg.get('enabled', True))
        self.windows_estats_enabled = bool(traffic_cfg.get('windows_estats_enabled', True))
        self.windows_estats = WindowsTcpEstats() if self.windows_estats_enabled and WindowsTcpEstats else None
        self.windows_estats_fast_interval = float(traffic_cfg.get('windows_estats_fast_enable_seconds', 0.1))
        self.fast_estats_thread = None
        self.traffic_error_reported = False
        self.traffic_daily_enabled = bool(traffic_cfg.get('daily_rollup_enabled', True))
        self.traffic_rollup_interval = float(traffic_cfg.get('daily_rollup_interval_seconds', 300))
        self.traffic_detail_retention_hours = float(traffic_cfg.get('detail_retention_hours', 24))
        self.last_traffic_rollup = 0.0
        attribution_cfg = self.cfg.get('short_lived_attribution') if isinstance(self.cfg.get('short_lived_attribution'), dict) else {}
        self.short_attribution_enabled = bool(attribution_cfg.get('enabled', True))
        self.short_attribution_interval = float(attribution_cfg.get('interval_seconds', 30))
        self.short_attribution_scan_limit = int(attribution_cfg.get('scan_limit', 512))
        self.short_attribution_update_limit = int(attribution_cfg.get('update_limit', 256))
        self.process_create_fallback_enabled = bool(attribution_cfg.get('process_create_fallback_enabled', True))
        self.process_create_fallback_max_age = float(attribution_cfg.get('process_create_max_age_seconds', 30))
        self.process_attr_cache = {}
        self.process_attr_cache_max_entries = int(attribution_cfg.get('process_cache_max_entries', 4096))
        self.process_attr_cache_per_pid = int(attribution_cfg.get('process_cache_per_pid', 8))
        self.last_traffic_attribution_backfill = 0.0
        rotation_cfg = self.cfg.get('log_rotation') if isinstance(self.cfg.get('log_rotation'), dict) else {}
        self.log_rotation_enabled = bool(rotation_cfg.get('enabled', True))
        self.log_rotation_interval = float(rotation_cfg.get('interval_seconds', 300))
        self.log_rotation_max_bytes = int(rotation_cfg.get('max_file_bytes', 8 * 1024 * 1024))
        self.log_rotation_retention_days = int(rotation_cfg.get('retention_days', 30))
        self.log_rotation_compresslevel = int(rotation_cfg.get('compresslevel', 6))
        self.last_log_rotation = 0.0
        activity_cfg = self.cfg.get('process_activity') if isinstance(self.cfg.get('process_activity'), dict) else {}
        self.process_activity_enabled = bool(activity_cfg.get('enabled', True))
        self.process_activity_ttl = float(activity_cfg.get('snapshot_ttl_seconds', 2.0))
        self.window_activity_snapshot = None
        self.window_activity_snapshot_at = 0.0
        integrity_cfg = self.cfg.get('process_integrity') if isinstance(self.cfg.get('process_integrity'), dict) else {}
        self.process_integrity_enabled = bool(integrity_cfg.get('enabled', True))
        self.process_integrity_interval = float(integrity_cfg.get('interval_seconds', 900))
        self.process_integrity_settings = dict(integrity_cfg)
        self.last_process_integrity = 0.0
        self.process_integrity_state_file = self.basedir / 'process-integrity-findings.json'
        perf_cfg = self.cfg.get('performance') if isinstance(self.cfg.get('performance'), dict) else {}
        self.async_event_ingest_enabled = bool(perf_cfg.get('async_event_ingest_enabled', True))
        self.event_writer_batch_size = max(1, int(perf_cfg.get('event_writer_batch_size', 128)))
        self.event_writer_queue_max = max(128, int(perf_cfg.get('event_writer_queue_max', 8192)))
        self.event_queue = queue.Queue(maxsize=self.event_writer_queue_max) if self.async_event_ingest_enabled else None
        self.event_writer_thread = None
        self.event_writer_stop = threading.Event()
        self.event_writer_overflow_sync = 0
        self.async_event_severities = set(perf_cfg.get('async_event_severities') or ['trace', 'debug', 'notice'])
        self.maintenance_enabled = bool(perf_cfg.get('maintenance_worker_enabled', True))
        self.maintenance_thread = None
        self.maintenance_stop = threading.Event()
        self.maintenance_worker_interval = max(0.5, float(perf_cfg.get('maintenance_worker_interval_seconds', 1.0)))
        dovecot_cfg = self.cfg.get('dovecot_monitor') if isinstance(self.cfg.get('dovecot_monitor'), dict) else {}
        self.dovecot_monitor_enabled = bool(dovecot_cfg.get('enabled', True))
        self.dovecot_monitor_interval = max(15.0, float(dovecot_cfg.get('interval_seconds', 60)))
        self.last_dovecot_monitor = 0.0
        self.dovecot_monitor = None
        if self.dovecot_monitor_enabled and dovecot_monitor and platform.system().lower() == 'linux':
            self.dovecot_monitor = dovecot_monitor.DovecotMonitor(self.root, emit_event=self.logline, debug=debug)
        self.state_snapshot_interval = max(15.0, float(perf_cfg.get('state_snapshot_interval_seconds', 300)))
        self.state_snapshot_min_interval = max(0.0, float(perf_cfg.get('state_snapshot_min_interval_seconds', 5.0)))
        self.heartbeat_interval = max(0.5, float(perf_cfg.get('heartbeat_interval_seconds', 2.0)))
        self.last_heartbeat_write = 0.0
        self.heartbeat_file = self.basedir / 'collector-heartbeat.json'
        self.socket_state_memory = None
        self.last_state_snapshot_write = 0.0
        self.backend_health_cache = None
        self.backend_health_cache_at = 0.0
        self.backend_health_cache_ttl = max(0.25, float(perf_cfg.get('backend_health_cache_seconds', 1.0)))
        self.traffic_write_min_interval = max(0.0, float(perf_cfg.get('traffic_write_min_interval_seconds', 10.0)))
        self.traffic_unchanged_write_interval = max(30.0, float(perf_cfg.get('traffic_unchanged_write_interval_seconds', 300.0)))
        self.traffic_write_cache = {}
        self.traffic_write_stats = {'writes': 0, 'coalesced': 0}
        self.category_presence_cache = set()
        self.category_touch_pending = {}
        self.category_touch_interval = max(5.0, float(perf_cfg.get('category_touch_interval_seconds', 30.0)))
        self.category_touch_batch = max(32, int(perf_cfg.get('category_touch_batch', 512)))
        self.last_category_touch_flush = 0.0
        self.traffic_write_cache_max = max(1024, int(perf_cfg.get('traffic_write_cache_max_entries', 20000)))
        self.spool_read_chunk_bytes = max(65536, int(perf_cfg.get('spool_read_chunk_bytes', 4 * 1024 * 1024)))
        retention_cfg = self.cfg.get('storage_retention') if isinstance(self.cfg.get('storage_retention'), dict) else {}
        self.storage_retention_enabled = bool(retention_cfg.get('enabled', True))
        self.storage_retention_interval = max(300.0, float(retention_cfg.get('interval_seconds', 3600)))
        self.storage_retention_dry_run = bool(retention_cfg.get('dry_run', False))
        self.low_severity_event_hours = float(retention_cfg.get('low_severity_event_hours', 24))
        self.backend_process_create_hours = float(retention_cfg.get('backend_process_create_hours', 48))
        self.backend_network_connect_hours = float(retention_cfg.get('backend_network_connect_hours', 72))
        self.inactive_socket_days = float(retention_cfg.get('inactive_socket_days', 7))
        self.low_traffic_inactive_days = float(retention_cfg.get('low_traffic_inactive_days', 7))
        self.low_traffic_lru_bytes = int(retention_cfg.get('low_traffic_lru_bytes', 65536))
        self.storage_retention_batch = max(100, int(retention_cfg.get('max_delete_per_table', 5000)))
        self.storage_retention_delete_chunk = max(1, min(self.storage_retention_batch, int(retention_cfg.get('delete_chunk_rows', 500))))
        self.retention_aggregate_before_prune = bool(retention_cfg.get('aggregate_before_prune', True))
        self.retention_aggregate_days = max(1.0, float(retention_cfg.get('aggregate_retention_days', 90)))
        self.persist_trace_context_sqlite = bool(retention_cfg.get('persist_trace_context_sqlite', True))
        self.last_storage_retention = 0.0
        spool_cfg = self.cfg.get('spool_retention') if isinstance(self.cfg.get('spool_retention'), dict) else {}
        self.spool_retention_enabled = bool(spool_cfg.get('enabled', True))
        self.spool_archive_after_seconds = float(spool_cfg.get('archive_after_seconds', 3600))
        self.spool_archive_retention_days = float(spool_cfg.get('archive_retention_days', 7))
        self.spool_compresslevel = int(spool_cfg.get('compresslevel', 6))
        self.spool_retention_interval = max(60.0, float(spool_cfg.get('interval_seconds', 300)))
        self.last_spool_retention = 0.0
        self.last_postgres_mirror_cleanup = 0.0

    def load_json(self, path, default):
        try:
            return json.loads(Path(path).read_text(encoding='utf-8-sig'))
        except Exception:
            return default

    def save_json(self, path, obj):
        Path(path).write_text(json.dumps(obj, indent=2, sort_keys=True))

    def current_socket_state(self):
        if self.socket_state_memory is None:
            old = self.load_json(self.statefile, {})
            sockets = old.get('sockets') if isinstance(old, dict) else {}
            self.socket_state_memory = sockets if isinstance(sockets, dict) else {}
        return self.socket_state_memory

    def write_socket_state(self, snap, force=False):
        now = time.time()
        self.socket_state_memory = snap
        if force and now - self.last_state_snapshot_write < self.state_snapshot_min_interval:
            return False
        if not force and now - self.last_state_snapshot_write < self.state_snapshot_interval:
            return False
        self.save_json(self.statefile, {'ts': nowiso(), 'sockets': snap})
        self.last_state_snapshot_write = now
        return True

    def write_collector_heartbeat(self, profile=None, force=False, paused=False):
        now = time.time()
        if not force and now - self.last_heartbeat_write < self.heartbeat_interval:
            return False
        profile = profile or self.polling_profile()
        row = {
            'ts': nowiso(), 'pid': os.getpid(), 'schema': 1, 'paused': bool(paused),
            'polling': {'mode': profile.get('mode'), 'interval': profile.get('interval'), 'backend_healthy': profile.get('backend_healthy')},
            'socket_state_entries': len(self.socket_state_memory or {}),
            'traffic_write_cache_entries': len(self.traffic_write_cache),
            'traffic_write_stats': dict(self.traffic_write_stats),
            'event_queue_depth': self.event_queue.qsize() if self.event_queue is not None else 0,
            'event_writer_overflow_sync': self.event_writer_overflow_sync,
            'postgres_mirror': {'enabled': bool(self.postgres_mirror and self.postgres_mirror.enabled),
                                'computer_id': (self.postgres_mirror.identity.get('computer_id') if self.postgres_mirror and self.postgres_mirror.enabled else None),
                                'target_count': len(self.postgres_mirror.settings.get('targets') or []) if self.postgres_mirror else 0,
                                'workers': len([w for w in self.postgres_mirror.workers if w.is_alive()]) if self.postgres_mirror else 0},
        }
        try:
            self.save_json(self.heartbeat_file, row)
            self.last_heartbeat_write = now
            return True
        except Exception:
            return False

    def start_event_writer(self):
        if self.event_queue is None or (self.event_writer_thread and self.event_writer_thread.is_alive()):
            return
        self.event_writer_stop.clear()
        self.event_writer_thread = threading.Thread(target=self.event_writer_loop, daemon=True, name='sentineldiff-event-writer')
        self.event_writer_thread.start()

    def event_writer_loop(self):
        while not self.event_writer_stop.is_set() or not self.event_queue.empty():
            batch = []
            try:
                batch.append(self.event_queue.get(timeout=0.5))
            except queue.Empty:
                continue
            while len(batch) < self.event_writer_batch_size:
                try:
                    batch.append(self.event_queue.get_nowait())
                except queue.Empty:
                    break
            try:
                self.sink.insert_events(batch)
            except Exception as e:
                print('sqlite async ingest error:', e, file=sys.stderr)
            finally:
                for _ in batch:
                    self.event_queue.task_done()

    def queue_event_insert(self, obj):
        if self.event_queue is None or not (self.event_writer_thread and self.event_writer_thread.is_alive()):
            return False
        if str(obj.get('severity') or '') not in self.async_event_severities:
            return False
        try:
            self.event_queue.put_nowait(obj)
            return True
        except queue.Full:
            self.event_writer_overflow_sync += 1
            return False

    def flush_event_writer(self, timeout=10.0):
        if self.event_queue is None:
            return
        deadline = time.time() + timeout
        while not self.event_queue.empty() and time.time() < deadline:
            time.sleep(0.05)
        if self.event_writer_thread and self.event_writer_thread.is_alive():
            self.event_writer_stop.set()
            self.event_writer_thread.join(timeout=max(0.1, deadline - time.time()))

    def category_known(self, cid):
        if cid in self.category_presence_cache:
            return True
        row = self.sink.get_category(cid)
        if row:
            self.category_presence_cache.add(cid)
            return True
        return False

    def note_category_added(self, cid):
        self.category_presence_cache.add(cid)

    def touch_category_async(self, cid):
        self.category_touch_pending[cid] = int(self.category_touch_pending.get(cid) or 0) + 1
        if len(self.category_touch_pending) >= self.category_touch_batch:
            self.flush_category_touches(force=True)

    def flush_category_touches(self, force=False):
        if not self.category_touch_pending:
            return 0
        now = time.time()
        if not force and now - self.last_category_touch_flush < self.category_touch_interval:
            return 0
        pending = self.category_touch_pending
        self.category_touch_pending = {}
        try:
            count = self.sink.touch_categories(pending)
            self.last_category_touch_flush = now
            return count
        except Exception:
            # Sighting metadata is noncritical; merge the counts back rather than
            # blocking evidence collection on a transient SQLite conflict.
            for cid, count in pending.items():
                self.category_touch_pending[cid] = int(self.category_touch_pending.get(cid) or 0) + count
            return 0

    def traffic_write_decision(self, row, force=False):
        transfer = row.get('transfer') or {}
        if not transfer.get('measured'):
            return None, None, False
        key = traffic_flow_key(row) if traffic_flow_key else str(row.get('key') or '')
        if not key:
            return None, None, False
        proc = row.get('process') or {}
        signature = (
            int(transfer.get('bytes_up_raw') or transfer.get('bytes_up') or 0),
            int(transfer.get('bytes_down_raw') or transfer.get('bytes_down') or 0),
            str(proc.get('name') or ''), str(proc.get('exe') or ''), str(proc.get('exe_sha256') or ''),
            int(row.get('pid') or 0), str(row.get('status') or ''), bool(transfer.get('complete')),
            bool(transfer.get('final_read_after_socket_close')),
        )
        now = time.time()
        entry = self.traffic_write_cache.get(key)
        if force or not entry:
            return key, signature, True
        last_signature, last_write = entry
        interval = self.traffic_write_min_interval if signature != last_signature else self.traffic_unchanged_write_interval
        should_write = now - last_write >= interval
        if not should_write:
            self.traffic_write_stats['coalesced'] += 1
        return key, signature, should_write

    def mark_traffic_written(self, key, signature):
        if not key or signature is None:
            return
        self.traffic_write_cache[key] = (signature, time.time())
        self.traffic_write_stats['writes'] += 1
        if len(self.traffic_write_cache) > self.traffic_write_cache_max:
            excess = len(self.traffic_write_cache) - self.traffic_write_cache_max
            for old_key, _row in sorted(self.traffic_write_cache.items(), key=lambda x: x[1][1])[:excess]:
                self.traffic_write_cache.pop(old_key, None)

    def start_maintenance_worker(self):
        if not self.maintenance_enabled or (self.maintenance_thread and self.maintenance_thread.is_alive()):
            return
        self.maintenance_stop.clear()
        self.last_deep = time.time()
        self.maintenance_thread = threading.Thread(target=self.maintenance_loop, daemon=True, name='sentineldiff-maintenance')
        self.maintenance_thread.start()

    def maintenance_loop(self):
        # Deliberately serialized: maintenance tasks share the SQLite writer lock,
        # so parallel maintenance would increase contention rather than reduce it.
        while not self.maintenance_stop.is_set():
            now = time.time()
            try:
                if self.short_attribution_enabled and now - self.last_traffic_attribution_backfill >= self.short_attribution_interval:
                    self.backfill_short_lived_traffic(False)
                if self.traffic_daily_enabled and now - self.last_traffic_rollup >= self.traffic_rollup_interval:
                    self.rollup_traffic_daily(False)
                if self.log_rotation_enabled and now - self.last_log_rotation >= self.log_rotation_interval:
                    self.rotate_logs(False)
                if self.storage_retention_enabled and now - self.last_storage_retention >= self.storage_retention_interval:
                    self.prune_storage(False)
                if self.spool_retention_enabled and now - self.last_spool_retention >= self.spool_retention_interval:
                    self.last_spool_retention = now
                    self.maintain_spool_archives(False)
                if self.postgres_mirror and self.postgres_mirror.enabled and now - self.last_postgres_mirror_cleanup >= float(self.postgres_mirror.settings.get('outbox_cleanup_seconds', 60)):
                    self.last_postgres_mirror_cleanup = now
                    self.postgres_mirror.cleanup_outbox()
                if self.dovecot_monitor is not None and now - self.last_dovecot_monitor >= self.dovecot_monitor_interval:
                    self.last_dovecot_monitor = now
                    self.dovecot_monitor.run(True)
                if not self.control_paused and now - self.last_deep >= self.deep_interval:
                    self.last_deep = now
                    started = time.time()
                    self.self_integrity(False)
                    self.deep_checks()
                    elapsed = time.time() - started
                    if elapsed > 10:
                        self.logline({'event': 'maintenance_deep_checks_slow', 'severity': 'notice', 'duration_seconds': round(elapsed, 3),
                                      'meaning': 'deep checks were offloaded from the polling loop but remained expensive'})
            except Exception as e:
                try:
                    self.logline({'event': 'maintenance_worker_error', 'severity': 'warning', 'error': type(e).__name__ + ':' + str(e),
                                  'traceback': traceback.format_exc()[-2000:]})
                except Exception:
                    pass
            self.maintenance_stop.wait(self.maintenance_worker_interval)

    @staticmethod
    def iso_ts_value(value):
        try:
            return dt.datetime.fromisoformat(str(value or '').replace('Z', '+00:00')).timestamp()
        except Exception:
            return 0.0

    @staticmethod
    def meaningful_process(proc):
        return bool((proc or {}).get('name') or (proc or {}).get('exe') or (proc or {}).get('exe_sha256'))

    @staticmethod
    def merge_process_fields(dst, src, overwrite=False):
        if not isinstance(dst, dict) or not isinstance(src, dict):
            return dst
        keys = ('name', 'exe', 'cmdline', 'username', 'cwd', 'parent', 'exe_sha256', 'create_time', 'ppid')
        for key in keys:
            value = src.get(key)
            if value in (None, '', []):
                continue
            if overwrite or dst.get(key) in (None, '', []):
                dst[key] = copy.deepcopy(value)
        return dst

    def remember_process_attribution(self, pid, proc, ts=None, source='backend', event_type=''):
        if not self.short_attribution_enabled:
            return
        try:
            pid = int(pid or 0)
        except Exception:
            pid = 0
        if pid <= 0 or not self.meaningful_process(proc):
            return
        slim = {}
        self.merge_process_fields(slim, proc or {}, overwrite=True)
        if not slim:
            return
        entry = {
            'ts': str(ts or nowiso()),
            'source': str(source or 'backend'),
            'event_type': str(event_type or ''),
            'process': slim,
        }
        key = str(pid)
        entries = self.process_attr_cache.setdefault(key, [])
        identity = (slim.get('exe') or '', slim.get('name') or '', slim.get('exe_sha256') or '')
        replaced = False
        for old in entries:
            oldp = old.get('process') or {}
            old_identity = (oldp.get('exe') or '', oldp.get('name') or '', oldp.get('exe_sha256') or '')
            if old_identity == identity and old.get('event_type') == entry['event_type']:
                if self.iso_ts_value(entry['ts']) >= self.iso_ts_value(old.get('ts')):
                    old.update(entry)
                replaced = True
                break
        if not replaced:
            entries.append(entry)
        entries.sort(key=lambda x: self.iso_ts_value(x.get('ts')))
        del entries[:-max(1, self.process_attr_cache_per_pid)]
        total = sum(len(x) for x in self.process_attr_cache.values())
        if total > self.process_attr_cache_max_entries:
            flattened = []
            for pkey, rows in self.process_attr_cache.items():
                for row in rows:
                    flattened.append((self.iso_ts_value(row.get('ts')), pkey, id(row)))
            remove = total - self.process_attr_cache_max_entries
            for _ts, pkey, _ident in sorted(flattened)[:max(0, remove)]:
                rows = self.process_attr_cache.get(pkey) or []
                if rows:
                    rows.pop(0)
                if not rows:
                    self.process_attr_cache.pop(pkey, None)

    def lookup_process_attribution(self, pid, ts=None):
        if not self.short_attribution_enabled:
            return None
        rows = list(self.process_attr_cache.get(str(int(pid or 0))) or [])
        if not rows:
            return None
        target = self.iso_ts_value(ts) if ts else 0.0
        if target:
            before = [x for x in rows if self.iso_ts_value(x.get('ts')) <= target + 1.0]
            rows = before or rows
        creates = [x for x in rows if x.get('event_type') == 'process_create']
        if creates:
            boundary = self.iso_ts_value(creates[-1].get('ts'))
            rows = [x for x in rows if self.iso_ts_value(x.get('ts')) >= boundary]
        # Generation coherence guard: when a pid is recycled and no
        # process_create was captured for the newer generation (spool gaps,
        # polling races), rows from different process generations coexist and
        # the merge below would glue contradictory identities into an
        # impossible composite (the recurring fake-masquerade false positive:
        # system name + userland exe path + unrelated cmdline). Trim to the
        # newest contiguous coherent run keyed on firm exe/hash identity;
        # identity-empty rows are fillers and never contradict.
        conflicts_trimmed = 0
        rows_sorted = sorted(rows, key=lambda x: self.iso_ts_value(x.get('ts')))
        def _firm_ident(row):
            proc = row.get('process') or {}
            exe = proc.get('exe') or ''
            sha = proc.get('exe_sha256') or ''
            return (exe, sha) if (exe or sha) else None
        firm_rows = [x for x in rows_sorted if _firm_ident(x)]
        if len(firm_rows) > 1:
            newest_ident = _firm_ident(firm_rows[-1])
            coherent = []
            broken = False
            for row in reversed(rows_sorted):
                ik = _firm_ident(row)
                if not broken and (ik is None or ik == newest_ident):
                    coherent.append(row)
                else:
                    broken = True
                    conflicts_trimmed += 1
            coherent.reverse()
            if coherent and conflicts_trimmed:
                rows = coherent
        combined = {}
        newest = 0.0
        sources = []
        for entry in sorted(rows, key=lambda x: self.iso_ts_value(x.get('ts'))):
            proc = entry.get('process') or {}
            self.merge_process_fields(combined, proc)
            newest = max(newest, self.iso_ts_value(entry.get('ts')))
            if entry.get('source') not in sources:
                sources.append(entry.get('source'))
        if not combined:
            return None
        return {
            'process': combined,
            'attribution': {
                'source': 'short_lived_process_cache',
                'cache_sources': [x for x in sources if x],
                'cache_entry_count': len(rows),
                'generation_conflicts_trimmed': conflicts_trimmed,
                'attributed_at': nowiso(),
            }
        }

    def consolidate_weak_traffic_identities(self, limit=256):
        stats = {'scanned_groups': 0, 'merged': 0, 'ambiguous': 0, 'errors': 0}
        try:
            with self.sink.lock:
                # Limit the weak/uncertain side before self-joining.  The strong
                # side then uses idx_traffic_flow_identity rather than comparing
                # every traffic row pair in insertion order.
                rows = [dict(r) for r in self.sink.db.execute('''WITH weak AS (
                    SELECT * FROM traffic_stats
                    WHERE coalesce(exe_sha256,'')='' AND coalesce(process_name,'')<>''
                    ORDER BY last_seen DESC LIMIT ?
                )
                SELECT u.flow_key weak_key,u.json weak_json,a.flow_key strong_key,a.json strong_json
                    FROM weak u JOIN traffic_stats a INDEXED BY idx_traffic_flow_identity ON
                      u.protocol=a.protocol AND u.local_host=a.local_host AND u.local_port=a.local_port
                      AND u.remote_host=a.remote_host AND u.remote_port=a.remote_port AND u.pid=a.pid
                      AND u.direction=a.direction AND u.measurement_source=a.measurement_source
                    WHERE u.flow_key<>a.flow_key
                      AND coalesce(a.exe_sha256,'')<>''
                      AND lower(u.process_name)=lower(coalesce(a.process_name,''))
                      AND (lower(coalesce(u.exe,''))=lower(coalesce(a.exe,'')) OR coalesce(u.exe,'')='')
                    ORDER BY u.last_seen DESC''', (int(limit or 256),))]
            groups = {}
            for row in rows:
                groups.setdefault(row.get('weak_key'), []).append(row)
            stats['scanned_groups'] = len(groups)
            for weak_key, matches in groups.items():
                strong_keys = {x.get('strong_key') for x in matches}
                if len(strong_keys) != 1:
                    stats['ambiguous'] += 1
                    continue
                row = matches[0]
                try:
                    strong_obj = json.loads(row.get('strong_json') or '{}')
                    weak_obj = json.loads(row.get('weak_json') or '{}')
                    proc = strong_obj.get('process') if isinstance(strong_obj.get('process'), dict) else {}
                    weak_proc = weak_obj.get('process') if isinstance(weak_obj.get('process'), dict) else {}
                    proc = copy.deepcopy(proc)
                    self.merge_process_fields(proc, weak_proc)
                    if weak_proc.get('attribution') and not proc.get('attribution'):
                        proc['attribution'] = copy.deepcopy(weak_proc.get('attribution'))
                    strong_obj['process'] = proc
                    if not self.meaningful_process(proc):
                        stats['ambiguous'] += 1
                        continue
                    result = self.sink.merge_or_rename_traffic_flow(weak_key, row.get('strong_key'), proc, strong_obj)
                    if result in ('merged_duplicate', 'renamed'):
                        stats['merged'] += 1
                except Exception:
                    stats['errors'] += 1
            return stats
        except Exception as e:
            return {'scanned_groups': stats['scanned_groups'], 'merged': stats['merged'],
                    'ambiguous': stats['ambiguous'], 'errors': stats['errors'] + 1, 'error': type(e).__name__ + ':' + str(e)}

    def backfill_short_lived_traffic(self, force=False, limit=None):
        if not self.short_attribution_enabled or not self.traffic_stats_enabled:
            return {'enabled': False, 'updated': 0, 'scanned': 0}
        now = time.time()
        if not force and now - self.last_traffic_attribution_backfill < self.short_attribution_interval:
            return {'enabled': True, 'deferred': True, 'updated': 0, 'scanned': 0}
        self.last_traffic_attribution_backfill = now
        scan_limit = int(limit or self.short_attribution_scan_limit)
        update_limit = int(limit or self.short_attribution_update_limit)
        stats = {'enabled': True, 'scanned': 0, 'candidates': 0, 'updated': 0, 'unresolved': 0,
                 'exact_local_matches': 0, 'pid_remote_matches': 0, 'process_create_time_matches': 0,
                 'renamed_flows': 0, 'merged_duplicate_flows': 0, 'examples': [], 'ts': nowiso()}
        try:
            with self.sink.lock:
                rows = [dict(r) for r in self.sink.db.execute('''SELECT flow_key,pid,protocol,local_host,local_port,remote_host,remote_port,direction,first_seen,last_seen,json
                    FROM traffic_stats
                    WHERE pid>0 AND coalesce(process_name,'') IN ('','unknown')
                    ORDER BY last_seen DESC LIMIT ?''', (scan_limit,))]
            stats['scanned'] = len(rows)
            for row in rows:
                if stats['updated'] >= update_limit:
                    break
                remote = '%s:%s' % (row.get('remote_host') or '', int(row.get('remote_port') or 0))
                with self.sink.lock:
                    candidates = [dict(r) for r in self.sink.db.execute('''SELECT id,ts,pid,process_name,json FROM backend_events
                        WHERE event_type='network_connect' AND pid=? AND remote=? ORDER BY ts DESC LIMIT 8''',
                        (int(row.get('pid') or 0), remote))]
                chosen = None
                chosen_obj = None
                exact = False
                create_fallback = False
                create_obj = None
                if candidates:
                    stats['candidates'] += 1
                    for cand in candidates:
                        try:
                            obj = json.loads(cand.get('json') or '{}')
                        except Exception:
                            continue
                        sock = obj.get('socket') or {}
                        local_match = (str(sock.get('source_ip') or '') == str(row.get('local_host') or '')
                                       and int(sock.get('source_port') or 0) == int(row.get('local_port') or 0))
                        proto = str(sock.get('protocol') or '').lower()
                        proto_match = not proto or proto == str(row.get('protocol') or '').lower()
                        if local_match and proto_match:
                            chosen, chosen_obj, exact = cand, obj, True
                            break
                        if chosen is None:
                            chosen, chosen_obj = cand, obj
                elif self.process_create_fallback_enabled:
                    first_value = self.iso_ts_value(row.get('first_seen') or row.get('last_seen'))
                    last_value = self.iso_ts_value(row.get('last_seen') or row.get('first_seen'))
                    if first_value:
                        with self.sink.lock:
                            creates_near = [dict(r) for r in self.sink.db.execute('''SELECT id,ts,json FROM backend_events
                                WHERE event_type='process_create' AND pid=? ORDER BY ts DESC LIMIT 30''',
                                (int(row.get('pid') or 0),))]
                        best = None
                        best_obj = None
                        best_value = 0.0
                        for cand in creates_near:
                            value = self.iso_ts_value(cand.get('ts'))
                            if value and value <= first_value + 1.0 and first_value - value <= self.process_create_fallback_max_age:
                                try:
                                    best_obj = json.loads(cand.get('json') or '{}')
                                except Exception:
                                    continue
                                best, best_value = cand, value
                                break
                        if best_obj:
                            reused_while_visible = False
                            for cand in creates_near:
                                value = self.iso_ts_value(cand.get('ts'))
                                if value > best_value and value <= max(last_value, first_value) + 1.0:
                                    reused_while_visible = True
                                    break
                            if not reused_while_visible:
                                chosen, chosen_obj = best, best_obj
                                create_fallback = True
                                create_obj = best_obj
                if not chosen_obj:
                    stats['unresolved'] += 1
                    continue
                proc = copy.deepcopy(chosen_obj.get('process') or {})
                if not create_obj:
                    with self.sink.lock:
                        creates = [dict(r) for r in self.sink.db.execute('''SELECT ts,json FROM backend_events
                            WHERE event_type='process_create' AND pid=? AND ts<=? ORDER BY ts DESC LIMIT 1''',
                            (int(row.get('pid') or 0), str(chosen.get('ts') or '')))]
                    if creates:
                        try:
                            create_obj = json.loads(creates[0].get('json') or '{}')
                            self.merge_process_fields(proc, create_obj.get('process') or {})
                        except Exception:
                            create_obj = None
                if not self.meaningful_process(proc):
                    stats['unresolved'] += 1
                    continue
                exe = proc.get('exe') or ''
                if exe and not proc.get('exe_sha256'):
                    if exe not in self.hashcache:
                        self.hashcache[exe] = sha256_file(exe)
                    if self.hashcache.get(exe):
                        proc['exe_sha256'] = self.hashcache[exe]
                try:
                    traffic_obj = json.loads(row.get('json') or '{}')
                except Exception:
                    traffic_obj = {}
                tproc = traffic_obj.get('process') if isinstance(traffic_obj.get('process'), dict) else {}
                merged = copy.deepcopy(tproc)
                if merged.get('process_error') and 'live_process_error' not in merged:
                    merged['live_process_error'] = merged.get('process_error')
                self.merge_process_fields(merged, proc, overwrite=True)
                merged['pid'] = int(row.get('pid') or proc.get('pid') or 0)
                if create_fallback:
                    attribution_source = 'process_create_time_correlation'
                    attribution_confidence = 'pid_time_process_create_within_%ss' % int(self.process_create_fallback_max_age)
                elif exact:
                    attribution_source = 'backend_event_exact_flow'
                    attribution_confidence = 'exact_pid_remote_local_protocol'
                else:
                    attribution_source = 'backend_event_pid_remote'
                    attribution_confidence = 'pid_remote'
                merged['attribution'] = {
                    'source': attribution_source,
                    'confidence': attribution_confidence,
                    'backend_event_id': chosen_obj.get('backend_event_id') or chosen.get('id'),
                    'backend_event_ts': chosen.get('ts'),
                    'process_create_ts': (create_obj or {}).get('ts'),
                    'short_lived_process': True,
                    'attributed_at': nowiso(),
                }
                traffic_obj['process'] = merged
                canonical_key = traffic_flow_key(traffic_obj) if traffic_flow_key else row.get('flow_key')
                flow_result = self.sink.merge_or_rename_traffic_flow(row.get('flow_key'), canonical_key, merged, traffic_obj)
                if flow_result in ('missing', 'same'):
                    with self.sink.lock, self.sink.db:
                        self.sink.db.execute('''UPDATE traffic_stats SET process_name=?,exe=?,exe_sha256=?,json=? WHERE flow_key=?''',
                            (merged.get('name') or '', merged.get('exe') or '', merged.get('exe_sha256') or '', jdump(traffic_obj), row.get('flow_key')))
                elif flow_result == 'renamed':
                    stats['renamed_flows'] += 1
                elif flow_result == 'merged_duplicate':
                    stats['merged_duplicate_flows'] += 1
                stats['updated'] += 1
                if create_fallback:
                    stats['process_create_time_matches'] += 1
                else:
                    stats['exact_local_matches' if exact else 'pid_remote_matches'] += 1
                if len(stats['examples']) < 8:
                    stats['examples'].append({'pid': row.get('pid'), 'remote': remote, 'process_name': merged.get('name'),
                                              'confidence': merged['attribution']['confidence']})
            consolidation = self.consolidate_weak_traffic_identities(update_limit)
            stats['weak_identity_consolidation'] = consolidation
            if stats['updated'] or consolidation.get('merged'):
                self.logline({'event': 'traffic_attribution_backfill', 'severity': 'notice', **stats})
            return stats
        except Exception as e:
            self.logline({'event': 'traffic_attribution_backfill_error', 'severity': 'warning', 'error': type(e).__name__ + ':' + str(e)})
            return {'enabled': True, 'error': type(e).__name__ + ':' + str(e), 'updated': stats.get('updated', 0), 'scanned': stats.get('scanned', 0)}

    def logline(self, obj):
        obj.setdefault('ts', nowiso())
        obj.setdefault('host', socket.gethostname())
        obj.setdefault('tool', 'sentineldiff')
        obj.setdefault('version', VERSION)
        line = jdump(obj)
        fn = self.logdir / ('events-' + dt.datetime.now(UTC).strftime('%Y%m%d') + '.jsonl')
        with fn.open('a', encoding='utf-8') as f:
            f.write(line + '\n')
        if self.debug or obj.get('severity') in ('warning', 'critical'):
            with (self.logdir / 'sentineldiff.log').open('a', encoding='utf-8') as f:
                f.write(line + '\n')
        try:
            # High-volume trace context remains in compressed JSONL archives.  In
            # low-disk mode it is not duplicated into SQLite; novelty, warnings,
            # critical events, and all non-trace evidence are still persisted.
            skip_sqlite = (not self.persist_trace_context_sqlite and obj.get('event') == 'socket_instance_context')
            if not skip_sqlite and not self.queue_event_insert(obj):
                self.sink.insert_event(obj)
        except Exception as e:
            print('sqlite ingest error:', e, file=sys.stderr)


    def backend_health(self):
        now = time.time()
        if self.backend_health_cache is not None and now - self.backend_health_cache_at < self.backend_health_cache_ttl:
            return copy.deepcopy(self.backend_health_cache)
        health = self.load_json(self.basedir / 'backend-health.json', {})
        out = {}
        for source, row in health.items():
            try:
                ts = dt.datetime.fromisoformat(str(row.get('ts', '')).replace('Z', '+00:00')).timestamp()
                out[source] = {'age_seconds': max(0, now - ts), 'healthy': (now - ts) < float(self.cfg.get('backend_stale_seconds', 45)), **row}
            except Exception:
                out[source] = {'age_seconds': None, 'healthy': False, **row}
        self.backend_health_cache = copy.deepcopy(out)
        self.backend_health_cache_at = now
        return out

    def backend_healthy(self):
        return any(x.get('healthy') for x in self.backend_health().values())

    def polling_profile(self):
        """Return adaptive mode/interval. Elevated backends carry the short-lived
        connection burden, so polling can relax when they are healthy. Without a
        backend, polling remains intentionally aggressive."""
        if not self.adaptive:
            return {'mode': 'fixed', 'interval': self.interval, 'log_exact_context': self.log_exact_socket_new}
        now = time.time()
        healthy_backend = self.backend_healthy()
        if now < self.heightened_until:
            critical = self.heightened_reason in ('warning', 'critical')
            return {
                'mode': 'elevated' if critical else 'watch',
                'interval': float(self.cfg.get('elevated_interval_seconds', 0.75 if critical else 1.0)),
                'log_exact_context': True,
                'backend_healthy': healthy_backend,
                'reason': self.heightened_reason
            }
        quiet_after = float(self.cfg.get('quiet_after_seconds', 300))
        quiet_interval = float(self.cfg.get('quiet_interval_backend_seconds' if healthy_backend else 'quiet_interval_no_backend_seconds', 6.0 if healthy_backend else 3.0))
        base_interval = float(self.cfg.get('base_interval_backend_seconds' if healthy_backend else 'base_interval_no_backend_seconds', 3.0 if healthy_backend else 1.5))
        # In practice the service has just run when this is called; quiet mode is
        # entered only after no novelties for quiet_after. If no event timestamp is
        # known, use normal rather than prematurely relaxing.
        last_novel = float(getattr(self, 'last_novel_monotonic', 0) or 0)
        if last_novel and now - last_novel > quiet_after:
            return {'mode': 'quiet', 'interval': quiet_interval, 'log_exact_context': False, 'backend_healthy': healthy_backend}
        return {'mode': 'normal', 'interval': base_interval, 'log_exact_context': False, 'backend_healthy': healthy_backend}

    def register_novelty(self, severity):
        now = time.time()
        self.last_novel_monotonic = now
        if severity in ('warning', 'critical'):
            self.heightened_until = max(self.heightened_until, now + float(self.cfg.get('elevated_window_seconds', 180)))
            self.heightened_reason = severity
        elif severity == 'notice':
            self.heightened_until = max(self.heightened_until, now + float(self.cfg.get('watch_window_seconds', 60)))
            self.heightened_reason = severity

    def integrity_component_paths(self):
        rows = []
        frozen = bool(getattr(sys, 'frozen', False))
        exe = sys.executable if frozen else str(Path(__file__).resolve())
        rows.append(('sentinel_binary' if frozen else 'sentinel_script', Path(exe)))
        optional = [
            ('routine_analysis', 'routine_analysis.py'),
            ('process_walker', 'process_walker.py'),
            ('packet_probe', 'packet_probe.py'),
            ('traffic_stats', 'traffic_stats.py'),
            ('ip_intel', 'ip_intel.py'),
            ('local_ipdb', 'local_ipdb.py'),
            ('window_activity', 'window_activity.py'),
            ('process_privilege', 'process_privilege.py'),
            ('process_integrity', 'process_integrity.py'),
            ('investigate', 'investigate.py'),
            ('collector_config', 'config.json'),
            ('classification_config', 'classification-config.json'),
            ('firewall_response', os.path.join('response', 'firewall_response.py')),
            ('firewall_windows', os.path.join('response', 'SentinelFirewall.ps1')),
            ('simplewall_windows', os.path.join('response', 'SentinelSimplewall.ps1')),
        ]
        source_dir = Path(__file__).resolve().parent if not frozen else None
        seen = {str(rows[0][1]).lower()}
        for label, rel in optional:
            candidates = [self.root / rel]
            if source_dir is not None:
                candidates.append(source_dir / rel)
            for candidate in candidates:
                try:
                    key = str(candidate.resolve()).lower()
                except Exception:
                    key = str(candidate).lower()
                if candidate.is_file() and key not in seen:
                    rows.append((label, candidate))
                    seen.add(key)
                    break
        return rows

    def integrity_file_row(self, path):
        path = Path(path)
        row = {'path': str(path), 'exists': path.is_file(), 'malformed': []}
        if not row['exists']:
            row['malformed'].append('missing_or_not_regular_file')
            return row
        try:
            st = path.stat()
            row['size_bytes'] = int(st.st_size)
            row['mtime_ns'] = int(st.st_mtime_ns)
            row['mtime_iso'] = dt.datetime.fromtimestamp(st.st_mtime, UTC).isoformat(timespec='milliseconds')
        except Exception as e:
            row['malformed'].append('stat_failed:' + type(e).__name__)
            return row
        now_ns = time.time_ns()
        if row['size_bytes'] < 0:
            row['malformed'].append('negative_size')
        if row['mtime_ns'] <= 0:
            row['malformed'].append('nonpositive_mtime')
        elif row['mtime_ns'] > now_ns + int(300 * 1e9):
            row['malformed'].append('mtime_more_than_5min_in_future')
        row['sha256'] = sha256_file(path)
        if not row['sha256']:
            row['malformed'].append('sha256_unavailable')
        return row

    def integrity_baseline_issues(self, old):
        issues = []
        if not isinstance(old, dict) or not isinstance(old.get('components'), dict):
            return ['baseline_missing_components_object']
        try:
            baseline_ts = dt.datetime.fromisoformat(str(old.get('ts', '')).replace('Z', '+00:00')).timestamp()
            if baseline_ts > time.time() + 300:
                issues.append('baseline_ts_in_future')
        except Exception:
            issues.append('baseline_ts_malformed')
        required = ('path', 'sha256', 'size_bytes', 'mtime_ns', 'mtime_iso')
        for label, row in (old.get('components') or {}).items():
            if not isinstance(row, dict):
                issues.append(label + ':not_an_object')
                continue
            for key in required:
                if key not in row:
                    issues.append(label + ':missing_' + key)
            sha = str(row.get('sha256') or '')
            if sha and not re.fullmatch(r'[0-9a-f]{64}', sha):
                issues.append(label + ':sha256_malformed')
            try:
                if int(row.get('size_bytes')) < 0:
                    issues.append(label + ':negative_size')
            except Exception:
                issues.append(label + ':size_bytes_malformed')
            try:
                int(row.get('mtime_ns'))
            except Exception:
                issues.append(label + ':mtime_ns_malformed')
        return sorted(set(issues))

    def log_integrity_once(self, obj):
        fingerprint = hashlib.sha256(jdump(obj).encode('utf-8', 'replace')).hexdigest()
        if fingerprint in self.integrity_alerted:
            return
        self.integrity_alerted.add(fingerprint)
        self.logline(obj)

    def self_integrity(self, write_baseline=False):
        rows = {label: self.integrity_file_row(path) for label, path in self.integrity_component_paths()}
        current_malformed = {label: row for label, row in rows.items() if row.get('malformed')}
        old = self.load_json(self.integrity_file, {})
        if write_baseline or not old:
            self.save_json(self.integrity_file, {'ts': nowiso(), 'schema': 2, 'components': rows})
            self.logline({'event': 'self_integrity_baseline', 'severity': 'notice', 'schema': 2,
                          'components': rows, 'consistency': 'sha256_size_mtime_recorded'})
            return
        baseline_issues = self.integrity_baseline_issues(old)
        if baseline_issues:
            self.log_integrity_once({'event': 'self_integrity_baseline_malformed', 'severity': 'critical',
                                     'issues': baseline_issues, 'tampering_possible': True,
                                     'analysis_hint': ['do not silently rewrite the baseline; verify whether a deployment/update intentionally changed SentinelDiff, then rebuild the baseline explicitly']})
        if current_malformed:
            self.log_integrity_once({'event': 'self_integrity_malformed', 'severity': 'critical',
                                     'components': current_malformed, 'tampering_possible': True,
                                     'analysis_hint': ['component file is missing, unreadable, or has impossible metadata; treat subsequent telemetry as untrusted until investigated']})
        changed = []
        inconsistent = []
        for label, row in rows.items():
            previous = (old.get('components') or {}).get(label) or {}
            if not previous:
                changed.append({'component': label, 'previous': None, 'current': row, 'reason': 'new_component'})
                continue
            fields = {}
            for key in ('path', 'sha256', 'size_bytes', 'mtime_ns'):
                if previous.get(key) != row.get(key):
                    fields[key] = {'expected': previous.get(key), 'observed': row.get(key)}
            if not fields:
                continue
            item = {'component': label, 'previous': previous, 'current': row, 'changed_fields': fields,
                    'expected_byte_length': previous.get('size_bytes'), 'observed_byte_length': row.get('size_bytes'),
                    'expected_last_update': previous.get('mtime_iso'), 'observed_last_update': row.get('mtime_iso')}
            hash_changed = 'sha256' in fields
            metadata_changed = 'size_bytes' in fields or 'mtime_ns' in fields
            if hash_changed and not metadata_changed:
                item['consistency'] = 'content_changed_without_size_or_mtime_change'
                item['malformed_consistency'] = True
                inconsistent.append(item)
            elif not hash_changed and metadata_changed:
                item['consistency'] = 'metadata_changed_without_content_hash_change'
                item['malformed_consistency'] = True
                inconsistent.append(item)
            elif hash_changed:
                item['consistency'] = 'content_and_metadata_changed'
                item['malformed_consistency'] = False
            else:
                item['consistency'] = 'path_changed'
                item['malformed_consistency'] = True
                inconsistent.append(item)
            changed.append(item)
        if inconsistent:
            self.log_integrity_once({'event': 'self_integrity_malformed', 'severity': 'critical',
                                     'changes': inconsistent, 'tampering_possible': True,
                                     'analysis_hint': ['hash, byte length, and last-update metadata are internally inconsistent; this can indicate tampering, replacement, filesystem metadata manipulation, or clock corruption']})
        non_inconsistent = [x for x in changed if x not in inconsistent]
        if non_inconsistent:
            self.log_integrity_once({'event': 'self_integrity_changed', 'severity': 'critical', 'changes': non_inconsistent,
                          'tampering_possible': True,
                          'analysis_hint': ['verify whether this was an intentional SentinelDiff update before trusting subsequent telemetry; if intentional, rebuild the integrity baseline explicitly']})
        elif self.debug and not baseline_issues and not current_malformed:
            self.logline({'event': 'self_integrity_ok', 'severity': 'debug', 'schema': 2, 'components': rows})

    def current_window_activity_snapshot(self):
        if not self.process_activity_enabled or snapshot_windows is None:
            return {'supported': False, 'method': 'disabled', 'windows': {}, 'foreground_pid': 0}
        now = time.time()
        if self.window_activity_snapshot is not None and now - self.window_activity_snapshot_at < self.process_activity_ttl:
            return self.window_activity_snapshot
        self.window_activity_snapshot = snapshot_windows()
        self.window_activity_snapshot_at = now
        return self.window_activity_snapshot

    def attach_process_activity(self, proc):
        if not isinstance(proc, dict):
            return
        if activity_for_process is None or not self.process_activity_enabled:
            proc['window_activity'] = {'state': 'unsupported', 'supported': False, 'method': 'module_unavailable', 'backgrounded': None}
            return
        snap = self.current_window_activity_snapshot()
        proc['window_activity'] = activity_for_process(snap, proc.get('pid') or 0, proc.get('name'), proc.get('exe'))

    def procinfo(self, pid):
        cached_live = self.proccache.get(pid)
        if cached_live:
            try:
                if psutil is not None and pid:
                    current_create = psutil.Process(pid).create_time()
                    cached_create = cached_live.get('create_time')
                    if cached_create and abs(float(current_create) - float(cached_create)) < 0.01:
                        return dict(cached_live)
                    if cached_create:
                        self.proccache.pop(pid, None)
                    elif self.meaningful_process(cached_live):
                        return dict(cached_live)
                    else:
                        self.proccache.pop(pid, None)
                elif self.meaningful_process(cached_live):
                    return dict(cached_live)
            except psutil.NoSuchProcess:
                if self.meaningful_process(cached_live):
                    return dict(cached_live)
                self.proccache.pop(pid, None)
            except Exception:
                return dict(cached_live)
        d = {'pid': pid}
        if not pid or psutil is None:
            return d
        try:
            p = psutil.Process(pid)
            d.update(name=p.name(), exe=p.exe(), cmdline=p.cmdline(), username=p.username(),
                     create_time=p.create_time(), ppid=p.ppid())
            try:
                d['cwd'] = p.cwd()
            except Exception:
                pass
            try:
                pp = p.parent()
                d['parent'] = {'pid': pp.pid, 'name': pp.name(), 'exe': pp.exe(), 'cmdline': pp.cmdline()} if pp else None
            except Exception:
                d['parent'] = None
            if process_privilege is not None:
                d['process_privilege'] = process_privilege(pid, d.get('username'), d.get('name'), d.get('exe'))
            exe = d.get('exe')
            if exe:
                if exe not in self.hashcache:
                    self.hashcache[exe] = sha256_file(exe)
                d['exe_sha256'] = self.hashcache[exe]
        except Exception as e:
            d['process_error'] = type(e).__name__
        if not self.meaningful_process(d):
            remembered = self.lookup_process_attribution(pid)
            if remembered:
                self.merge_process_fields(d, remembered.get('process') or {})
                d['attribution'] = remembered.get('attribution')
                if d.get('process_error'):
                    d['live_process_error'] = d.get('process_error')
        # Service Control Manager resolution is independent of psutil process
        # readability: svchost/service PIDs are stable and the SCM snapshot
        # still knows them, so annotate even partially-attributed rows. Exact
        # single-service PIDs yield exact attribution; shared service-host
        # PIDs yield the honest candidate set.
        if self.service_resolver is not None and 'service_names' not in d:
            try:
                self.service_resolver.annotate(d)
            except Exception:
                pass
        self.proccache[pid] = dict(d)
        return d

    def windows_estats_fast_enable_loop(self):
        while True:
            try:
                for c in psutil.net_connections(kind='tcp'):
                    if not c.laddr or not c.raddr:
                        continue
                    self.windows_estats.enable(c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port, c.status or 'ESTABLISHED')
            except Exception:
                pass
            time.sleep(max(0.05, self.windows_estats_fast_interval))

    def start_fast_estats(self):
        if platform.system().lower() != 'windows' or not self.windows_estats or self.windows_estats_fast_interval <= 0:
            return
        if self.fast_estats_thread and self.fast_estats_thread.is_alive():
            return
        self.fast_estats_thread = threading.Thread(target=self.windows_estats_fast_enable_loop, daemon=True)
        self.fast_estats_thread.start()

    def attach_transfer_evidence(self, row):
        if not self.traffic_stats_enabled:
            return
        if platform.system().lower() != 'windows' or not self.windows_estats:
            return
        if row.get('protocol') != 'tcp' or not row.get('remote_host') or not row.get('local_host'):
            return
        if row.get('status') not in ('ESTABLISHED', 'CLOSE_WAIT', 'FIN_WAIT1', 'FIN_WAIT2', 'LAST_ACK', 'CLOSING', 'BACKEND_CONNECT'):
            return
        transfer = self.windows_estats.query(row.get('local_host'), row.get('local_port'), row.get('remote_host'), row.get('remote_port'), row.get('status'))
        if transfer.get('measured'):
            row['transfer'] = transfer
        elif not self.traffic_error_reported:
            self.traffic_error_reported = True
            self.logline({'event': 'traffic_stats_unavailable', 'severity': 'warning', 'source': 'windows_tcp_estats',
                          'error': transfer.get('error'), 'set_error': transfer.get('set_error'),
                          'note': 'traffic byte columns are populated only for connections where collection can be enabled; zero is never inferred'})

    def ingest_snapshot_traffic(self, snap):
        if not self.traffic_stats_enabled:
            return 0
        count = 0
        for row in snap.values():
            try:
                flow_key, signature, should_write = self.traffic_write_decision(row)
                if should_write and self.sink.upsert_traffic(row):
                    self.mark_traffic_written(flow_key, signature)
                    count += 1
            except Exception as e:
                if not self.traffic_error_reported:
                    self.traffic_error_reported = True
                    self.logline({'event': 'traffic_stats_ingest_error', 'severity': 'warning', 'error': type(e).__name__ + ':' + str(e)})
        return count

    def rollup_traffic_daily(self, force=False):
        if not self.traffic_stats_enabled or not self.traffic_daily_enabled:
            return None
        if not force and time.time() - self.last_traffic_rollup < self.traffic_rollup_interval:
            return None
        cutoff = (dt.datetime.now(UTC) - dt.timedelta(hours=self.traffic_detail_retention_hours)).isoformat(timespec='milliseconds')
        try:
            traffic_cfg = self.cfg.get('traffic_stats') if isinstance(self.cfg.get('traffic_stats'), dict) else {}
            retention_days = int(traffic_cfg.get('daily_retention_days', 30))
            stats = self.sink.rollup_traffic_daily(cutoff, retention_days=retention_days)
            self.last_traffic_rollup = time.time()
            if stats.get('detail_rows_truncated'):
                self.logline({'event': 'traffic_daily_rollup', 'severity': 'notice', **stats})
            elif self.debug or force:
                self.logline({'event': 'traffic_daily_rollup_empty', 'severity': 'debug', **stats})
            return stats
        except Exception as e:
            self.last_traffic_rollup = time.time()
            self.logline({'event': 'traffic_daily_rollup_error', 'severity': 'warning', 'error': type(e).__name__ + ':' + str(e)})
            return None

    def compressed_log_destination(self, path):
        stamp = dt.datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')
        suffix = path.suffix or '.log'
        stem = path.name[:-len(suffix)] if path.name.endswith(suffix) else path.name
        for index in range(100):
            extra = '' if index == 0 else '-' + str(index)
            candidate = path.with_name('%s-%s%s%s.gz' % (stem, stamp, extra, suffix))
            if not candidate.exists():
                return candidate
        raise RuntimeError('unable_to_allocate_rotated_log_name')

    def compress_log_file(self, src, dst):
        tmp = Path(str(dst) + '.tmp')
        try:
            with src.open('rb') as fin, gzip.open(tmp, 'wb', compresslevel=max(1, min(9, self.log_rotation_compresslevel))) as fout:
                shutil.copyfileobj(fin, fout, length=1024 * 1024)
            tmp.replace(dst)
            src.unlink()
            return True
        except Exception:
            try:
                tmp.unlink()
            except Exception:
                pass
            raise

    def rotate_one_log(self, path, stats):
        size = int(path.stat().st_size)
        if size <= 0:
            return False
        dst = self.compressed_log_destination(path)
        intermediate = Path(str(dst)[:-3])
        path.rename(intermediate)
        self.compress_log_file(intermediate, dst)
        stats['files_rotated'] += 1
        stats['bytes_before'] += size
        try:
            stats['bytes_after'] += int(dst.stat().st_size)
        except Exception:
            pass
        stats['rotated_files'].append({'source': path.name, 'archive': dst.name, 'bytes_before': size})
        return True

    def rotate_logs(self, force=False):
        if not self.log_rotation_enabled:
            return None
        if not force and time.time() - self.last_log_rotation < self.log_rotation_interval:
            return None
        self.last_log_rotation = time.time()
        stats = {'enabled': True, 'files_rotated': 0, 'bytes_before': 0, 'bytes_after': 0,
                 'archives_expired': 0, 'rotated_files': [], 'errors': [], 'ts': nowiso()}
        try:
            today_events = 'events-' + dt.datetime.now(UTC).strftime('%Y%m%d') + '.jsonl'
            candidates = []
            for path in sorted(self.logdir.glob('events-*.jsonl')):
                try:
                    current = path.name == today_events
                    if (not current) or int(path.stat().st_size) >= self.log_rotation_max_bytes:
                        candidates.append(path)
                except OSError:
                    continue
            for name in ('sentineldiff.log', 'packet-probes.jsonl', 'control-actions.jsonl', 'firewall-response.jsonl', 'sqlite-slow-queries.jsonl'):
                path = self.logdir / name
                try:
                    if path.is_file() and int(path.stat().st_size) >= self.log_rotation_max_bytes:
                        candidates.append(path)
                except OSError:
                    continue
            for path in candidates:
                try:
                    self.rotate_one_log(path, stats)
                except Exception as e:
                    stats['errors'].append({'file': str(path), 'error': type(e).__name__ + ':' + str(e)})
            if self.log_rotation_retention_days > 0:
                cutoff = time.time() - self.log_rotation_retention_days * 86400
                archive_patterns = ('events-*.jsonl.gz', 'sentineldiff-*.log.gz', 'packet-probes-*.jsonl.gz',
                                    'control-actions-*.jsonl.gz', 'firewall-response-*.jsonl.gz', 'sqlite-slow-queries-*.jsonl.gz')
                archive_paths = []
                for pattern in archive_patterns:
                    archive_paths.extend(self.logdir.glob(pattern))
                for path in sorted(set(archive_paths)):
                    try:
                        if path.stat().st_mtime < cutoff:
                            path.unlink()
                            stats['archives_expired'] += 1
                    except OSError:
                        continue
            if stats['files_rotated'] or stats['archives_expired'] or stats['errors']:
                self.logline({'event': 'log_rotation', 'severity': 'warning' if stats['errors'] else 'notice', **stats})
            elif self.debug or force:
                self.logline({'event': 'log_rotation_empty', 'severity': 'debug', **stats})
            return stats
        except Exception as e:
            self.logline({'event': 'log_rotation_error', 'severity': 'warning', 'error': type(e).__name__ + ':' + str(e)})
            return None

    def ingest_closed_traffic(self, gone, oldsock):
        """Best-effort final byte read for TCP rows that just left psutil's table.

        Windows often keeps the TCP control block in TIME_WAIT after the process
        socket is no longer visible as an owned psutil connection. Querying the
        previous tuple here reduces loss of final payload bytes without claiming
        strict completeness.
        """
        if not self.traffic_stats_enabled or platform.system().lower() != 'windows' or not self.windows_estats:
            return 0
        count = 0
        for key in gone:
            row = oldsock.get(key) or {}
            if row.get('protocol') != 'tcp' or not row.get('remote_host') or not row.get('local_host'):
                continue
            try:
                transfer = self.windows_estats.query(row.get('local_host'), row.get('local_port'), row.get('remote_host'), row.get('remote_port'), row.get('status'))
                if transfer.get('measured'):
                    transfer['final_read_after_socket_close'] = True
                    row = dict(row)
                    row['transfer'] = transfer
                    if self.sink.upsert_traffic(row):
                        count += 1
            except Exception:
                continue
        return count

    def linux_raw_socket_rows(self):
        """Read /proc/net/raw and /proc/net/raw6 directly: psutil does not
        expose SOCK_RAW sockets, yet AF_INET/PF_INET raw sockets are the
        software-layer protocol manipulation primitive (packet crafting,
        spoofing, ICMP abuse, covert channels) and are security-significant
        per se. Returns snapshot-compatible rows keyed like inet rows."""
        rows = {}
        if platform.system().lower() != 'linux':
            return rows
        # Performance gating: hashing the raw proc content is cheap; walking
        # /proc/*/fd for inode->pid resolution is O(procs x fds). Since raw
        # socket creation now arrives in real time via the eBPF bridge, the
        # fd walk only runs when content actually changed; unchanged content
        # reuses the previous scan's rows.
        try:
            content = ''
            for p in ('/proc/net/raw', '/proc/net/raw6'):
                try:
                    content += open(p, encoding='ascii', errors='replace').read()
                except OSError:
                    pass
        except OSError:
            content = ''
        digest = hashlib.sha256(content.encode()).hexdigest()
        cache = getattr(self, '_rawscan_cache', None)
        if cache and cache.get('digest') == digest:
            return dict(cache.get('rows') or {})
        # inode -> pid map from /proc/*/fd symlinks
        inode_pid = {}
        try:
            for pidname in os.listdir('/proc'):
                if not pidname.isdigit():
                    continue
                fddir = f'/proc/{pidname}/fd'
                try:
                    for fd in os.listdir(fddir):
                        try:
                            target = os.readlink(os.path.join(fddir, fd))
                        except OSError:
                            continue
                        if target.startswith('socket:['):
                            inode_pid[target[8:-1]] = int(pidname)
                except OSError:
                    continue
        except OSError:
            return rows

        def parse_hex_endpoint(token, v6):
            try:
                hexip, hexport = token.split(':')
                port = int(hexport, 16)
                if v6:
                    raw = bytes.fromhex(hexip)
                    # /proc hex is in network-order 32-bit words, each word
                    # stored little-endian on most kernels
                    words = [raw[i:i+4][::-1] for i in range(0, 16, 4)]
                    ip = socket.inet_ntop(socket.AF_INET6, b''.join(words))
                else:
                    ip = socket.inet_ntoa(bytes.fromhex(hexip)[::-1])
                return ip, port
            except Exception:
                return '', 0

        for path, v6 in (('/proc/net/raw', False), ('/proc/net/raw6', True)):
            try:
                lines = open(path, encoding='ascii', errors='replace').read().splitlines()
            except OSError:
                continue
            for line in lines[1:]:
                parts = line.split()
                if len(parts) < 10:
                    continue
                try:
                    lip, lp = parse_hex_endpoint(parts[1], v6)
                    rip, rp = parse_hex_endpoint(parts[2], v6)
                    inode = parts[9]
                except Exception:
                    continue
                pid = inode_pid.get(inode, 0)
                la = f'{lip}:{lp}' if lip else ''
                ra = f'{rip}:{rp}' if rip and rip != '0.0.0.0' and rip != '::' else ''
                proc = self.procinfo(pid)
                self.attach_process_activity(proc)
                key = '|'.join(['raw', la, ra, 'RAW', str(pid), inode])
                row = {
                    'key': key, 'protocol': 'raw', 'local': la, 'remote': ra,
                    'local_host': lip, 'local_port': lp, 'remote_host': ra and rip or '',
                    'remote_port': rp if ra else 0,
                    'status': 'RAW', 'pid': pid, 'direction': 'raw',
                    'raw_socket': True, 'socket_inode': inode,
                    'address_family': 'inet6' if v6 else 'inet',
                    'process': proc,
                }
                self.attach_transfer_evidence(row)
                rows[key] = row
        self._rawscan_cache = {'digest': digest, 'rows': dict(rows)}
        return rows

    def snapshot(self):
        rows = {}
        if psutil is None:
            return rows
        for c in psutil.net_connections(kind='inet'):
            try:
                fam = 'tcp' if c.type == socket.SOCK_STREAM else 'udp' if c.type == socket.SOCK_DGRAM else str(c.type)
                lh, lp = (c.laddr.ip, c.laddr.port) if c.laddr else ('', 0)
                rh, rp = (c.raddr.ip, c.raddr.port) if c.raddr else ('', 0)
                la = f'{lh}:{lp}' if lh else ''
                ra = f'{rh}:{rp}' if rh else ''
                status = c.status or ('UNCONNECTED' if fam == 'udp' else '')
                if c.status in ('TIME_WAIT', 'SYN_RECV') and not c.pid:
                    continue
                direction = infer_direction({'status': status, 'local_port': lp, 'remote_port': rp})
                key = '|'.join([fam, la, ra, status, str(c.pid or 0)])
                proc = self.procinfo(c.pid or 0)
                self.attach_process_activity(proc)
                row = {
                    'key': key, 'protocol': fam, 'local': la, 'remote': ra,
                    'local_host': lh, 'local_port': lp, 'remote_host': rh, 'remote_port': rp,
                    'status': status, 'pid': c.pid or 0, 'direction': direction, 'process': proc
                }
                self.attach_transfer_evidence(row)
                rows[key] = row
            except Exception:
                continue
        try:
            rows.update(self.linux_raw_socket_rows())
        except Exception:
            pass
        return rows

    def process_identity(self, proc):
        exe = proc.get('exe') or ''
        return {
            'name': proc.get('name') or '',
            'exe': exe,
            'exe_sha256': proc.get('exe_sha256') or '',
            'identity': proc.get('exe_sha256') or (exe.lower() if exe else proc.get('name') or 'unknown')
        }

    def category_candidates(self, row):
        proc = row.get('process') or {}
        ident = self.process_identity(proc)
        proto = row.get('protocol')
        status = row.get('status')
        lhost, lport = row.get('local_host') or '', int(row.get('local_port') or 0)
        rhost, rport = row.get('remote_host') or '', int(row.get('remote_port') or 0)
        # v0.1 baselines stored only formatted endpoint strings; derive the
        # structured fields so existing baselines migrate at full granularity.
        if not lhost and row.get('local'):
            lhost, lport = split_ep(row.get('local'))
        if not rhost and row.get('remote'):
            rhost, rport = split_ep(row.get('remote'))
        lip = ipinfo(lhost, self.ipcache, resolve=False) if lhost else {'scope': 'unknown'}
        rip = ipinfo(rhost, self.ipcache, resolve=False) if rhost else {'scope': 'unknown'}
        if rhost and unspecified_ip(rhost):
            return []
        out = []

        def add(kind, desc, weight):
            out.append({'kind': kind, 'descriptor': desc, 'weight': weight, 'id': cat_id(kind, desc)})

        network_scope = rip.get('scope') if rhost else lip.get('scope')
        if ident['identity'] != 'unknown' and network_scope not in ('loopback', 'multicast'):
            add('process_network_identity', {'identity': ident['identity'], 'name': ident['name'], 'exe': ident['exe']}, 100)

        if proto == 'raw':
            add('raw_socket_usage', {
                'process': ident['identity'], 'name': ident['name'],
                'address_family': row.get('address_family') or 'inet',
                'note': 'AF_INET/PF_INET SOCK_RAW socket: software-layer protocol manipulation primitive'}, 95)
            add('process_raw_socket', {'process': ident['identity'], 'name': ident['name']}, 80)

        if proto == 'tcp' and status == 'LISTEN':
            endpoint = {'protocol': proto, 'host': lhost, 'port': lport, 'scope': lip.get('scope')}
            add('process_listener_endpoint', {**endpoint, 'process': ident['identity']}, 90)
            add('listener_endpoint', endpoint, 55)
            add('process_listener_port', {'protocol': proto, 'port': lport, 'process': ident['identity']}, 65)
        elif rhost:
            scope = rip.get('scope')
            if scope == 'loopback' and not bool(self.cfg.get('track_loopback', False)):
                return sorted(out, key=lambda x: x['weight'], reverse=True)
            direction = infer_direction({**row, 'local_port': lport, 'remote_port': rport})
            public_factor = 1.0 if scope == 'public' else 0.55 if scope == 'private' else 0.25
            endpoint = {'protocol': proto, 'host': rhost, 'port': rport, 'scope': scope, 'direction': direction}
            if direction == 'outbound':
                if ident['identity'] == 'unknown':
                    # PID zero/expired sockets cannot safely share a process category:
                    # otherwise unrelated unattributed processes would contaminate one
                    # another. Keep the destination behavior distinct and explicit.
                    add('unattributed_remote_ip_port', endpoint, int(55 * public_factor))
                else:
                    add('process_remote_ip_port', {**endpoint, 'process': ident['identity']}, int(85 * public_factor))
                add('remote_ip_port', endpoint, int(35 * public_factor))
            else:
                if ident['identity'] != 'unknown':
                    add('inbound_process_peer_ip_port', {**endpoint, 'process': ident['identity']}, int(35 * public_factor))
                add('inbound_peer_ip_port', endpoint, int(20 * public_factor))
            if ident['identity'] != 'unknown':
                add('process_transport_direction', {'protocol': proto, 'direction': direction, 'process': ident['identity']}, 20)
        elif proto == 'udp':
            endpoint = {'protocol': proto, 'host': lhost, 'port': lport, 'scope': lip.get('scope')}
            # Ephemeral UDP source ports are usually random client artifacts, not
            # stable behavior. Treat them as a process-level UDP profile unless
            # they are low/system ports or explicitly enabled in configuration.
            ephemeral = lport >= int(self.cfg.get('ephemeral_port_start', 32768))
            track_ephemeral = bool(self.cfg.get('track_ephemeral_udp', False))
            if not ephemeral or track_ephemeral:
                add('process_udp_bind_port', {**endpoint, 'process': ident['identity']}, 40)
                add('udp_bind_port', endpoint, 25)
            elif ident['identity'] != 'unknown':
                add('process_udp_profile', {'protocol': proto, 'process': ident['identity']}, 15)
        return sorted(out, key=lambda x: x['weight'], reverse=True)

    def enrich(self, row):
        e = dict(row)
        if row.get('remote_host'):
            e['remote_ip'] = ipinfo(row['remote_host'], self.ipcache)
        if row.get('local_host'):
            e['local_ip'] = ipinfo(row['local_host'], self.ipcache)
        return e

    def evaluate_socket(self, row, learning=False, trusted=False):
        candidates = self.category_candidates(row)
        novel = []
        known = []
        for cand in candidates:
            existing = self.category_known(cand['id'])
            if existing:
                known.append(cand)
                if not learning:
                    self.touch_category_async(cand['id'])
            else:
                self.sink.add_category(cand['kind'], cand['descriptor'], trusted=trusted or learning)
                self.note_category_added(cand['id'])
                if not learning:
                    novel.append(cand)
        score = sum(x['weight'] for x in novel[:3])
        return {'novel': novel, 'known': known, 'score': score, 'primary': novel[0] if novel else None}

    def novelty_payload(self, evaluation):
        def pack(x):
            return {'id': x['id'], 'kind': x['kind'], 'weight': x['weight'], 'descriptor': x['descriptor']}
        return {
            'score': evaluation['score'],
            'primary': pack(evaluation['primary']) if evaluation['primary'] else None,
            'new_categories': [pack(x) for x in evaluation['novel']],
            'known_category_count': len(evaluation['known'])
        }

    def socket_event_name(self, row, primary_kind):
        if primary_kind and 'listener' in primary_kind:
            return 'novel_listener_profile'
        if primary_kind and 'inbound' in primary_kind:
            return 'novel_inbound_peer_activity'
        if primary_kind and 'remote' in primary_kind:
            return 'novel_remote_activity'
        if primary_kind and 'udp' in primary_kind:
            return 'novel_udp_profile'
        if primary_kind == 'process_network_identity':
            return 'novel_network_process'
        if row['protocol'] == 'tcp' and row['status'] == 'LISTEN':
            return 'listener_new'
        if row.get('remote'):
            return 'inbound_peer_new' if infer_direction(row) == 'inbound' else 'outbound_new'
        return 'socket_new'

    def socket_severity(self, row, evaluation):
        primary = evaluation['primary']
        if not primary:
            return 'trace'
        kinds = {x['kind'] for x in evaluation['novel']}
        scope = ((evaluation['primary']['descriptor'] or {}).get('scope'))
        public_listener = row['protocol'] == 'tcp' and row['status'] == 'LISTEN' and scope == 'public'
        # A process seeing a new destination is noteworthy, but should not have
        # the same severity as a newly network-active executable or listener.
        if public_listener:
            return 'critical' if 'process_network_identity' in kinds else 'warning'
        if 'process_network_identity' in kinds:
            return 'warning'
        if any('listener' in x for x in kinds):
            return 'warning'
        if evaluation['score'] >= self.novelty_threshold:
            return 'notice'
        return 'trace'

    def migrate_categories_if_needed(self, oldsock):
        if self.sink.has_categories() or not oldsock:
            return 0
        count = 0
        for row in oldsock.values():
            self.evaluate_socket(row, learning=True, trusted=True)
            self.sink.upsert_socket(row)
            count += 1
        self.logline({'event': 'category_migration', 'severity': 'notice', 'socket_count': count,
                      'message': 'existing baseline sockets imported as trusted first-seen categories'})
        return count

    def packet_probe_config(self):
        cfg = self.cfg.get('packet_probe') if isinstance(self.cfg.get('packet_probe'), dict) else {}
        return {
            'enabled': bool(cfg.get('enabled', True)),
            'linux_enabled': bool(cfg.get('linux_enabled', True)),
            'windows_pktmon_enabled': bool(cfg.get('windows_pktmon_enabled', False)),
            'timeout_seconds': float(cfg.get('timeout_seconds', 8.0)),
            'max_payload_bytes': int(cfg.get('max_payload_bytes', 256)),
            'max_concurrent': int(cfg.get('max_concurrent', 2)),
            'scopes': cfg.get('scopes', ['public']),
            'ring_enabled': bool(cfg.get('ring_enabled', True)),
            'ring_max_packets': int(cfg.get('ring_max_packets', 2048)),
            'ring_retention_seconds': float(cfg.get('ring_retention_seconds', 60)),
            'trigger_kinds': cfg.get('trigger_kinds', ['process_network_identity', 'process_remote_ip_port', 'unattributed_remote_ip_port']),
            'directions': cfg.get('directions', ['outbound']),
        }

    def packet_probe_script(self):
        candidates = [self.root / 'packet_probe.py']
        try:
            candidates.append(Path(__file__).resolve().parent / 'packet_probe.py')
        except Exception:
            pass
        for path in candidates:
            if path.is_file():
                return path
        return None

    def packet_probe_state(self):
        row = self.load_json(self.packet_probe_state_file, {})
        if not isinstance(row.get('probes'), dict):
            row['probes'] = {}
        return row

    def load_packet_probe_module(self):
        if self.packet_probe_module is not None:
            return self.packet_probe_module
        script = self.packet_probe_script()
        if not script:
            return None
        try:
            spec = importlib.util.spec_from_file_location('sentineldiff_packet_probe', str(script))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            self.packet_probe_module = module
            return module
        except Exception as e:
            self.packet_ring_error = type(e).__name__ + ': ' + str(e)
            return None

    def start_packet_ring(self):
        cfg = self.packet_probe_config()
        if not cfg['enabled'] or not cfg['ring_enabled'] or platform.system().lower() != 'linux':
            return
        if self.packet_ring_thread and self.packet_ring_thread.is_alive():
            return
        module = self.load_packet_probe_module()
        if not module:
            if not self.packet_ring_error:
                self.packet_ring_error = 'packet_probe.py_missing_or_unloadable'
            self.logline({'event': 'packet_structure_ring_unavailable', 'severity': 'warning', 'error': self.packet_ring_error})
            return
        self.packet_ring = deque(maxlen=max(128, cfg['ring_max_packets']))

        def capture_loop():
            try:
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
                sock.settimeout(0.5)
            except Exception as e:
                self.packet_ring_error = type(e).__name__ + ': ' + str(e)
                self.logline({'event': 'packet_structure_ring_unavailable', 'severity': 'warning', 'error': self.packet_ring_error,
                              'hint': 'AF_PACKET ring requires root/CAP_NET_RAW; on-demand probes will be attempted instead'})
                return
            while True:
                try:
                    frame, _addr = sock.recvfrom(2048)
                    row = module.parse_ip_packet(frame)
                    if not row or row.get('transport_protocol') not in ('tcp', 'udp'):
                        continue
                    iprow = row.get('ip') or {}
                    allowed_scopes = set(cfg.get('scopes') or [])
                    endpoint_scopes = {ipinfo(iprow.get('source'), self.ipcache, resolve=False).get('scope'),
                                       ipinfo(iprow.get('destination'), self.ipcache, resolve=False).get('scope')}
                    if not (endpoint_scopes & allowed_scopes):
                        continue
                    row = module.finish_packet(row, cfg['max_payload_bytes'])
                    row['capture_ts'] = nowiso()
                    self.packet_ring.append((time.time(), row))
                except socket.timeout:
                    continue
                except Exception as e:
                    self.packet_ring_error = type(e).__name__ + ': ' + str(e)
                    self.logline({'event': 'packet_structure_ring_error', 'severity': 'warning', 'error': self.packet_ring_error})
                    time.sleep(1)

        self.packet_ring_thread = threading.Thread(target=capture_loop, daemon=True, name='sentineldiff-packet-ring')
        self.packet_ring_thread.start()
        if self.debug:
            self.logline({'event': 'packet_structure_ring_started', 'severity': 'debug', 'max_packets': cfg['ring_max_packets'],
                          'retention_seconds': cfg['ring_retention_seconds'], 'max_payload_bytes': cfg['max_payload_bytes']})

    def lookup_ring_packet(self, host, port, protocol, direction):
        cfg = self.packet_probe_config()
        module = self.load_packet_probe_module()
        if not module or self.packet_ring is None:
            return None
        now = time.time()
        matches = []
        for captured_monotonic, packet in list(self.packet_ring):
            age = now - captured_monotonic
            if age > cfg['ring_retention_seconds']:
                continue
            if module.packet_matches(packet, host, port, protocol, direction):
                matches.append((captured_monotonic, age, packet))
        if not matches:
            return None

        def score(item):
            packet = item[2]
            value = 0
            if packet.get('tls'):
                value += 400
            if packet.get('quic'):
                value += 350
            if (packet.get('payload') or {}).get('captured_length'):
                value += 200
            flags = (packet.get('tcp') or {}).get('flags') or []
            if 'SYN' in flags:
                value += 80
            if 'RST' in flags or 'FIN' in flags:
                value -= 20
            return value

        best_score = max(score(x) for x in matches)
        best = min((x for x in matches if score(x) == best_score), key=lambda x: x[0])
        packet = dict(best[2])
        packet['ring_selection'] = {'packet_age_seconds': round(best[1], 3), 'candidate_count': len(matches), 'score': best_score,
                                    'preference': 'tls_or_quic_payload_then_first_matching_packet'}
        return packet

    def append_packet_probe_export(self, result):
        try:
            with (self.logdir / 'packet-probes.jsonl').open('a', encoding='utf-8') as f:
                f.write(jdump(result) + '\n')
        except Exception:
            pass

    def packet_probe_worker(self, cmd, timeout, correlation):
        result = {'status': 'error', 'error': 'probe_not_started'}
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                  timeout=max(5.0, timeout + 10.0))
            lines = [x for x in (proc.stdout or '').splitlines() if x.strip()]
            if lines:
                try:
                    result = json.loads(lines[-1])
                except Exception:
                    result = {'status': 'error', 'error': 'probe_output_not_json', 'stdout_tail': (proc.stdout or '')[-1000:], 'stderr_tail': (proc.stderr or '')[-1000:]}
            else:
                result = {'status': 'error', 'error': 'probe_no_output', 'returncode': proc.returncode, 'stderr_tail': (proc.stderr or '')[-1000:]}
        except Exception as e:
            result = {'status': 'error', 'error': type(e).__name__ + ': ' + str(e)}
        status = result.get('status')
        severity = 'notice' if status in ('captured', 'captured_or_decoded') else 'warning' if status in ('error', 'refused') else 'debug'
        self.logline({'event': 'packet_structure_probe', 'severity': severity, 'probe': result, 'correlation': correlation,
                      'analysis_hint': ['use packet hex/header fields as a pivot into the destination, process evidence, TLS SNI/QUIC metadata, and subsequent firewall or process-walk review']})

    def maybe_packet_probe(self, row, evaluation):
        primary = evaluation.get('primary') or {}
        kind = primary.get('kind') or ''
        cfg = self.packet_probe_config()
        interesting = set(cfg.get('trigger_kinds') or [])
        if kind not in interesting:
            return
        system = platform.system().lower()
        if not cfg['enabled']:
            return
        if system == 'linux' and not cfg['linux_enabled']:
            return
        if system == 'windows' and not cfg['windows_pktmon_enabled']:
            return
        if system not in ('linux', 'windows'):
            return
        host = canonical_ip(row.get('remote_host'))
        port = int(row.get('remote_port') or 0)
        proto = row.get('protocol') or 'tcp'
        direction = row.get('direction') or infer_direction(row)
        if direction not in set(cfg.get('directions') or []):
            return
        if not host or not port or proto not in ('tcp', 'udp'):
            return
        scope = ((row.get('remote_ip') or {}).get('scope') or 'unknown')
        if scope not in set(cfg.get('scopes') or []):
            return
        probe_key = hashlib.sha256(jdump([primary.get('id'), host, port, proto, direction]).encode()).hexdigest()[:24]
        state = self.packet_probe_state()
        if probe_key in state['probes']:
            return
        script = self.packet_probe_script()
        if not script:
            self.logline({'event': 'packet_structure_probe_unavailable', 'severity': 'warning', 'error': 'packet_probe.py_missing'})
            return
        self.packet_probe_threads = [t for t in self.packet_probe_threads if t.is_alive()]
        if len(self.packet_probe_threads) >= cfg['max_concurrent']:
            self.logline({'event': 'packet_structure_probe_suppressed', 'severity': 'debug', 'reason': 'max_concurrent_reached',
                          'remote': row.get('remote')})
            return
        state['probes'][probe_key] = {'ts': nowiso(), 'host': host, 'port': port, 'protocol': proto, 'direction': direction, 'category': primary.get('id')}
        self.save_json(self.packet_probe_state_file, state)
        if getattr(sys, 'frozen', False):
            python_exe = shutil.which('python') or shutil.which('python3') or shutil.which('py')
        else:
            python_exe = sys.executable
        if not python_exe:
            self.logline({'event': 'packet_structure_probe_unavailable', 'severity': 'warning', 'error': 'python_not_found_for_probe'})
            return
        outfile = self.logdir / 'packet-probes.jsonl'
        cmd = [python_exe, str(script), '--host', host, '--port', str(port), '--protocol', proto,
               '--direction', direction, '--timeout', str(cfg['timeout_seconds']),
               '--max-payload-bytes', str(cfg['max_payload_bytes']), '--out', str(outfile)]
        if system == 'windows' and cfg['windows_pktmon_enabled']:
            cmd.append('--allow-windows-pktmon')
        proc = row.get('process') or {}
        correlation = {
            'primary_category': primary.get('id'), 'primary_kind': kind, 'remote': row.get('remote'),
            'remote_scope': scope, 'process': {'pid': proc.get('pid'), 'name': proc.get('name'), 'exe': proc.get('exe'), 'exe_sha256': proc.get('exe_sha256')},
            'probe_key': probe_key,
        }
        ring_packet = self.lookup_ring_packet(host, port, proto, direction) if system == 'linux' else None
        if ring_packet:
            result = {
                'ts': nowiso(), 'tool': 'sentineldiff-packet-probe', 'status': 'captured',
                'platform': platform.system(), 'capture_method': 'linux_af_packet_ring',
                'trigger': {'host': host, 'port': port, 'protocol': proto, 'direction': direction},
                'privacy': {'single_packet_only': True, 'max_payload_bytes': cfg['max_payload_bytes'], 'ring_retention_seconds': cfg['ring_retention_seconds']},
                'capture_timing': 'pre_event_bounded_ring',
                'packet': ring_packet,
            }
            self.append_packet_probe_export(result)
            self.logline({'event': 'packet_structure_probe', 'severity': 'notice', 'probe': result, 'correlation': correlation,
                          'analysis_hint': ['use packet hex/header fields as a pivot into the destination, process evidence, TLS SNI/QUIC metadata, and subsequent firewall or process-walk review']})
            return
        thread = threading.Thread(target=self.packet_probe_worker, args=(cmd, cfg['timeout_seconds'], correlation), daemon=True)
        thread.start()
        self.packet_probe_threads.append(thread)

    def process_new_socket(self, row, backend_event=None):
        evaluation = self.evaluate_socket(row)
        novel = bool(evaluation['novel'])
        profile = self.polling_profile()
        if not novel and not profile.get('log_exact_context'):
            if backend_event and evaluation.get('known'):
                correlation = dict(evaluation)
                correlation['primary'] = evaluation['known'][0]
                correlation['score'] = 0
                return self.novelty_payload(correlation)
            return None
        payload = self.novelty_payload(evaluation)
        event = self.socket_event_name(row, (payload['primary'] or {}).get('kind'))
        severity = self.socket_severity(row, evaluation) if novel else 'trace'
        if novel and evaluation['score'] < self.novelty_threshold and not self.debug:
            return None
        if novel:
            self.register_novelty(severity)
        enriched = self.enrich(row)
        obj = {
            'event': event if novel else 'socket_instance_context',
            'severity': severity,
            'socket': enriched,
            'novelty': payload,
            'analysis_hint': self.analysis_hint(row, payload),
            'polling': {'mode': profile.get('mode'), 'interval': profile.get('interval'), 'backend_healthy': profile.get('backend_healthy')},
        }
        if backend_event:
            obj['backend'] = {k: backend_event.get(k) for k in ('source', 'event_type', 'backend_event_id', 'record_id') if backend_event.get(k) is not None}
        self.logline(obj)
        if novel:
            self.maybe_packet_probe(enriched, evaluation)
        return payload

    def analysis_hint(self, row, novelty):
        primary = (novelty.get('primary') or {}).get('kind')
        proc = row.get('process') or {}
        hints = []
        if primary == 'process_network_identity':
            hints.append('first observed network use by this executable identity; verify signer, install source, and hash reputation')
        if primary == 'process_remote_ip_port':
            hints.append('first observed process-to-destination pair; inspect DNS/query timing, executable provenance, and transfer size if available')
        if primary == 'unattributed_remote_ip_port':
            hints.append('process attribution unavailable; correlate pid zero/expired socket timing with ETW, Sysmon, firewall, or packet capture')
        if primary and 'listener' in primary:
            hints.append('new listener; verify expected service exposure and firewall reachability')
        if proc.get('parent'):
            hints.append('review parent process chain for launch provenance')
        return hints

    def normalize_hash(self, value):
        if not value:
            return ''
        text = str(value)
        for part in re.split(r'[,;\s]+', text):
            if part.upper().startswith('SHA256='):
                return part.split('=', 1)[1].lower()
        if re.fullmatch(r'[0-9a-fA-F]{64}', text.strip()):
            return text.strip().lower()
        return ''

    def backend_process(self, obj):
        proc = dict(obj.get('process') or {})
        pid = obj.get('pid') or proc.get('pid') or 0
        proc['pid'] = pid
        live = self.procinfo(pid) if pid else {'pid': pid}
        merged = dict(live)
        if not self.meaningful_process(merged):
            remembered = self.lookup_process_attribution(pid, obj.get('ts'))
            if remembered:
                self.merge_process_fields(merged, remembered.get('process') or {})
                merged['attribution'] = remembered.get('attribution')
        merged.update({k: v for k, v in proc.items() if v not in (None, '', [])})
        merged['pid'] = pid
        self.attach_process_activity(merged)
        sha = self.normalize_hash(proc.get('sha256') or proc.get('exe_sha256') or obj.get('hashes') or proc.get('hashes'))
        if sha:
            merged['exe_sha256'] = sha
        self.remember_process_attribution(pid, merged, obj.get('ts'), obj.get('source'), obj.get('event_type'))
        return merged

    def backend_socket_row(self, obj):
        raw = dict(obj.get('socket') or {})
        proto = str(raw.get('protocol') or obj.get('protocol') or 'tcp').lower()
        sh = raw.get('source_ip') or raw.get('local_host') or ''
        sp = int(raw.get('source_port') or raw.get('local_port') or 0)
        dh = raw.get('destination_ip') or raw.get('remote_host') or ''
        dp = int(raw.get('destination_port') or raw.get('remote_port') or 0)
        if not dh and raw.get('remote'):
            dh, dp = split_ep(raw.get('remote'))
        if not sh and raw.get('local'):
            sh, sp = split_ep(raw.get('local'))
        local = raw.get('local') or (f'{sh}:{sp}' if sh else '')
        remote = raw.get('remote') or (f'{dh}:{dp}' if dh else '')
        unique = obj.get('backend_event_id') or obj.get('record_id') or hashlib.sha256((jdump(obj) + nowiso()).encode()).hexdigest()[:16]
        key = f"backend|{obj.get('source')}|{unique}"
        return {
            'key': key, 'protocol': proto, 'local': local, 'remote': remote,
            'local_host': sh, 'local_port': sp, 'remote_host': dh, 'remote_port': dp,
            'status': 'BACKEND_CONNECT', 'pid': obj.get('pid') or 0,
            'direction': 'inbound' if str(raw.get('initiated') or '').lower() in ('false', '0', 'no') else 'outbound',
            'process': self.backend_process(obj)
        }

    def backend_learning(self):
        marker = self.basedir / 'backend-learning.json'
        row = self.load_json(marker, {})
        now = time.time()
        if not row:
            row = {'started_monotonic': now, 'ts': nowiso()}
            self.save_json(marker, row)
            return True
        return now - float(row.get('started_monotonic', 0) or 0) < float(self.cfg.get('backend_learning_seconds', 300))

    def ingest_backend_object(self, obj):
        et = obj.get('event_type')
        proc = self.backend_process(obj)
        if et == 'process_create':
            exe = proc.get('exe') or proc.get('image') or ''
            identity = proc.get('exe_sha256') or exe.lower() or proc.get('name') or 'unknown'
            descriptor = {'identity': identity, 'exe': exe, 'name': proc.get('name') or os.path.basename(exe)}
            if self.backend_learning():
                self.sink.add_category('process_image_identity', descriptor, trusted=True)
            else:
                self.object_category_event('process_image_identity', descriptor, 80, 'novel_process_image', 'warning',
                                           {'process': proc, 'backend': {'source': obj.get('source'), 'event_type': et}})
        elif et == 'driver_load':
            image = obj.get('driver', {}).get('image') or proc.get('exe') or obj.get('image') or ''
            sha = self.normalize_hash(obj.get('driver', {}).get('sha256') or obj.get('hashes') or obj.get('driver', {}).get('hashes'))
            descriptor = {'identity': sha or image.lower(), 'image': image, 'sha256': sha}
            sigstatus = (obj.get('driver') or {}).get('signature_status') or obj.get('signature_status')
            severity = 'critical' if sigstatus and str(sigstatus).lower() not in ('valid', 'trusted') else 'warning'
            self.object_category_event('driver_image_identity', descriptor, 110, 'novel_driver_image', severity,
                                       {'driver': obj.get('driver') or {'image': image, 'sha256': sha, 'signature_status': sigstatus},
                                        'backend': {'source': obj.get('source'), 'event_type': et}})

    def backend_traffic_row(self, obj):
        raw = dict(obj.get('socket') or {})
        proc = self.backend_process(obj)
        proto = str(raw.get('protocol') or obj.get('protocol') or 'tcp').lower()
        remote_host = raw.get('destination_ip') or raw.get('remote_host') or ''
        remote_port = int(raw.get('destination_port') or raw.get('remote_port') or 0)
        if not remote_host and raw.get('remote'):
            remote_host, remote_port = split_ep(raw.get('remote'))
        transfer = dict(obj.get('transfer') or {})
        transfer['measured'] = True
        transfer.setdefault('bytes_up', int(obj.get('bytes_up') or 0))
        transfer.setdefault('bytes_down', int(obj.get('bytes_down') or 0))
        transfer['total_bytes'] = int(transfer.get('bytes_up') or 0) + int(transfer.get('bytes_down') or 0)
        transfer.setdefault('measurement_source', obj.get('measurement_source') or (obj.get('source') or 'backend') + '_syscall_bytes')
        transfer.setdefault('measurement_scope', 'payload_bytes_observed_since_backend_start')
        transfer.setdefault('cumulative', True)
        transfer.setdefault('complete', False)
        transfer.setdefault('includes_headers', False)
        return {
            'key': 'backend-traffic|' + str(obj.get('backend_event_id') or obj.get('ts') or ''),
            'protocol': proto, 'local': '', 'remote': (remote_host + ':' + str(remote_port)) if remote_host else '',
            'local_host': '', 'local_port': 0, 'remote_host': remote_host, 'remote_port': remote_port,
            'status': 'BACKEND_TRAFFIC', 'pid': obj.get('pid') or proc.get('pid') or 0,
            'direction': 'outbound', 'process': proc, 'transfer': transfer,
        }

    def ingest_backend_event(self, obj, deferred_store=None):
        if not isinstance(obj, dict) or not obj.get('source') or not obj.get('event_type'):
            return 0
        obj.setdefault('ts', nowiso())
        et = obj.get('event_type')
        if et == 'traffic_update':
            try:
                traffic_row = self.backend_traffic_row(obj)
                flow_key, signature, should_write = self.traffic_write_decision(traffic_row)
                if should_write and self.sink.upsert_traffic(traffic_row):
                    self.mark_traffic_written(flow_key, signature)
                    return 1
                return 0
            except Exception as e:
                if not self.traffic_error_reported:
                    self.traffic_error_reported = True
                    self.logline({'event': 'traffic_stats_backend_error', 'severity': 'warning', 'error': type(e).__name__ + ':' + str(e)})
                return 0
        if et == 'heartbeat':
            health = self.load_json(self.basedir / 'backend-health.json', {})
            health[obj['source']] = {'ts': obj.get('ts'), 'ingested_ts': nowiso(), 'version': obj.get('version')}
            self.save_json(self.basedir / 'backend-health.json', health)
            return 1
        category_key = None
        if et in ('network_connect', 'kernel_endpoint_observed'):
            sock0 = obj.get('socket') or {}
            dip0 = canonical_ip(sock0.get('destination_ip')) or str(sock0.get('destination_ip') or '')
            if not dip0 or dip0 in ('0.0.0.0', '::'):
                return 1
            row = self.backend_socket_row(obj)
            obj.setdefault('socket', {})['local'] = row.get('local')
            obj.setdefault('socket', {})['remote'] = row.get('remote')
            self.attach_transfer_evidence(row)
            try:
                flow_key, signature, should_write = self.traffic_write_decision(row)
                if should_write and self.sink.upsert_traffic(row):
                    self.mark_traffic_written(flow_key, signature)
            except Exception:
                pass
            payload = self.process_new_socket(row, backend_event=obj)
            obj['process'] = copy.deepcopy(row.get('process') or {})
            category_key = ((payload or {}).get('primary') or {}).get('id')
        elif et in ('process_create', 'driver_load'):
            self.ingest_backend_object(obj)
        elif et == 'kernel_driver_baseline':
            drv = ((obj.get('driver') or {}).get('name') or '').lower()
            if (drv in ('npf', 'npcap', 'winpcap') or drv.startswith('npcap') or drv.startswith('windivert')):
                descriptor = {'identity': drv, 'name': drv}
                self.object_category_event('capture_driver_baseline', descriptor, 105, 'prestart_capture_driver', 'warning',
                                           {'driver': obj.get('driver'),
                                            'backend': {'source': obj.get('source'), 'event_type': et},
                                            'note': 'capture-capability kernel driver already loaded when monitoring started: pre-initialization raw-traffic capability evidence'})
            else:
                self.object_category_event('kernel_driver_baseline', {'identity': drv, 'name': drv}, 15, 'baseline_network_driver', 'info',
                                           {'driver': obj.get('driver'),
                                            'backend': {'source': obj.get('source'), 'event_type': et}})
        store = True
        if et in ('network_connect', 'kernel_endpoint_observed'):
            remote = (obj.get('socket') or {}).get('remote') or ''
            proc = obj.get('process') or {}
            ident = proc.get('exe_sha256') or proc.get('exe') or proc.get('name') or str(obj.get('pid') or 0)
            dedupe_key = hashlib.sha256(jdump([et, ident, remote]).encode()).hexdigest()
            now = time.time()
            previous = float(self.backend_seen.get(dedupe_key) or 0)
            if now - previous < float(self.cfg.get('backend_event_dedupe_seconds', 60)):
                store = False
            else:
                self.backend_seen[dedupe_key] = now
        if store:
            if deferred_store is not None:
                deferred_store.append((obj, category_key))
            else:
                self.sink.insert_backend_event(obj, category_key=category_key)
        return 1

    def ingest_spool(self):
        offsets = self.load_json(self.basedir / 'spool-offsets.json', {})
        ingested = 0
        offsets_changed = False
        deferred_backend_rows = []
        backend_insert_batch = 512

        def flush_deferred_backend_rows():
            if not deferred_backend_rows:
                return 0
            rows = list(deferred_backend_rows)
            count = self.sink.insert_backend_events(rows)
            del deferred_backend_rows[:len(rows)]
            return count

        def spool_order(path):
            day = self.spool_shard_date(path.name) or '00000000'
            return (day, path.name)
        for path in sorted(self.spooldir.glob('*.jsonl'), key=spool_order):
            try:
                size = path.stat().st_size
                key = path.name
                offset = int(offsets.get(key, 0) or 0)
                if offset > size:
                    offset = 0
                with path.open('rb') as f:
                    f.seek(offset)
                    data = f.read(self.spool_read_chunk_bytes)
                if not data:
                    continue
                complete = len(data) if data.endswith(b'\n') else data.rfind(b'\n') + 1
                if complete <= 0:
                    continue
                for line in data[:complete].splitlines():
                    try:
                        ingested += self.ingest_backend_event(json.loads(line.decode('utf-8', 'replace')), deferred_backend_rows)
                    except Exception as e:
                        self.logline({'event': 'spool_parse_error', 'severity': 'warning', 'file': key, 'error': str(e), 'line': line[:500].decode('utf-8', 'replace')})
                    if len(deferred_backend_rows) >= backend_insert_batch:
                        flush_deferred_backend_rows()
                offsets[key] = offset + complete
                offsets_changed = True
            except Exception as e:
                self.logline({'event': 'spool_read_error', 'severity': 'warning', 'file': str(path), 'error': str(e)})
        if deferred_backend_rows:
            try:
                flush_deferred_backend_rows()
            except Exception as e:
                self.logline({'event': 'backend_batch_insert_error', 'severity': 'warning', 'error': type(e).__name__ + ':' + str(e),
                              'rows': len(deferred_backend_rows)})
                raise
        if ingested or self.debug or offsets_changed:
            self.save_json(self.basedir / 'spool-offsets.json', offsets)
        return ingested

    def object_category_event(self, kind, descriptor, weight, base_event, severity, extra):
        cid = cat_id(kind, descriptor)
        existing = self.category_known(cid)
        novel = not bool(existing)
        if novel:
            self.sink.add_category(kind, descriptor, trusted=False)
            self.note_category_added(cid)
        else:
            self.touch_category_async(cid)
        if novel:
            self.register_novelty(severity)
        if novel or self.debug:
            novelty = {'score': weight if novel else 0,
                       'primary': {'id': cid, 'kind': kind, 'weight': weight, 'descriptor': descriptor},
                       'new_categories': [{'id': cid, 'kind': kind, 'weight': weight, 'descriptor': descriptor}] if novel else [],
                       'known_category_count': 0 if novel else 1}
            self.logline({'event': base_event if novel else base_event + '_recurrence',
                          'severity': severity if novel else 'debug', 'novelty': novelty, **extra})


    def prune_storage(self, force=False):
        if not self.storage_retention_enabled:
            return None
        if not force and time.time() - self.last_storage_retention < self.storage_retention_interval:
            return None
        self.last_storage_retention = time.time()
        traffic_rollup_before_prune = self.rollup_traffic_daily(True) if self.traffic_daily_enabled else None
        now_dt = dt.datetime.now(UTC)
        low_event_cutoff = (now_dt - dt.timedelta(hours=self.low_severity_event_hours)).isoformat(timespec='milliseconds')
        process_cutoff = (now_dt - dt.timedelta(hours=self.backend_process_create_hours)).isoformat(timespec='milliseconds')
        network_cutoff = (now_dt - dt.timedelta(hours=self.backend_network_connect_hours)).isoformat(timespec='milliseconds')
        socket_cutoff = (now_dt - dt.timedelta(days=self.inactive_socket_days)).isoformat(timespec='milliseconds')
        traffic_cutoff = (now_dt - dt.timedelta(days=self.low_traffic_inactive_days)).isoformat(timespec='milliseconds')
        limit = int(self.storage_retention_batch)
        specs = [
            ('low_severity_events', 'events', 'idx_events_severity_ts', "severity IN ('trace','debug') AND event NOT LIKE 'novel%' AND ts<?", (low_event_cutoff,)),
            ('backend_process_create_events', 'backend_events', 'idx_backend_type_ts', "event_type='process_create' AND ts<?", (process_cutoff,)),
            ('backend_network_connect_events', 'backend_events', 'idx_backend_type_ts', "event_type='network_connect' AND ts<?", (network_cutoff,)),
            ('inactive_socket_rows', 'sockets', 'idx_sockets_last_seen', 'last_seen<?', (socket_cutoff,)),
        ]
        if self.traffic_daily_enabled:
            specs.append(('inactive_low_traffic_rows', 'traffic_stats', 'idx_traffic_last_seen', 'last_seen<? AND (COALESCE(bytes_up,0)+COALESCE(bytes_down,0))<?', (traffic_cutoff, self.low_traffic_lru_bytes)))
        stats = {'dry_run': self.storage_retention_dry_run, 'batch_limit': limit, 'deleted': {}, 'would_delete': {}, 'cutoffs': {
            'low_severity_events': low_event_cutoff, 'backend_process_create_events': process_cutoff,
            'backend_network_connect_events': network_cutoff, 'inactive_socket_rows': socket_cutoff,
            'inactive_low_traffic_rows': traffic_cutoff,
        }, 'policy': {
            'preserves_warning_critical_and_novelty_events': True,
            'preserves_driver_load_backend_events': True,
            'low_traffic_lru_bytes': self.low_traffic_lru_bytes,
            'traffic_detail_rolled_before_prune': bool(self.traffic_daily_enabled),
        }}
        stats['count_scan_mode'] = 'exact_dry_run_only'
        stats['delete_chunk_rows'] = self.storage_retention_delete_chunk
        stats['aggregate_before_prune'] = self.retention_aggregate_before_prune
        stats['aggregate_retention_days'] = self.retention_aggregate_days
        stats['aggregated_rows'] = {}
        stats['aggregated_groups'] = {}
        if traffic_rollup_before_prune:
            stats['traffic_rollup_before_prune'] = traffic_rollup_before_prune
        try:
            if self.storage_retention_dry_run:
                with self.sink.lock:
                    for label, table, index_name, where, params in specs:
                        indexed_table = '%s INDEXED BY %s' % (table, index_name)
                        count_sql = 'SELECT count(*) FROM %s WHERE %s' % (indexed_table, where)
                        stats['would_delete'][label] = int(self.sink.db.execute(count_sql, params).fetchone()[0] or 0)
            else:
                for label, table, index_name, where, params in specs:
                    indexed_table = '%s INDEXED BY %s' % (table, index_name)
                    select_sql = 'SELECT rowid AS retention_rowid,* FROM %s WHERE %s LIMIT ?' % (indexed_table, where)
                    deleted_total = 0
                    aggregated_rows = 0
                    aggregate_keys = set()
                    while deleted_total < limit:
                        chunk = min(self.storage_retention_delete_chunk, limit - deleted_total)
                        with self.sink.lock, self.sink.db:
                            rows = [dict(r) for r in self.sink.db.execute(select_sql, tuple(params) + (chunk,))]
                            if rows:
                                if self.retention_aggregate_before_prune:
                                    group_count = self.sink.aggregate_retention_batch(table, rows, aggregate_keys)
                                    if group_count is not None:
                                        aggregated_rows += len(rows)
                                ids = [self.sink.retention_row_id(row) for row in rows]
                                placeholders = ','.join('?' for _row in ids)
                                deleted = int(self.sink.db.execute('DELETE FROM %s WHERE rowid IN (%s)' % (table, placeholders), ids).rowcount or 0)
                            else:
                                deleted = 0
                        deleted_total += deleted
                        if deleted < chunk:
                            break
                    stats['deleted'][label] = deleted_total
                    stats['aggregated_rows'][label] = aggregated_rows
                    stats['aggregated_groups'][label] = len(aggregate_keys)
                aggregate_cutoff_day = (now_dt - dt.timedelta(days=self.retention_aggregate_days)).date().isoformat()
                with self.sink.lock, self.sink.db:
                    if self.retention_aggregate_before_prune:
                        stats['retention_aggregates_expired'] = self.sink.prune_retention_aggregates(aggregate_cutoff_day)
                    try:
                        self.sink.db.execute('PRAGMA wal_checkpoint(PASSIVE)')
                    except Exception:
                        pass
            changed = any(stats['deleted'].values()) or (self.storage_retention_dry_run and any(stats['would_delete'].values()))
            if changed or force or self.debug:
                self.logline({'event': 'storage_retention_prune', 'severity': 'notice' if changed else 'debug', **stats,
                              'evidence_note': 'only bounded low-severity/high-volume or inactive low-value rows are pruned; warning/critical novelty evidence and driver-load evidence are preserved'})
            return stats
        except Exception as e:
            self.logline({'event': 'storage_retention_error', 'severity': 'warning', 'error': type(e).__name__ + ':' + str(e)})
            return None

    def spool_shard_date(self, name):
        m = re.search(r'-(\d{8})\.jsonl$', name or '')
        return m.group(1) if m else ''

    def maintain_spool_archives(self, force=False):
        if not self.spool_retention_enabled:
            return None
        offsets_path = self.basedir / 'spool-offsets.json'
        offsets = self.load_json(offsets_path, {})
        if not isinstance(offsets, dict):
            offsets = {}
        today = dt.datetime.now(UTC).strftime('%Y%m%d')
        now = time.time()
        stats = {'archived': 0, 'bytes_before': 0, 'bytes_after': 0, 'expired_archives': 0, 'skipped_active': 0,
                 'skipped_incomplete': 0, 'errors': []}
        files = sorted(self.spooldir.glob('*.jsonl'))
        current_shards = {x.name for x in files if self.spool_shard_date(x.name) == today}
        try:
            for path in files:
                name = path.name
                try:
                    st = path.stat()
                    size = int(st.st_size)
                    consumed = int(offsets.get(name) or 0)
                    shard_day = self.spool_shard_date(name)
                    is_current_shard = bool(shard_day and shard_day == today)
                    legacy_covered = (not shard_day and any(x.startswith(name[:-6] + '-') for x in current_shards))
                    if is_current_shard:
                        stats['skipped_active'] += 1
                        continue
                    if consumed < size:
                        stats['skipped_incomplete'] += 1
                        continue
                    if not legacy_covered and now - float(st.st_mtime) < self.spool_archive_after_seconds:
                        stats['skipped_active'] += 1
                        continue
                    dst = path.with_name(name + '.gz')
                    tmp = path.with_name(name + '.gz.tmp')
                    try:
                        tmp.unlink()
                    except OSError:
                        pass
                    before_size, before_mtime = int(path.stat().st_size), int(path.stat().st_mtime_ns)
                    with path.open('rb') as fin, gzip.open(tmp, 'wb', compresslevel=max(1, min(9, self.spool_compresslevel))) as fout:
                        shutil.copyfileobj(fin, fout, length=1024 * 1024)
                    after_size, after_mtime = int(path.stat().st_size), int(path.stat().st_mtime_ns)
                    if (before_size, before_mtime) != (after_size, after_mtime):
                        tmp.unlink(missing_ok=True)
                        stats['skipped_active'] += 1
                        continue
                    tmp.replace(dst)
                    path.unlink()
                    offsets.pop(name, None)
                    stats['archived'] += 1
                    stats['bytes_before'] += before_size
                    stats['bytes_after'] += int(dst.stat().st_size)
                except Exception as e:
                    stats['errors'].append({'file': name, 'error': type(e).__name__ + ':' + str(e)})
            if self.spool_archive_retention_days > 0:
                cutoff = now - self.spool_archive_retention_days * 86400
                for path in sorted(self.spooldir.glob('*.jsonl.gz')):
                    try:
                        if path.stat().st_mtime < cutoff:
                            path.unlink()
                            stats['expired_archives'] += 1
                    except OSError:
                        continue
            if stats['archived'] or stats['expired_archives'] or stats['errors']:
                self.save_json(offsets_path, offsets)
                self.logline({'event': 'spool_retention', 'severity': 'warning' if stats['errors'] else 'notice', **stats,
                              'evidence_note': 'only fully consumed inactive JSONL spool files are compressed; unread tails are never archived or deleted'})
            return stats
        except Exception as e:
            self.logline({'event': 'spool_retention_error', 'severity': 'warning', 'error': type(e).__name__ + ':' + str(e)})
            return None

    def process_integrity_checks(self, force=False):
        if not self.process_integrity_enabled or process_integrity is None:
            return None
        now = time.time()
        if not force and now - self.last_process_integrity < max(60.0, self.process_integrity_interval):
            return None
        self.last_process_integrity = now
        try:
            settings = dict(self.process_integrity_settings)
            result = process_integrity.scan(settings)
        except Exception as e:
            self.logline({'event': 'process_integrity_error', 'severity': 'warning', 'error': type(e).__name__ + ':' + str(e)})
            return None
        state_old = self.load_json(self.process_integrity_state_file, {}) or {}
        previous = set(state_old.get('active_fingerprints') or [])
        old_checksums = state_old.get('custom_checksums') if isinstance(state_old.get('custom_checksums'), dict) else {}
        new_checksums = {}
        for row in result.get('checksum_instances') or []:
            if row.get('key') and row.get('sha256'):
                new_checksums[str(row['key'])] = row
        checksum_findings = []
        if bool(settings.get('custom_checksum_tracking_enabled', True)) and old_checksums:
            for key,row in sorted(new_checksums.items()):
                oldrow = old_checksums.get(key)
                if oldrow and oldrow.get('sha256') != row.get('sha256'):
                    checksum_findings.append({'pid': row.get('pid'), 'process_name': row.get('process_name'), 'exe': row.get('exe_path'), 'exe_path': row.get('exe_path'),
                        'kind': 'custom_instance_checksum_changed', 'severity': 'warning',
                        'meaning': 'the executable checksum changed between scans for the same custom/unowned process instance identity; verify whether this was an intentional build, deployment, or package update',
                        'previous_sha256': oldrow.get('sha256'), 'current_sha256': row.get('sha256'),
                        'previous_seen_ts': oldrow.get('ts'), 'package_manager': row.get('package_manager'), 'package_owned': row.get('package_owned')})
        if checksum_findings:
            result['findings'].extend(checksum_findings)
            result['finding_count'] = len(result.get('findings') or [])
        result['custom_checksum_instances'] = len(new_checksums)
        result['custom_checksum_changed_count'] = len(checksum_findings)
        active = []
        findings = list(result.get('findings') or [])
        for finding in findings:
            stable = dict(finding)
            stable.pop('pid', None)
            fp = hashlib.sha256(canon({k: stable.get(k) for k in ('kind', 'process_name', 'exe_path', 'exe')}).encode()).hexdigest()[:24]
            finding['fingerprint'] = fp
            active.append(fp)
        active_set = set(active)
        new_findings = [x for x in findings if x.get('fingerprint') not in previous]
        recurring = [x for x in findings if x.get('fingerprint') in previous]
        resolved_count = len(previous - active_set)
        summary = {k: result.get(k) for k in ('platform', 'processes_seen', 'processes_scanned', 'package_verified', 'package_unowned',
                                               'signature_valid', 'signature_not_signed', 'skipped', 'finding_count', 'mechanism',
                                               'duplicate_findings_suppressed', 'jit_memory_map_suppressed',
                                               'custom_checksum_instances', 'custom_checksum_changed_count')}
        summary['error_count'] = len(result.get('errors') or [])
        summary.update({'new_finding_count': len(new_findings), 'recurring_finding_count': len(recurring), 'resolved_fingerprint_count': resolved_count,
                        'interval_seconds': self.process_integrity_interval, 'raw_memory_scan': 'not_performed_unsafe_or_unportable'})
        self.logline({'event': 'process_integrity_scan', 'severity': 'warning' if new_findings else 'notice', **summary})
        for finding in findings[:int(settings.get('max_findings_per_scan') or 60)]:
            is_new = finding.get('fingerprint') not in previous
            sev = str(finding.get('severity') or 'warning')
            if not is_new and sev != 'critical':
                continue
            self.logline({'event': 'process_integrity_malformed', 'severity': sev,
                          'recurrence': not is_new, 'finding': finding,
                          'analysis_hint': ['verify whether a package update or intentional software deployment explains the mismatch before interpreting it as tampering',
                                            'for package digest mismatches, compare package reinstall time, file mtime, executing process parentage, and network evidence manually']})
        self.save_json(self.process_integrity_state_file, {'ts': nowiso(), 'active_fingerprints': sorted(active_set), 'scan_summary': summary,
                                                           'custom_checksums': {k: {**v, 'ts': nowiso()} for k,v in new_checksums.items()}})
        return result

    def deep_checks(self):
        system = platform.system().lower()
        self.process_integrity_checks(False)
        if system == 'linux':
            try:
                mods = {}
                for line in open('/proc/modules'):
                    parts = line.split()
                    if len(parts) >= 3:
                        name = parts[0]
                        sysdir = Path('/sys/module') / name
                        deps = [] if parts[3] == '-' else [x.strip() for x in parts[3].split(',') if x.strip()]
                        row = {'size': int(parts[1]) if parts[1].isdigit() else None, 'dependencies': deps,
                               'state': parts[4] if len(parts) > 4 else None}
                        for field in ('srcversion', 'version'):
                            try:
                                value = (sysdir / field).read_text(errors='replace').strip()
                                if value:
                                    row[field] = value
                            except Exception:
                                pass
                        mods[name] = row
                oldsnap = self.load_json(self.basedir / 'kernel-modules.json', {}) or {}
                oldmods = oldsnap.get('module_details') if isinstance(oldsnap.get('module_details'), dict) else {}
                old = set(oldmods or oldsnap.get('modules', []))
                if old:
                    for x in sorted(set(mods) - old):
                        self.object_category_event('kernel_module', {'module': x}, 90, 'novel_kernel_module', 'warning', {'module': x, 'module_detail': mods[x]})
                    for x in sorted(old - set(mods)):
                        self.logline({'event': 'kernel_module_removed', 'severity': 'notice', 'module': x,
                                      'previous_detail': oldmods.get(x), 'manual_validation_required': True})
                    for x in sorted(set(mods) & old):
                        previous = oldmods.get(x) or {}
                        compare_fields = ('size', 'dependencies', 'state', 'srcversion', 'version')
                        changed = {f: {'previous': previous.get(f), 'current': mods[x].get(f)} for f in compare_fields if previous.get(f) != mods[x].get(f)}
                        if changed and oldmods:
                            self.logline({'event': 'kernel_module_changed', 'severity': 'warning', 'module': x, 'changed_fields': changed,
                                          'manual_validation_required': True,
                                          'analysis_hint': ['verify whether a kernel update, module reload, driver update, or intentional administrative action explains the change before treating it as tampering']})
                self.save_json(self.basedir / 'kernel-modules.json', {'modules': sorted(mods), 'module_details': mods, 'ts': nowiso()})
            except Exception as e:
                self.logline({'event': 'deep_check_error', 'severity': 'warning', 'collector': 'modules', 'error': str(e)})
            for cmd in (['/opt/anomaly-detection/bin/kernel-audit'], ['kernel-audit']):
                try:
                    out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True, timeout=30)
                    bad = []
                    for line in out.splitlines():
                        if re.search(r'hidden|anomal|missing_from_proc_count=[1-9]|modules_in_memory_not_proc=\[\S', line, re.I):
                            bad.append(line)
                    if bad:
                        self.logline({'event': 'kernel_memory_crosscheck', 'severity': 'critical', 'evidence': bad[:40]})
                    elif self.debug:
                        self.logline({'event': 'kernel_memory_crosscheck', 'severity': 'debug', 'result': 'clean-or-unavailable-output', 'raw': out[-1000:]})
                    break
                except Exception:
                    continue
            try:
                ss = subprocess.check_output(['ss', '-H', '-tanup'], stderr=subprocess.DEVNULL, text=True, timeout=5)
                if self.debug:
                    self.logline({'event': 'socket_crosscheck_count', 'severity': 'debug',
                                  'netlink_rows': len([x for x in ss.splitlines() if x.strip()])})
            except Exception:
                pass
        elif system == 'windows':
            try:
                out = subprocess.check_output(['netstat', '-ano'], stderr=subprocess.DEVNULL, text=True, timeout=10)
                if self.debug:
                    count = len([x for x in out.splitlines() if re.match(r'\s*(TCP|UDP)\s', x)])
                    self.logline({'event': 'socket_crosscheck_count', 'severity': 'debug', 'netstat_rows': count})
            except Exception as e:
                self.logline({'event': 'deep_check_error', 'severity': 'warning', 'collector': 'netstat', 'error': str(e)})


    def prefetch_reverse_dns(self, rows):
        dns_cfg = self.cfg.get('reverse_dns') if isinstance(self.cfg.get('reverse_dns'), dict) else {}
        if not bool(dns_cfg.get('enabled', True)):
            return {'enabled': False, 'resolved': 0, 'pending': 0}
        workers = max(1, min(32, int(dns_cfg.get('workers', 8) or 8)))
        timeout = max(0.2, float(dns_cfg.get('timeout_seconds', 2.5) or 2.5))
        ips = []
        for row in rows:
            for key in ('remote_host', 'local_host'):
                ip = canonical_ip(row.get(key)) or row.get(key)
                if not ip or ip in self.ipcache:
                    continue
                try:
                    addr = ipaddress.ip_address(str(ip))
                    if addr.is_loopback or addr.is_multicast or addr.is_unspecified or not (addr.is_private or addr.is_global):
                        continue
                    ips.append(str(ip))
                except Exception:
                    pass
        ips = sorted(set(ips))[:int(dns_cfg.get('max_lookups_per_cycle', 256) or 256)]
        if not ips:
            return {'enabled': True, 'resolved': 0, 'pending': 0}
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix='sentineldiff-rdns')
        futures = {executor.submit(socket.gethostbyaddr, ip): ip for ip in ips}
        done, not_done = concurrent.futures.wait(futures, timeout=timeout)
        resolved = 0
        for fut in done:
            ip = futures[fut]
            try:
                base = ipinfo(ip, None, resolve=False)
                base['ptr'] = fut.result()[0].rstrip('.').lower()
                base['reverse_dns_parallel'] = True
                self.ipcache[ip] = base
                resolved += 1
            except Exception:
                self.ipcache[ip] = ipinfo(ip, None, resolve=False)
        for fut in not_done:
            ip = futures[fut]
            self.ipcache.setdefault(ip, ipinfo(ip, None, resolve=False))
            fut.cancel()
        executor.shutdown(wait=False, cancel_futures=True)
        return {'enabled': True, 'resolved': resolved, 'pending': len(not_done), 'lookups': len(ips)}

    def run_once(self, write_baseline=False):
        if psutil is None:
            self.logline({'event': 'startup_error', 'severity': 'critical', 'error': 'psutil_missing',
                          'remedy': 'install psutil or use the PyInstaller bundle'})
            return 2
        backend_ingested = self.ingest_spool()
        if backend_ingested and self.debug:
            self.logline({'event': 'backend_spool_ingested', 'severity': 'debug', 'count': backend_ingested})
        snap = self.snapshot()
        traffic_rows = self.ingest_snapshot_traffic(snap)
        if traffic_rows and self.debug:
            self.logline({'event': 'traffic_stats_updated', 'severity': 'debug', 'rows': traffic_rows})
        oldsock = self.current_socket_state()
        self.migrate_categories_if_needed(oldsock)
        if write_baseline or not oldsock:
            for row in snap.values():
                self.evaluate_socket(row, learning=True, trusted=True)
                self.sink.upsert_socket(row)
            self.write_socket_state(snap, force=True)
            self.logline({'event': 'baseline_written', 'severity': 'notice', 'socket_count': len(snap),
                          'traffic_rows': traffic_rows,
                          'category_count': self.sink.category_count(), 'platform': platform.platform()})
            return 0
        new = [k for k in snap if k not in oldsock]
        gone = [k for k in oldsock if k not in snap]
        closed_traffic_rows = self.ingest_closed_traffic(gone, oldsock)
        if closed_traffic_rows and self.debug:
            self.logline({'event': 'traffic_stats_finalized', 'severity': 'debug', 'rows': closed_traffic_rows})
        self.prefetch_reverse_dns([snap[k] for k in new] + [oldsock[k] for k in gone if self.log_closed])
        for k in new:
            self.sink.upsert_socket(snap[k])
            self.process_new_socket(snap[k])
        if self.log_closed:
            for k in gone:
                self.logline({'event': 'socket_closed', 'severity': 'trace', 'socket': self.enrich(oldsock[k])})
        self.write_socket_state(snap, force=bool(new or gone))
        self.flush_category_touches(False)
        return 0


    def dump_novel(self, limit=20):
        with self.sink.lock:
            rows = self.sink.db.execute('''SELECT id,ts,event,severity,novelty_score,primary_category,primary_kind,object_key,json
                FROM events WHERE event LIKE 'novel%' ORDER BY id DESC LIMIT ?''', (int(limit),)).fetchall()
        result=[]
        for r in rows:
            obj=json.loads(r['json'])
            sock=obj.get('socket') or {}
            proc=sock.get('process') or {}
            result.append({'id':r['id'],'ts':r['ts'],'event':r['event'],'severity':r['severity'],
                'novelty_score':r['novelty_score'],'primary_kind':r['primary_kind'],'primary_category':r['primary_category'],
                'process':proc.get('name'),'exe':proc.get('exe'),'exe_sha256':proc.get('exe_sha256'),
                'local':sock.get('local'),'remote':sock.get('remote'),
                'remote_ptr':(sock.get('remote_ip') or {}).get('ptr')})
        print(json.dumps(result,indent=2,sort_keys=True))
        return 0

    def stats(self):
        out = {'events': 0, 'categories': 0, 'sockets': 0, 'by_event': {}, 'by_severity': {}}
        with self.sink.lock:
            out['events'] = self.sink.db.execute('SELECT count(*) FROM events').fetchone()[0]
            out['categories'] = self.sink.db.execute('SELECT count(*) FROM categories').fetchone()[0]
            out['sockets'] = self.sink.db.execute('SELECT count(*) FROM sockets').fetchone()[0]
            for row in self.sink.db.execute('SELECT event,count(*) c FROM events GROUP BY event ORDER BY c DESC'):
                out['by_event'][row[0]] = row[1]
            for row in self.sink.db.execute('SELECT severity,count(*) c FROM events GROUP BY severity ORDER BY c DESC'):
                out['by_severity'][row[0] or 'null'] = row[1]
        print(json.dumps(out, indent=2, sort_keys=True))
        return 0

    def collector_control_update(self):
        control = {}
        if self.control_file.exists():
            try:
                raw = self.load_json(self.control_file, {})
                if not isinstance(raw, dict):
                    raise ValueError('collector control file must contain a JSON object')
                control = raw
                self.control_error_reported = False
            except Exception as e:
                if not self.control_error_reported:
                    self.logline({'event': 'collector_control_error', 'severity': 'warning',
                                  'error': str(e), 'path': str(self.control_file),
                                  'action': 'collector continues using the previous non-paused state'})
                    self.control_error_reported = True
                return False, {}
        paused = bool(control.get('paused'))
        if paused != self.control_paused:
            self.control_paused = paused
            self.logline({
                'event': 'collector_paused' if paused else 'collector_resumed',
                'severity': 'warning' if paused else 'notice',
                'pid': os.getpid(),
                'control_path': str(self.control_file),
                'actor': control.get('actor'),
                'reason': control.get('reason'),
                'control_ts': control.get('ts'),
                'meaning': 'polling, backend ingestion, packet triggers, and deep kernel checks are suspended while paused' if paused else 'normal evidence collection has resumed'
            })
        return paused, control

    def run(self, once=False, write_baseline=False, stats=False, dump_novel=0):
        service_mode = not (once or write_baseline or stats or dump_novel)
        if service_mode:
            # Mirror capture/backfill starts before collector writer threads so
            # the initial snapshot cannot race live evidence writes.
            if self.postgres_mirror:
                self.postgres_mirror.start()
            self.start_event_writer()
            self.start_maintenance_worker()
        self.logline({'event': 'service_start', 'severity': 'notice', 'platform': platform.platform(),
                      'pid': os.getpid(), 'python': sys.version.split()[0], 'adaptive_polling': self.adaptive})
        self.start_packet_ring()
        self.self_integrity(write_baseline)
        if stats:
            return self.stats()
        if dump_novel:
            return self.dump_novel(dump_novel)
        if once or write_baseline:
            return self.run_once(write_baseline)
        self.start_fast_estats()
        last_socket_poll = 0.0
        backend_ingest_interval = float(self.cfg.get('backend_ingest_interval_seconds', 0.5))
        while True:
            try:
                paused, _control = self.collector_control_update()
                if paused:
                    self.write_collector_heartbeat(paused=True)
                    time.sleep(min(5.0, max(1.0, self.polling_profile()['interval'])))
                    continue
                profile = self.polling_profile()
                now = time.time()
                if now - last_socket_poll >= float(profile['interval']):
                    self.run_once(False)
                    last_socket_poll = time.time()
                else:
                    self.ingest_spool()
                self.write_collector_heartbeat(profile=profile)
                sleep_for = min(float(profile['interval']), max(0.1, backend_ingest_interval))
            except KeyboardInterrupt:
                break
            except Exception as e:
                self.logline({'event': 'collector_error', 'severity': 'warning', 'error': str(e),
                              'traceback': traceback.format_exc()[-4000:]})
                sleep_for = self.polling_profile()['interval']
            time.sleep(sleep_for)
        self.write_collector_heartbeat(force=True)
        if self.postgres_mirror:
            self.postgres_mirror.stop()
        self.maintenance_stop.set()
        self.flush_category_touches(force=True)
        self.logline({'event': 'service_stop', 'severity': 'notice', 'pid': os.getpid()})
        self.flush_event_writer()
        return 0


def main():
    ap = argparse.ArgumentParser(description='SentinelDiff categorical host/network anomaly diff service')
    ap.add_argument('--root', default=str(Path(__file__).resolve().parent))
    ap.add_argument('--once', action='store_true')
    ap.add_argument('--write-baseline', action='store_true')
    ap.add_argument('--debug', action='store_true')
    ap.add_argument('--stats', action='store_true', help='print SQLite ingest statistics')
    ap.add_argument('--dump-novel', nargs='?', const=20, default=0, type=int, help='print newest categorical novelty events from SQLite')
    ap.add_argument('--integrity-baseline', action='store_true', help='write a new intentional-update integrity baseline and exit')
    ap.add_argument('--traffic-rollup', action='store_true', help='force one daily categorical traffic rollup/truncation pass and exit')
    ap.add_argument('--rotate-logs', action='store_true', help='force one gzip log-rotation pass and exit')
    ap.add_argument('--process-integrity-scan', action='store_true', help='force one passive running-process integrity scan and exit')
    ap.add_argument('--backfill-traffic-attribution', action='store_true', help='attribute measured unknown traffic rows from exact backend process evidence and exit')
    ap.add_argument('--storage-prune', action='store_true', help='run one bounded low-value storage retention pass and exit')
    ap.add_argument('--maintain-spool', action='store_true', help='compress fully consumed inactive backend spool files once and exit')
    ap.add_argument('--dovecot-monitor-scan', action='store_true', help='force one Dovecot journal/Maildir reconciliation scan and exit')
    ap.add_argument('--dovecot-monitor-setup', action='store_true', help='auto-discover and write dovecot-monitor.json, then exit')
    args = ap.parse_args()
    if args.storage_prune:
        sentinel = Sentinel(args.root, args.debug)
        print(json.dumps(sentinel.prune_storage(True), indent=2, sort_keys=True))
        return 0
    if args.maintain_spool:
        sentinel = Sentinel(args.root, args.debug)
        print(json.dumps(sentinel.maintain_spool_archives(True), indent=2, sort_keys=True))
        return 0
    if args.dovecot_monitor_setup:
        if not dovecot_monitor:
            print(json.dumps({'enabled': False, 'error': 'dovecot_monitor module unavailable'}))
            return 1
        cfg = dovecot_monitor.discover_config(args.root)
        path = Path(args.root) / 'dovecot-monitor.json'
        dovecot_monitor.save_json(path, cfg)
        print(json.dumps({'config_path': str(path), 'accounts': len(cfg.get('accounts') or []), 'spamassassin': cfg.get('spamassassin'), 'config': cfg}, indent=2, sort_keys=True))
        return 0
    if args.dovecot_monitor_scan:
        if not dovecot_monitor:
            print(json.dumps({'enabled': False, 'error': 'dovecot_monitor module unavailable'}))
            return 1
        events = []
        monitor = dovecot_monitor.DovecotMonitor(args.root, emit_event=lambda obj: events.append(obj), debug=args.debug,
                                                 state_path=Path(args.root) / 'baseline' / 'dovecot-monitor-diagnostic-state.json')
        print(json.dumps({'result': monitor.run(True), 'events': events}, indent=2, sort_keys=True))
        return 0
    if args.backfill_traffic_attribution:
        sentinel = Sentinel(args.root, args.debug)
        print(json.dumps(sentinel.backfill_short_lived_traffic(True), indent=2, sort_keys=True))
        return 0
    if args.rotate_logs:
        sentinel = Sentinel(args.root, args.debug)
        print(json.dumps(sentinel.rotate_logs(True), indent=2, sort_keys=True))
        return 0
    if args.process_integrity_scan:
        sentinel = Sentinel(args.root, args.debug)
        result = sentinel.process_integrity_checks(True)
        print(json.dumps(result or {'enabled': False}, indent=2, sort_keys=True))
        return 0
    if args.traffic_rollup:
        sentinel = Sentinel(args.root, args.debug)
        print(json.dumps(sentinel.rollup_traffic_daily(True), indent=2, sort_keys=True))
        return 0
    if args.integrity_baseline:
        sentinel = Sentinel(args.root, args.debug)
        sentinel.self_integrity(True)
        return 0
    return Sentinel(args.root, args.debug).run(args.once, args.write_baseline, args.stats, args.dump_novel)


if __name__ == '__main__':
    raise SystemExit(main())
