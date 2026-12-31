#!/usr/bin/env python3
"""Optional PostgreSQL fleet mirror for SentinelDiff.

SQLite remains the low-latency local evidence store.  When mirroring is enabled,
SQLite triggers append compact row images to mirror_outbox; per-target workers
apply those rows through PostgreSQL SECURITY DEFINER PL/pgSQL functions.  The
ingest role is granted EXECUTE only, while table access remains with the owner.
"""
import datetime as dt
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
import contextlib
import uuid
from pathlib import Path

from db_backend import DatabaseEndpoint, FleetMirrorBackend

try:
    import psycopg
    from psycopg.types.json import Jsonb
except Exception:  # optional dependency
    psycopg = None
    Jsonb = None

MIRROR_SCHEMA = 'sentineldiff'

# SQLite row columns mirrored for each purpose table.  PostgreSQL tables use
# the same column names plus computer_id; bulky SQLite JSON text becomes jsonb.
MIRROR_TABLES = {
    'events': {
        'key': 'id',
        'columns': ['id','ts','host','event','severity','novelty_score','primary_category','primary_kind','object_key','json'],
    },
    'categories': {
        'key': 'category_id',
        'columns': ['category_id','kind','descriptor','first_seen','last_seen','sightings','trusted','host'],
    },
    'sockets': {
        'key': 'socket_key',
        'columns': ['socket_key','first_seen','last_seen','protocol','local','remote','status','pid','process_name','exe_sha256','json'],
    },
    'backend_events': {
        'key': 'id',
        'columns': ['id','ts','ingested_ts','source','event_type','pid','process_name','remote','category_key','json'],
    },
    'traffic_stats': {
        'key': 'flow_key',
        'columns': ['flow_key','first_seen','last_seen','protocol','local_host','local_port','remote_host','remote_port','direction','pid','process_name','exe','exe_sha256','bytes_up','bytes_down','measurement_source','measurement_scope','measurement_complete','sample_count','json'],
    },
    'traffic_daily': {
        'key': 'category_key',
        'columns': ['day','category_key','protocol','remote_host','remote_port','direction','process_name','exe','exe_sha256','endpoint_scope','service_category','process_category','measurement_source','bytes_up','bytes_down','total_bytes','flow_count','sample_count','detail_rows_truncated','first_seen','last_seen','first_rollup_ts','last_rollup_ts','day_basis','json'],
    },
    'event_retention_daily': {
        'key': '',
        'columns': ['day','event','severity','primary_category','primary_kind','host','row_count','first_ts','last_ts','first_row_id','last_row_id','json'],
    },
    'backend_event_retention_daily': {
        'key': '',
        'columns': ['day','source','event_type','process_name','exe_sha256','remote_host','remote_port','protocol','direction','category_key','row_count','first_ts','last_ts','first_row_id','last_row_id','json'],
    },
    'socket_retention_daily': {
        'key': '',
        'columns': ['day','protocol','status','process_name','exe_sha256','remote_host','remote_port','direction','row_count','first_seen','last_seen','first_socket_key','last_socket_key','json'],
    },
}

# Natural keys used for update/delete/conflict handling in PostgreSQL.  Rowid
# based SQLite tables include computer_id because ids are only host-local.
NATURAL_KEYS = {
    'events': ['id'],
    'categories': ['category_id'],
    'sockets': ['socket_key'],
    'backend_events': ['id'],
    'traffic_stats': ['flow_key'],
    'traffic_daily': ['day','category_key'],
    'event_retention_daily': ['day','event','severity','primary_category','primary_kind','host'],
    'backend_event_retention_daily': ['day','source','event_type','process_name','exe_sha256','remote_host','remote_port','protocol','direction','category_key'],
    'socket_retention_daily': ['day','protocol','status','process_name','exe_sha256','remote_host','remote_port','direction'],
}

INTEGER_COLUMNS = {
    'id','novelty_score','sightings','trusted','pid','local_port','remote_port','bytes_up','bytes_down',
    'measurement_complete','sample_count','row_count','first_row_id','last_row_id','flow_count','detail_count','total_bytes','detail_rows_truncated'
}
JSON_COLUMNS = {'json'}


def utcnow():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='milliseconds')


def resolve_secret(value):
    """Resolve opt-in environment secret references.

    Plain strings are still accepted for local tests, but production target
    entries should use ``env:NAME`` so database passwords are not copied into
    collector configuration snapshots or deployment manifests.
    """
    if isinstance(value, str) and value.startswith('env:'):
        return os.environ.get(value[4:], '')
    return value


def normalize_target(target):
    target = dict(target or {})
    for key in ('password', 'setup_password', 'analyst_password'):
        if key in target:
            target[key] = resolve_secret(target.get(key))
    return target


def sha256_text(value):
    return hashlib.sha256(str(value or '').encode('utf-8')).hexdigest()


def json_sql(columns, alias):
    parts = []
    for col in columns:
        parts.append("'%s',%s.%s" % (col, alias, col))
    return 'json_object(' + ','.join(parts) + ')'


def ensure_sqlite_mirror_schema(db):
    with db:
        db.execute('''CREATE TABLE IF NOT EXISTS mirror_outbox(
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            table_name TEXT NOT NULL,
            op TEXT NOT NULL,
            row_key TEXT,
            payload_json TEXT NOT NULL,
            ts TEXT NOT NULL
        )''')
        db.execute('CREATE INDEX IF NOT EXISTS idx_mirror_outbox_seq ON mirror_outbox(seq)')
        db.execute('''CREATE TABLE IF NOT EXISTS mirror_target_state(
            target_key TEXT PRIMARY KEY,
            target_name TEXT,
            last_seq INTEGER NOT NULL DEFAULT 0,
            updated_ts TEXT,
            last_error TEXT
        )''')
        state_cols = {r[1] for r in db.execute('PRAGMA table_info(mirror_target_state)')}
        if 'backfill_complete' not in state_cols:
            db.execute('ALTER TABLE mirror_target_state ADD COLUMN backfill_complete INTEGER NOT NULL DEFAULT 0')


def install_sqlite_capture(db):
    """Install SQLite-specific CDC triggers.  This is deliberately SQLite SQL;
    PostgreSQL uses PL/pgSQL and never sees these trigger definitions."""
    ensure_sqlite_mirror_schema(db)
    with db:
        for table, spec in MIRROR_TABLES.items():
            cols = spec['columns']
            key = spec.get('key') or ''
            for op, alias in (('insert','NEW'),('update','NEW'),('delete','OLD')):
                trigger = 'sd_mirror_%s_%s' % (table, op)
                row_key = "COALESCE(CAST(%s.%s AS TEXT),'')" % (alias, key) if key else "''"
                body = json_sql(cols, alias)
                timing = 'AFTER INSERT' if op == 'insert' else ('AFTER UPDATE' if op == 'update' else 'AFTER DELETE')
                db.execute('DROP TRIGGER IF EXISTS %s' % trigger)
                db.execute('''CREATE TRIGGER %s %s ON %s BEGIN
                    INSERT INTO mirror_outbox(table_name,op,row_key,payload_json,ts)
                    VALUES('%s','%s',%s,%s,strftime('%%Y-%%m-%%dT%%H:%%M:%%f+00:00','now'));
                END''' % (trigger, timing, table, table, op, row_key, body))


def backfill_sqlite_to_outbox(db, target_key, target_name, batch_rows=500, progress=None, lock=None):
    """Snapshot existing SQLite rows as idempotent upsert CDC records."""
    inserted = 0
    with (lock or contextlib.nullcontext()), db:
        db.execute("INSERT OR IGNORE INTO mirror_target_state(target_key,target_name,last_seq,updated_ts,backfill_complete) VALUES(?,?,0,?,0)",
                   (target_key, target_name, utcnow()))
    for table, spec in MIRROR_TABLES.items():
        cols = spec['columns']
        key = spec.get('key') or ''
        after = 0
        while True:
            with (lock or contextlib.nullcontext()), db:
                rows = list(db.execute('SELECT rowid AS _mirror_rowid,* FROM %s WHERE rowid>? ORDER BY rowid LIMIT ?' % table,
                                       (after, int(batch_rows))))
            if not rows:
                break
            vals = []
            for row in rows:
                row = dict(row)
                after = int(row['_mirror_rowid'])
                payload = {c: row.get(c) for c in cols}
                row_key = str(row.get(key) or '') if key else ''
                vals.append((table, 'upsert', row_key, json.dumps(payload, separators=(',', ':'), default=str), utcnow()))
            with (lock or contextlib.nullcontext()), db:
                db.executemany('INSERT INTO mirror_outbox(table_name,op,row_key,payload_json,ts) VALUES(?,?,?,?,?)', vals)
            inserted += len(vals)
            if progress:
                progress(table, inserted)
            if len(rows) < int(batch_rows):
                break
    with (lock or contextlib.nullcontext()), db:
        db.execute('UPDATE mirror_target_state SET backfill_complete=1,updated_ts=? WHERE target_key=?', (utcnow(), target_key))
    return inserted


def uninstall_sqlite_capture(db):
    with db:
        for table in MIRROR_TABLES:
            for op in ('insert','update','delete'):
                db.execute('DROP TRIGGER IF EXISTS sd_mirror_%s_%s' % (table, op))


def load_computer_identity(root):
    path = Path(root) / 'baseline' / 'computer-identity.json'
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {}
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding='utf-8'))
        except Exception:
            data = {}
    changed = False
    if not data.get('computer_id'):
        data['computer_id'] = str(uuid.uuid4())
        data['created_ts'] = utcnow()
        changed = True
    if not isinstance(data.get('api_keys'), dict):
        data['api_keys'] = {}
        changed = True
    if changed:
        save_computer_identity(path, data)
    return path, data


def save_computer_identity(path, data):
    tmp = Path(str(path) + '.tmp')
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding='utf-8')
    tmp.replace(path)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def target_settings(cfg):
    root_cfg = cfg.get('postgresql_mirrors') if isinstance(cfg.get('postgresql_mirrors'), dict) else {}
    if not root_cfg and isinstance(cfg.get('postgresql_mirror'), dict):
        # Compatibility shape for a single target.
        one = dict(cfg.get('postgresql_mirror') or {})
        root_cfg = {'enabled': one.pop('enabled', False), 'targets': [one]}
    out = {
        'enabled': bool(root_cfg.get('enabled', False)),
        'batch_rows': max(1, int(root_cfg.get('batch_rows', 250))),
        'connect_timeout_seconds': max(1, int(root_cfg.get('connect_timeout_seconds', 5))),
        'idle_sleep_seconds': max(0.1, float(root_cfg.get('idle_sleep_seconds', 0.5))),
        'error_sleep_seconds': max(1.0, float(root_cfg.get('error_sleep_seconds', 10))),
        'outbox_cleanup_seconds': max(10.0, float(root_cfg.get('outbox_cleanup_seconds', 60))),
        'backfill_existing': bool(root_cfg.get('backfill_existing', True)),
        'backfill_batch_rows': max(1, int(root_cfg.get('backfill_batch_rows', 500))),
        'targets': [],
    }
    for idx, item in enumerate(root_cfg.get('targets') or []):
        if not isinstance(item, dict) or not item.get('enabled', True):
            continue
        t = normalize_target(item)
        t.setdefault('name', 'target%d' % idx)
        t.setdefault('port', 5432)
        t.setdefault('dbname', 'sentineldiff')
        t.setdefault('user', 'sentineldiff_ingest')
        t.setdefault('sslmode', 'prefer')
        identity = '|'.join(str(t.get(k) or '') for k in ('target_id','name','host','port','dbname','user'))
        t['target_key'] = sha256_text(identity)[:24]
        out['targets'].append(t)
    out['enabled'] = out['enabled'] and bool(out['targets'])
    return out


def connect_pg(target, dbname=None, setup=False, timeout=5):
    if psycopg is None:
        raise RuntimeError('psycopg is not installed')
    user_key = 'setup_user' if setup and target.get('setup_user') else 'user'
    pass_key = 'setup_password' if setup and target.get('setup_password') else 'password'
    return psycopg.connect(
        host=target.get('host') or 'localhost', port=int(target.get('port') or 5432),
        dbname=dbname or target.get('dbname') or 'sentineldiff', user=target.get(user_key),
        password=target.get(pass_key) or None, sslmode=target.get('sslmode') or 'prefer',
        connect_timeout=int(target.get('connect_timeout_seconds') or timeout), autocommit=True)


def pg_type(col):
    if col in INTEGER_COLUMNS:
        return 'BIGINT'
    if col in JSON_COLUMNS:
        return 'JSONB'
    return 'TEXT'



def sql_literal(value):
    return "'" + str(value or '').replace("'", "''") + "'"


def ident(value):
    value = str(value or '')
    if not value or not (value[0].isalpha() or value[0] == '_') or not value.replace('_','').isalnum():
        raise ValueError('unsafe SQL identifier: ' + value)
    return value


def create_table_sql(table):
    cols = MIRROR_TABLES[table]['columns']
    defs = ['computer_id UUID NOT NULL']
    for col in cols:
        defs.append('%s %s' % (col, pg_type(col)))
    keys = ','.join(['computer_id'] + NATURAL_KEYS[table])
    return 'CREATE TABLE IF NOT EXISTS %s.%s(%s, PRIMARY KEY(%s))' % (MIRROR_SCHEMA, table, ','.join(defs), keys)


def extract_expr(col):
    raw = "v->>'%s'" % col
    if col in INTEGER_COLUMNS:
        return '%s.mirror_bigint(%s)' % (MIRROR_SCHEMA, raw)
    if col in JSON_COLUMNS:
        return '(%s)::JSONB' % raw
    return raw


def apply_case_sql(table):
    cols = MIRROR_TABLES[table]['columns']
    keys = NATURAL_KEYS[table]
    insert_cols = ','.join(['computer_id'] + cols)
    values = ','.join(extract_expr(c) for c in cols)
    conflict = ','.join(['computer_id'] + keys)
    update_cols = [c for c in cols if c not in keys]
    updates = ','.join('%s=EXCLUDED.%s' % (c, c) for c in update_cols) or (keys[0] + '=EXCLUDED.' + keys[0])
    delete_where = []
    for c in keys:
        if c in INTEGER_COLUMNS:
            delete_where.append("%s IS NOT DISTINCT FROM (v->>'%s')::BIGINT" % (c, c))
        else:
            delete_where.append("%s IS NOT DISTINCT FROM (v->>'%s')" % (c, c))
    return """      ELSIF r->>'table' = '%s' THEN
        IF r->>'op' = 'delete' THEN
          DELETE FROM %s.%s WHERE computer_id=p_computer_id AND %s;
        ELSE
          INSERT INTO %s.%s(%s)
          VALUES(p_computer_id,%s)
          ON CONFLICT(%s) DO UPDATE SET %s;
        END IF;
""" % (table, MIRROR_SCHEMA, table, ' AND '.join(delete_where), MIRROR_SCHEMA, table,
       insert_cols, values, conflict, updates)


def mirror_schema_sql():
    tables = '\n'.join(create_table_sql(t) + ';' for t in MIRROR_TABLES)
    migrations = []
    for table, spec in MIRROR_TABLES.items():
        for col in spec['columns']:
            migrations.append('ALTER TABLE %s.%s ADD COLUMN IF NOT EXISTS %s %s;' % (MIRROR_SCHEMA, table, col, pg_type(col)))
    migrations = '\n'.join(migrations)
    cases = ''.join(apply_case_sql(t) for t in MIRROR_TABLES).replace('      ELSIF', '      IF', 1)
    return """
CREATE SCHEMA IF NOT EXISTS %(schema)s;
CREATE TABLE IF NOT EXISTS %(schema)s.computers(
  computer_id UUID PRIMARY KEY,
  api_key_hash TEXT NOT NULL,
  hostname TEXT,
  first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked BOOLEAN NOT NULL DEFAULT false
);
CREATE TABLE IF NOT EXISTS %(schema)s.mirror_errors(
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  computer_id UUID,
  table_name TEXT,
  op TEXT,
  payload JSONB,
  error TEXT,
  ts TIMESTAMPTZ NOT NULL DEFAULT now()
);
%(tables)s
%(migrations)s
CREATE INDEX IF NOT EXISTS idx_sd_events_ts ON %(schema)s.events(computer_id,ts);
CREATE INDEX IF NOT EXISTS idx_sd_backend_ts ON %(schema)s.backend_events(computer_id,event_type,ts);
CREATE INDEX IF NOT EXISTS idx_sd_traffic_seen ON %(schema)s.traffic_stats(computer_id,last_seen);
CREATE INDEX IF NOT EXISTS idx_sd_sockets_seen ON %(schema)s.sockets(computer_id,last_seen);
CREATE INDEX IF NOT EXISTS idx_sd_mirror_errors_ts ON %(schema)s.mirror_errors(computer_id,ts);
CREATE OR REPLACE VIEW %(schema)s.computer_fleet AS
  SELECT computer_id,hostname,first_seen,last_seen,revoked FROM %(schema)s.computers;
CREATE OR REPLACE FUNCTION %(schema)s.mirror_bigint(p_value TEXT)
RETURNS BIGINT LANGUAGE plpgsql IMMUTABLE SET search_path=%(schema)s,pg_catalog AS $$
BEGIN
  IF p_value IS NULL OR p_value='' THEN RETURN NULL; END IF;
  RETURN p_value::BIGINT;
EXCEPTION WHEN others THEN
  RETURN NULL;
END $$;
CREATE OR REPLACE FUNCTION %(schema)s.enroll_computer(p_computer_id UUID,p_api_key TEXT,p_hostname TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path=%(schema)s,pg_catalog AS $$
BEGIN
  INSERT INTO %(schema)s.computers(computer_id,api_key_hash,hostname)
  VALUES(p_computer_id,encode(public.digest(p_api_key,'sha256'),'hex'),p_hostname)
  ON CONFLICT(computer_id) DO UPDATE SET
    api_key_hash=encode(public.digest(p_api_key,'sha256'),'hex'),
    hostname=EXCLUDED.hostname,last_seen=now(),revoked=false;
END $$;
CREATE OR REPLACE FUNCTION %(schema)s.apply_mirror_batch(p_computer_id UUID,p_api_key TEXT,p_batch JSONB)
RETURNS INTEGER LANGUAGE plpgsql SECURITY DEFINER SET search_path=%(schema)s,pg_catalog AS $$
DECLARE
  r JSONB;
  v JSONB;
  n INTEGER := 0;
  valid BOOLEAN;
BEGIN
  SELECT NOT revoked AND api_key_hash=encode(public.digest(p_api_key,'sha256'),'hex')
    INTO valid FROM %(schema)s.computers WHERE computer_id=p_computer_id;
  IF NOT COALESCE(valid,false) THEN
    RAISE EXCEPTION 'invalid computer identity or api key' USING ERRCODE='28000';
  END IF;
  UPDATE %(schema)s.computers SET last_seen=now() WHERE computer_id=p_computer_id;
  FOR r IN SELECT value FROM jsonb_array_elements(p_batch) LOOP
    BEGIN
      v := r->'payload';
%(cases)s
      END IF;
      n := n + 1;
    EXCEPTION WHEN others THEN
      INSERT INTO %(schema)s.mirror_errors(computer_id,table_name,op,payload,error)
      VALUES(p_computer_id,r->>'table',r->>'op',r,SQLERRM);
    END;
  END LOOP;
  RETURN n;
END $$;
REVOKE ALL ON FUNCTION %(schema)s.mirror_bigint(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION %(schema)s.enroll_computer(uuid,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION %(schema)s.apply_mirror_batch(uuid,text,jsonb) FROM PUBLIC;
""" % {'schema': MIRROR_SCHEMA, 'tables': tables, 'migrations': migrations, 'cases': cases}


def ensure_pg_schema(conn):
    conn.execute('CREATE EXTENSION IF NOT EXISTS pgcrypto')
    conn.execute(mirror_schema_sql())


def bootstrap_target(target, computer_id, api_key, hostname):
    """Create/update schema and enroll this computer.  In production use a
    setup_user that owns the database; runtime ingest only needs EXECUTE."""
    admin_db = target.get('setup_dbname') or 'postgres'
    dbname = ident(target.get('dbname') or 'sentineldiff')
    database_created = False
    with connect_pg(target, dbname=admin_db, setup=True) as admin:
        exists = admin.execute('select 1 from pg_database where datname=%s', (dbname,)).fetchone()
        if not exists:
            admin.execute('CREATE DATABASE %s' % dbname)
            database_created = True
    with connect_pg(target, dbname=dbname, setup=True) as conn:
        ensure_pg_schema(conn)
        conn.execute('select %s.enroll_computer(%%s,%%s,%%s)' % MIRROR_SCHEMA,
                     (str(computer_id), api_key, hostname))
        runtime_user = target.get('user')
        setup_user = target.get('setup_user') or target.get('user')
        if runtime_user and runtime_user != setup_user:
            runtime_user = ident(runtime_user)
            if not conn.execute('select 1 from pg_roles where rolname=%s', (runtime_user,)).fetchone():
                conn.execute('CREATE ROLE %s LOGIN' % runtime_user)
            if target.get('password'):
                conn.execute('ALTER ROLE %s PASSWORD %s' % (runtime_user, sql_literal(target.get('password'))))
            conn.execute('GRANT USAGE ON SCHEMA %s TO %s' % (MIRROR_SCHEMA, runtime_user))
            conn.execute('GRANT EXECUTE ON FUNCTION %s.apply_mirror_batch(uuid,text,jsonb) TO %s' % (MIRROR_SCHEMA, runtime_user))
            if database_created:
                conn.execute('GRANT CONNECT ON DATABASE %s TO %s' % (dbname, runtime_user))
        if database_created:
            # Databases created by this provisioning path are dedicated fleet
            # mirrors. Existing/shared databases are deliberately not re-scoped
            # because other applications may depend on PUBLIC CONNECT.
            conn.execute('REVOKE CONNECT ON DATABASE %s FROM PUBLIC' % dbname)
        analyst_user = target.get('analyst_user')
        if analyst_user:
            analyst_user = ident(analyst_user)
            if not conn.execute('select 1 from pg_roles where rolname=%s', (analyst_user,)).fetchone():
                conn.execute('CREATE ROLE %s LOGIN' % analyst_user)
            if target.get('analyst_password'):
                conn.execute('ALTER ROLE %s PASSWORD %s' % (analyst_user, sql_literal(target.get('analyst_password'))))
            conn.execute('GRANT USAGE ON SCHEMA %s TO %s' % (MIRROR_SCHEMA, analyst_user))
            if database_created:
                conn.execute('GRANT CONNECT ON DATABASE %s TO %s' % (dbname, analyst_user))
            for table in MIRROR_TABLES:
                conn.execute('GRANT SELECT ON %s.%s TO %s' % (MIRROR_SCHEMA, table, analyst_user))
            conn.execute('GRANT SELECT ON %s.computer_fleet TO %s' % (MIRROR_SCHEMA, analyst_user))
            conn.execute('GRANT SELECT ON %s.mirror_errors TO %s' % (MIRROR_SCHEMA, analyst_user))
    return True


class PostgresMirrorWorker(threading.Thread):
    def __init__(self, manager, target):
        super().__init__(daemon=True, name='sentineldiff-pg-mirror-' + str(target.get('name')))
        self.manager = manager
        self.target = target
        self.stop_event = threading.Event()
        self.ready = False

    def log(self, obj):
        self.manager.log(obj, self.target)

    def outbox_batch(self, after_seq, limit):
        with self.manager.sink.lock:
            rows = self.manager.sink.db.execute('''SELECT seq,table_name,op,payload_json FROM mirror_outbox
                WHERE seq>? ORDER BY seq LIMIT ?''', (after_seq, limit)).fetchall()
        return [(int(r['seq']), {'table': r['table_name'], 'op': r['op'], 'payload': json.loads(r['payload_json'])}) for r in rows]

    def backfill_complete(self):
        with self.manager.sink.lock:
            row = self.manager.sink.db.execute('SELECT backfill_complete FROM mirror_target_state WHERE target_key=?', (self.target['target_key'],)).fetchone()
        return bool(row and int(row['backfill_complete'] or 0))

    def checkpoint(self):
        with self.manager.sink.lock:
            row = self.manager.sink.db.execute('SELECT last_seq FROM mirror_target_state WHERE target_key=?', (self.target['target_key'],)).fetchone()
        return int(row['last_seq'] if row else 0)

    def save_checkpoint(self, seq, error=None):
        with self.manager.sink.lock, self.manager.sink.db:
            self.manager.sink.db.execute('''INSERT INTO mirror_target_state(target_key,target_name,last_seq,updated_ts,last_error)
                VALUES(?,?,?,?,?) ON CONFLICT(target_key) DO UPDATE SET target_name=excluded.target_name,
                last_seq=excluded.last_seq,updated_ts=excluded.updated_ts,last_error=excluded.last_error''',
                (self.target['target_key'], self.target.get('name'), int(seq), utcnow(), error))

    def connect_once(self):
        return connect_pg(self.target, timeout=self.manager.settings['connect_timeout_seconds'])

    def run(self):
        settings = self.manager.settings
        computer_id = self.manager.identity['computer_id']
        api_key = self.manager.api_key_for(self.target)
        hostname = self.manager.hostname
        while not self.stop_event.is_set():
            try:
                if not self.ready:
                    bootstrap_target(self.target, computer_id, api_key, hostname)
                    self.ready = True
                    self.log({'event': 'postgresql_mirror_ready', 'target': self.target.get('name')})
                last = self.checkpoint()
                batch = self.outbox_batch(last, settings['batch_rows'])
                if not batch:
                    self.save_checkpoint(last, None)
                    self.stop_event.wait(settings['idle_sleep_seconds'])
                    continue
                payload = [item for _seq, item in batch]
                with self.connect_once() as conn:
                    conn.execute('select %s.apply_mirror_batch(%%s,%%s,%%s)' % MIRROR_SCHEMA,
                                 (str(computer_id), api_key, Jsonb(payload))).fetchone()
                self.save_checkpoint(batch[-1][0], None)
            except Exception as e:
                self.ready = False
                err = type(e).__name__ + ':' + str(e)
                try:
                    self.save_checkpoint(self.checkpoint(), err)
                except Exception:
                    pass
                self.log({'event': 'postgresql_mirror_error', 'target': self.target.get('name'), 'error': err})
                self.stop_event.wait(settings['error_sleep_seconds'])


class PostgresMirrorManager(FleetMirrorBackend):
    purpose = 'fleet_evidence_mirroring'
    dialect = 'postgresql-plpgsql-security-definer'

    def __init__(self, root, sink, cfg):
        self.root = Path(root)
        self.sink = sink
        self.settings = target_settings(cfg)
        self.enabled = bool(self.settings.get('enabled'))
        self.hostname = os.uname().nodename if hasattr(os, 'uname') else os.environ.get('COMPUTERNAME', 'unknown')
        self.identity_path = None
        self.identity = {}
        self.workers = []
        self.identity_lock = threading.Lock()
        self.backfill_lock = threading.Lock()
        self.logdir = self.root / 'logs'
        if self.enabled:
            self.identity_path, self.identity = load_computer_identity(self.root)
        self.endpoint = DatabaseEndpoint(purpose=self.purpose, dialect=self.dialect,
                                         location='postgresql-targets', computer_id=(self.identity or {}).get('computer_id'))

    def api_key_for(self, target):
        with self.identity_lock:
            keys = self.identity.setdefault('api_keys', {})
            key = keys.get(target['target_key'])
            if not key:
                key = 'sdk1_' + secrets.token_urlsafe(32)
                keys[target['target_key']] = key
                save_computer_identity(self.identity_path, self.identity)
            return key

    def incomplete_backfill_targets(self):
        incomplete = []
        with self.sink.lock:
            for target in self.settings.get('targets') or []:
                row = self.sink.db.execute('SELECT backfill_complete FROM mirror_target_state WHERE target_key=?',
                                           (target['target_key'],)).fetchone()
                if not row or not int(row['backfill_complete'] or 0):
                    incomplete.append(target)
        return incomplete

    def perform_startup_backfill(self):
        """Perform the one shared first-enable snapshot before collector writers start.

        The SQLite outbox is shared fan-out state. One snapshot serves every
        currently configured target; doing it synchronously during service
        startup avoids stale snapshot rows racing live CDC rows. A target added
        later is detected by its absent/incomplete per-target state on the next
        collector restart and causes another idempotent snapshot.
        """
        with self.backfill_lock:
            incomplete = self.incomplete_backfill_targets()
            if not incomplete:
                return 0
            first = incomplete[0]
            count = backfill_sqlite_to_outbox(self.sink.db, first['target_key'], first.get('name'),
                                              self.settings.get('backfill_batch_rows', 500), lock=self.sink.lock)
            with self.sink.lock, self.sink.db:
                for target in self.settings.get('targets') or []:
                    self.sink.db.execute('''INSERT INTO mirror_target_state(target_key,target_name,last_seq,updated_ts,backfill_complete)
                        VALUES(?,?,0,?,1)
                        ON CONFLICT(target_key) DO UPDATE SET backfill_complete=1,updated_ts=excluded.updated_ts''',
                        (target['target_key'], target.get('name'), utcnow()))
            return count

    def install_capture(self):
        if self.enabled:
            install_sqlite_capture(self.sink.db)
        else:
            uninstall_sqlite_capture(self.sink.db)

    def log(self, obj, target=None):
        self.logdir.mkdir(parents=True, exist_ok=True)
        obj = dict(obj)
        obj.setdefault('ts', utcnow())
        obj.setdefault('computer_id', (self.identity or {}).get('computer_id'))
        if target:
            obj.setdefault('target_key', target.get('target_key'))
        with (self.logdir / 'postgres-mirror.jsonl').open('a', encoding='utf-8') as f:
            f.write(json.dumps(obj, sort_keys=True, separators=(',', ':')) + '\n')

    def start(self):
        if not self.enabled or self.workers:
            return 0
        if self.settings.get('backfill_existing', True):
            count = self.perform_startup_backfill()
            if count:
                self.log({'event': 'postgresql_mirror_backfill', 'rows': count, 'startup_synchronous': True})
        for target in self.settings['targets']:
            # Generate all first-launch keys single-threaded before workers race
            # to enroll parallel independent targets.
            self.api_key_for(target)
            worker = PostgresMirrorWorker(self, target)
            worker.start()
            self.workers.append(worker)
        return len(self.workers)

    def stop(self):
        for worker in self.workers:
            worker.stop_event.set()
        for worker in self.workers:
            worker.join(timeout=3)

    def ensure_schema(self):
        if not self.enabled:
            return False
        for target in self.settings.get('targets') or []:
            bootstrap_target(target, self.identity['computer_id'], self.api_key_for(target), self.hostname)
        return True

    def health(self):
        status = self.status()
        return {'enabled': status.get('enabled'), 'target_count': status.get('target_count'), 'workers': status.get('workers')}

    def cleanup_outbox(self):
        """Delete rows only after every configured target has checkpointed them.
        A missing/offline target checkpoint therefore preserves the SQLite CDC
        backlog instead of silently discarding fleet evidence."""
        if not self.enabled:
            return 0
        keys = [t['target_key'] for t in self.settings.get('targets') or []]
        if not keys:
            return 0
        placeholders = ','.join('?' for _ in keys)
        with self.sink.lock, self.sink.db:
            rows = list(self.sink.db.execute('SELECT target_key,last_seq FROM mirror_target_state WHERE target_key IN (%s)' % placeholders, keys))
            if len(rows) < len(keys):
                return 0
            checkpoint = min(int(r['last_seq'] or 0) for r in rows)
            if checkpoint <= 0:
                return 0
            deleted = int(self.sink.db.execute('DELETE FROM mirror_outbox WHERE seq<=?', (checkpoint,)).rowcount or 0)
        return deleted

    def status(self):
        if not self.enabled:
            return {'enabled': False, 'targets': []}
        rows = []
        with self.sink.lock:
            for row in self.sink.db.execute('SELECT * FROM mirror_target_state ORDER BY target_key'):
                rows.append(dict(row))
        return {'enabled': True, 'computer_id': self.identity.get('computer_id'), 'target_count': len(self.settings['targets']),
                'workers': len([w for w in self.workers if w.is_alive()]), 'targets': rows}


def canonical_mirror_value(column, value):
    if value is None:
        return None
    if column in JSON_COLUMNS:
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except Exception:
                pass
        return json.dumps(value, sort_keys=True, separators=(',', ':'), default=str)
    if column in INTEGER_COLUMNS:
        try:
            return int(value)
        except Exception:
            return str(value)
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, separators=(',', ':'), default=str)
    return str(value)


def mirror_row_digest(table, columns, values):
    canonical = [canonical_mirror_value(c, v) for c, v in zip(columns, values)]
    encoded = json.dumps(canonical, sort_keys=False, separators=(',', ':')).encode('utf-8')
    return int.from_bytes(hashlib.sha256(encoded).digest(), 'big')


def digest_rows(rows, table, columns):
    count = 0
    total = 0
    modulus = 1 << 256
    for values in rows:
        count += 1
        total = (total + mirror_row_digest(table, columns, values)) % modulus
    return count, '%064x' % total


def compare_sqlite_postgres(sqlite_path, pgconn, computer_id, tables=None):
    """Compare local SQLite mirror tables with PostgreSQL rows for one computer.

    Row order is intentionally ignored. Each row is canonicalized, hashed, and
    combined as an order-independent multiset digest so exact parity can be
    checked without loading both databases into memory or depending on NULL
    ordering differences between SQLite and PostgreSQL.
    """
    selected = list(tables or MIRROR_TABLES)
    result = {'computer_id': computer_id, 'tables': {}, 'ok': True}
    sdb = sqlite3.connect(str(sqlite_path), timeout=10)
    try:
        for table in selected:
            spec = MIRROR_TABLES[table]
            cols = spec['columns']
            colsql = ','.join(cols)
            scur = sdb.execute('SELECT %s FROM %s' % (colsql, table))
            scount, sdigest = digest_rows(scur, table, cols)
            pcur = pgconn.execute('SELECT %s FROM %s.%s WHERE computer_id=%%s' % (colsql, MIRROR_SCHEMA, table), (str(computer_id),))
            pcount, pdigest = digest_rows(pcur, table, cols)
            ok = scount == pcount and sdigest == pdigest
            result['tables'][table] = {'sqlite_rows': scount, 'postgres_rows': pcount,
                                       'sqlite_digest': sdigest, 'postgres_digest': pdigest, 'ok': ok}
            result['ok'] = result['ok'] and ok
    finally:
        sdb.close()
    return result


def mirror_validation_report(root, target_name=None, sqlite_path=None):
    root = Path(root)
    cfg = {}
    cpath = root / 'config.json'
    if cpath.exists():
        cfg = json.loads(cpath.read_text(encoding='utf-8'))
    settings = target_settings(cfg)
    targets = settings.get('targets') or []
    if target_name:
        targets = [t for t in targets if t.get('name') == target_name or t.get('target_key') == target_name]
    if not targets:
        raise ValueError('no configured PostgreSQL mirror target')
    target = targets[0]
    _, identity = load_computer_identity(root)
    computer_id = identity.get('computer_id')
    if not computer_id:
        raise ValueError('computer identity has not been generated yet')
    sqlite_path = Path(sqlite_path or (root / 'logs' / 'sentineldiff.sqlite'))
    use_setup = bool(target.get('setup_user'))
    with connect_pg(target, setup=use_setup) as conn:
        report = compare_sqlite_postgres(sqlite_path, conn, computer_id)
    report['target_name'] = target.get('name')
    report['target_key'] = target.get('target_key')
    report['sqlite_path'] = str(sqlite_path)
    return report


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description='Validate or inspect SentinelDiff PostgreSQL mirroring')
    parser.add_argument('--root', default='.', help='SentinelDiff root containing config.json and logs/sentineldiff.sqlite')
    parser.add_argument('--target', help='target name or target key; defaults to the first configured target')
    parser.add_argument('--sqlite', help='override SQLite database path')
    parser.add_argument('--validate', action='store_true', help='compare exact mirrored table contents')
    args = parser.parse_args(argv)
    if args.validate:
        report = mirror_validation_report(args.root, args.target, args.sqlite)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report.get('ok') else 1
    parser.print_help()
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
