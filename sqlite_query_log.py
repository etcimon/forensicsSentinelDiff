"""Slow SQLite query timing and privacy-preserving JSONL logging."""
import datetime as dt
import hashlib
import json
import re
import sqlite3
import threading
import time
from pathlib import Path

UTC = dt.timezone.utc


def nowiso():
    return dt.datetime.now(UTC).isoformat(timespec='milliseconds')


def normalize_sql(sql, limit=1200):
    text = re.sub(r'\s+', ' ', str(sql or '')).strip()
    text = re.sub(r"'(?:''|[^'])*'", '?', text)
    if len(text) > limit:
        text = text[:limit] + '...'
    return text


class TimedSQLiteConnection(sqlite3.Connection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._slow_sql_enabled = False
        self._slow_sql_threshold_ms = 250.0
        self._slow_sql_suppress_seconds = 60.0
        self._slow_sql_log_path = None
        self._slow_sql_source = 'sqlite'
        self._slow_sql_lock = threading.Lock()
        self._slow_sql_last = {}
        self._slow_sql_suppressed = {}

    def configure_slow_log(self, log_path, enabled=True, threshold_ms=250.0, suppress_seconds=60.0, source='sqlite'):
        self._slow_sql_log_path = Path(log_path) if log_path else None
        self._slow_sql_enabled = bool(enabled and log_path)
        self._slow_sql_threshold_ms = float(threshold_ms)
        self._slow_sql_suppress_seconds = max(0.0, float(suppress_seconds))
        self._slow_sql_source = str(source or 'sqlite')

    def execute(self, sql, parameters=(), /):
        return self._timed_execute('execute', sql, parameters)

    def executemany(self, sql, seq_of_parameters, /):
        return self._timed_execute('executemany', sql, seq_of_parameters)

    def executescript(self, sql_script, /):
        return self._timed_execute('executescript', sql_script, None)

    def _timed_execute(self, operation, sql, parameters):
        start = time.perf_counter()
        cursor = None
        error = None
        try:
            if operation == 'execute':
                cursor = super().execute(sql, parameters)
            elif operation == 'executemany':
                cursor = super().executemany(sql, parameters)
            else:
                cursor = super().executescript(sql)
            return cursor
        except Exception as exc:
            error = type(exc).__name__ + ': ' + normalize_sql(str(exc), limit=240)
            raise
        finally:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            if self._slow_sql_enabled and elapsed_ms >= self._slow_sql_threshold_ms:
                try:
                    rowcount = cursor.rowcount if cursor is not None else None
                except Exception:
                    rowcount = None
                self._log_slow(operation, sql, elapsed_ms, rowcount, error)

    def _log_slow(self, operation, sql, elapsed_ms, rowcount, error):
        if not self._slow_sql_log_path:
            return
        normalized = normalize_sql(sql)
        fingerprint = hashlib.sha256((operation + '\0' + normalized).encode('utf-8', 'replace')).hexdigest()[:24]
        now = time.time()
        with self._slow_sql_lock:
            last = float(self._slow_sql_last.get(fingerprint) or 0.0)
            if len(self._slow_sql_last) > 4096:
                self._slow_sql_last.clear()
                self._slow_sql_suppressed.clear()
                last = 0.0
            if self._slow_sql_suppress_seconds and now - last < self._slow_sql_suppress_seconds:
                self._slow_sql_suppressed[fingerprint] = int(self._slow_sql_suppressed.get(fingerprint) or 0) + 1
                return
            suppressed = int(self._slow_sql_suppressed.pop(fingerprint, 0) or 0)
            self._slow_sql_last[fingerprint] = now
            entry = {
                'ts': nowiso(),
                'event': 'sqlite_slow_query',
                'source': self._slow_sql_source,
                'database': str(getattr(self, 'database_path', '') or ''),
                'operation': operation,
                'duration_ms': round(elapsed_ms, 3),
                'threshold_ms': self._slow_sql_threshold_ms,
                'rowcount': rowcount,
                'sql_fingerprint': fingerprint,
                'sql': normalized,
                'thread': threading.current_thread().name,
                'suppressed_since_last': suppressed,
            }
            if error:
                entry['error'] = error
            line = json.dumps(entry, sort_keys=True, separators=(',', ':'))
            try:
                self._slow_sql_log_path.parent.mkdir(parents=True, exist_ok=True)
                with self._slow_sql_log_path.open('a', encoding='utf-8') as f:
                    f.write(line + '\n')
            except Exception:
                pass


def connect(path, timeout=10, check_same_thread=False, log_path=None, enabled=False, threshold_ms=250.0, suppress_seconds=60.0, source='sqlite', row_factory=None):
    db = sqlite3.connect(str(path), timeout=timeout, check_same_thread=check_same_thread, factory=TimedSQLiteConnection)
    db.database_path = str(path)
    db.configure_slow_log(log_path, enabled=enabled, threshold_ms=threshold_ms, suppress_seconds=suppress_seconds, source=source)
    if row_factory is not None:
        db.row_factory = row_factory
    return db
