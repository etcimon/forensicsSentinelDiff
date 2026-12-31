#!/usr/bin/env python3
"""Local IP-to-ASN/range database support for SentinelDiff.

Uses the public-domain IPtoASN combined TSV as a local routed-range/operator
source. This avoids per-IP remote RDAP/WHOIS queries. It is routing/operator
evidence, not authoritative registry allocation evidence.
"""
import gzip
import ipaddress
import os
import sqlite3
import ssl
import time
import urllib.request
from pathlib import Path
import datetime as dt

UTC = dt.timezone.utc


def nowiso():
    return dt.datetime.now(UTC).isoformat(timespec='milliseconds')


def ip_hex(ip):
    obj = ipaddress.ip_address(str(ip))
    return obj.version, int(obj).to_bytes(16, 'big').hex()


def ensure_schema(db):
    with db:
        db.execute('''CREATE TABLE IF NOT EXISTS local_ip_ranges(
            version INTEGER NOT NULL,
            start_hex TEXT NOT NULL,
            end_hex TEXT NOT NULL,
            range_start TEXT NOT NULL,
            range_end TEXT NOT NULL,
            asn INTEGER,
            country TEXT,
            as_name TEXT,
            organization TEXT,
            description TEXT,
            PRIMARY KEY(version,start_hex,end_hex)
        ) WITHOUT ROWID''')
        db.execute('CREATE INDEX IF NOT EXISTS idx_local_ip_start ON local_ip_ranges(version,start_hex)')
        db.execute('CREATE TABLE IF NOT EXISTS local_ipdb_meta(key TEXT PRIMARY KEY,value TEXT)')


def paths(settings, cache_dir):
    db_path = Path(str(settings.get('local_ipdb_db') or 'ip2asn.sqlite'))
    if not db_path.is_absolute():
        db_path = cache_dir / db_path
    archive = Path(str(settings.get('local_ipdb_archive') or 'ip2asn-combined.tsv.gz'))
    if not archive.is_absolute():
        archive = cache_dir / archive
    return db_path, archive


def import_tsv_gz(archive, db_path):
    db_path.parent.mkdir(parents=True, exist_ok=True)
    staged = db_path.with_suffix(db_path.suffix + '.tmp')
    try:
        staged.unlink(missing_ok=True)
    except Exception:
        pass
    db = sqlite3.connect(str(staged))
    ensure_schema(db)
    count = skipped = 0
    batch = []
    with gzip.open(archive, 'rt', encoding='utf-8', errors='replace') as f:
        for line in f:
            parts = line.rstrip('\n').split('\t')
            if len(parts) < 5:
                skipped += 1
                continue
            try:
                start_obj = ipaddress.ip_address(parts[0])
                end_obj = ipaddress.ip_address(parts[1])
                if start_obj.version != end_obj.version:
                    skipped += 1
                    continue
                asn = int(parts[2] or 0)
                country = '' if parts[3] in ('None', 'none') else parts[3]
                desc = parts[4].strip()
                if ' - ' in desc:
                    as_name, org = desc.split(' - ', 1)
                else:
                    as_name, org = desc, desc
                batch.append((start_obj.version, int(start_obj).to_bytes(16, 'big').hex(), int(end_obj).to_bytes(16, 'big').hex(),
                              str(start_obj), str(end_obj), asn, country, as_name.strip(), org.strip(), desc))
                count += 1
                if len(batch) >= 20000:
                    db.executemany('INSERT OR REPLACE INTO local_ip_ranges VALUES(?,?,?,?,?,?,?,?,?,?)', batch)
                    db.commit()
                    batch.clear()
            except Exception:
                skipped += 1
    if batch:
        db.executemany('INSERT OR REPLACE INTO local_ip_ranges VALUES(?,?,?,?,?,?,?,?,?,?)', batch)
    with db:
        db.execute('INSERT OR REPLACE INTO local_ipdb_meta VALUES(?,?)', ('imported_ts', nowiso()))
        db.execute('INSERT OR REPLACE INTO local_ipdb_meta VALUES(?,?)', ('row_count', str(count)))
    db.commit()
    db.close()
    os.replace(staged, db_path)
    return {'rows': count, 'skipped': skipped, 'bytes': db_path.stat().st_size}


def prepare(settings, cache_dir, force=False):
    result = {'enabled': bool(settings.get('local_ipdb_enabled', True)), 'downloaded': False, 'imported': False, 'errors': []}
    if not result['enabled']:
        return None, result
    db_path, archive = paths(settings, cache_dir)
    result['db'] = str(db_path)
    refresh_hours = float(settings.get('local_ipdb_refresh_hours') or 24)
    try:
        stale = (not db_path.is_file()) or (time.time() - db_path.stat().st_mtime) > refresh_hours * 3600
    except Exception:
        stale = True
    result['stale'] = stale
    if not force and not stale and db_path.is_file():
        return db_path, result
    try:
        archive.parent.mkdir(parents=True, exist_ok=True)
        archive_stale = True
        try:
            archive_stale = (not archive.is_file()) or (time.time() - archive.stat().st_mtime) > refresh_hours * 3600
        except Exception:
            pass
        if force or archive_stale:
            url = str(settings.get('local_ipdb_url') or 'https://iptoasn.com/data/ip2asn-combined.tsv.gz')
            req = urllib.request.Request(url, headers={'User-Agent': 'SentinelDiff-IPIntel/0.2'})
            with urllib.request.urlopen(req, timeout=60, context=ssl.create_default_context()) as response:
                data = response.read()
            if len(data) < 1024 * 1024:
                raise ValueError('local_ipdb_archive_implausibly_small')
            tmp = archive.with_suffix(archive.suffix + '.tmp')
            tmp.write_bytes(data)
            os.replace(tmp, archive)
            result['downloaded'] = True
            result['archive_bytes'] = archive.stat().st_size
        stats = import_tsv_gz(archive, db_path)
        result.update(stats)
        result['imported'] = True
    except Exception as e:
        result['errors'].append(type(e).__name__ + ':' + str(e)[:240])
    return (db_path if db_path.is_file() else None), result


def lookup(db_path, ip):
    try:
        version, hx = ip_hex(ip)
    except Exception:
        return None
    try:
        db = sqlite3.connect(str(db_path))
        db.row_factory = sqlite3.Row
        row = db.execute('''select * from local_ip_ranges where version=? and start_hex<=?
                            order by start_hex desc limit 1''', (version, hx)).fetchone()
        db.close()
        if not row or hx > row['end_hex']:
            return None
        d = dict(row)
        if not int(d.get('asn') or 0) or str(d.get('organization') or '').lower() in ('not routed', ''):
            return None
        return d
    except Exception:
        return None
