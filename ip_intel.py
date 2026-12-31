#!/usr/bin/env python3
"""IP allocation intelligence for SentinelDiff routine analysis.

Uses offline GeoLite2 MMDB files when available and RDAP allocation lookups with a
bounded SQLite cache. Network ownership is evidence, not a trust verdict: cloud/CDN
infrastructure remains shared infrastructure even when correctly attributed.
"""
import concurrent.futures
import datetime as dt
import gzip
import ipaddress
import json
import os
import sqlite3
import shutil
import ssl
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import urllib.parse
from pathlib import Path

try:
    import maxminddb
except Exception:
    maxminddb = None

try:
    import local_ipdb
except Exception:
    local_ipdb = None

UTC = dt.timezone.utc


def nowiso():
    return dt.datetime.now(UTC).isoformat(timespec='milliseconds')


def configured(settings, name, default=None):
    return settings.get(name, default) if isinstance(settings, dict) else default


def ensure_schema(db):
    with db:
        db.execute('''CREATE TABLE IF NOT EXISTS ip_allocations(
            ip TEXT PRIMARY KEY,
            asn INTEGER,
            city TEXT,
            region TEXT,
            ts TEXT NOT NULL,
            source TEXT,
            registry TEXT,
            country TEXT,
            organization TEXT,
            network_name TEXT,
            range_start TEXT,
            range_end TEXT,
            cidr TEXT,
            rdap_url TEXT,
            error TEXT,
            json TEXT NOT NULL
        )''')
        db.execute('CREATE INDEX IF NOT EXISTS idx_ip_allocations_org ON ip_allocations(organization)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_ip_allocations_country ON ip_allocations(country)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_ip_allocations_ts ON ip_allocations(ts)')
        for sql in (
            'alter table ip_allocations add column asn INTEGER',
            'alter table ip_allocations add column city TEXT',
            'alter table ip_allocations add column region TEXT',
        ):
            try:
                db.execute(sql)
            except Exception:
                pass


def row_to_intel(row):
    if not row:
        return None
    d = dict(row)
    try:
        d['raw'] = json.loads(d.pop('json') or '{}')
    except Exception:
        d['raw'] = {}
    return d


def cache_valid(row, cache_days):
    if not row or row.get('error'):
        return False
    try:
        ts = dt.datetime.fromisoformat(str(row.get('ts') or '').replace('Z', '+00:00'))
        return (dt.datetime.now(UTC) - ts).total_seconds() < int(cache_days) * 86400
    except Exception:
        return False


def vcard_values(vcard):
    out = []
    try:
        rows = vcard[1] if isinstance(vcard, list) and len(vcard) > 1 else []
        for row in rows:
            if isinstance(row, list) and len(row) >= 4 and row[0] in ('fn', 'org'):
                value = row[3]
                if isinstance(value, list):
                    out.extend(str(x) for x in value if x)
                elif value:
                    out.append(str(value))
    except Exception:
        pass
    return out



COUNTRY_LABELS = {
    'united states': 'US', 'united states of america': 'US', 'canada': 'CA', 'united kingdom': 'GB',
    'great britain': 'GB', 'germany': 'DE', 'france': 'FR', 'netherlands': 'NL', 'ireland': 'IE',
    'australia': 'AU', 'japan': 'JP', 'singapore': 'SG', 'brazil': 'BR', 'india': 'IN', 'switzerland': 'CH',
    'sweden': 'SE', 'norway': 'NO', 'finland': 'FI', 'denmark': 'DK', 'belgium': 'BE', 'luxembourg': 'LU',
    'italy': 'IT', 'spain': 'ES', 'portugal': 'PT', 'poland': 'PL', 'austria': 'AT', 'mexico': 'MX',
    'south korea': 'KR', 'korea': 'KR', 'hong kong': 'HK', 'taiwan': 'TW', 'new zealand': 'NZ', 'israel': 'IL'
}


def vcard_country(vcard):
    try:
        rows = vcard[1] if isinstance(vcard, list) and len(vcard) > 1 else []
        for row in rows:
            if not (isinstance(row, list) and len(row) >= 4 and row[0] == 'adr'):
                continue
            value = row[3]
            if isinstance(value, list) and value and str(value[-1] or '').strip():
                candidate = str(value[-1]).strip()
                return COUNTRY_LABELS.get(candidate.lower(), candidate.upper() if len(candidate) == 2 else candidate)
            label = str((row[1] or {}).get('label') or '') if isinstance(row[1], dict) else ''
            lines = [x.strip() for x in label.replace(chr(13), chr(10)).split(chr(10)) if x.strip()]
            if lines:
                candidate = lines[-1]
                return COUNTRY_LABELS.get(candidate.lower(), candidate.upper() if len(candidate) == 2 else candidate)
    except Exception:
        pass
    return ''


def parse_cidrs(obj):
    cidrs = []
    for row in obj.get('cidr0_cidrs') or []:
        prefix = row.get('v4prefix') or row.get('v6prefix')
        length = row.get('length')
        if prefix and length is not None:
            cidrs.append(f'{prefix}/{length}')
    if not cidrs and obj.get('startAddress') and obj.get('endAddress'):
        try:
            for net in ipaddress.summarize_address_range(ipaddress.ip_address(obj['startAddress']), ipaddress.ip_address(obj['endAddress'])):
                cidrs.append(str(net))
                if len(cidrs) >= 4:
                    break
        except Exception:
            pass
    return cidrs


def parse_rdap(ip, obj, url):
    entities = []
    countries = []
    for ent in obj.get('entities') or []:
        entities.extend(vcard_values(ent.get('vcardArray')))
        c = vcard_country(ent.get('vcardArray'))
        if c:
            countries.append(c)
        for role_ent in ent.get('entities') or []:
            entities.extend(vcard_values(role_ent.get('vcardArray')))
            c = vcard_country(role_ent.get('vcardArray'))
            if c:
                countries.append(c)
    org = entities[0] if entities else ''
    if not org:
        org = str(obj.get('name') or obj.get('handle') or '')
    cidrs = parse_cidrs(obj)
    return {
        'ip': ip, 'ts': nowiso(), 'source': 'rdap', 'registry': str(obj.get('port43') or '').split('//')[-1].split('/')[0],
        'country': str(obj.get('country') or (countries[0] if countries else '')), 'organization': org,
        'network_name': str(obj.get('name') or ''), 'range_start': str(obj.get('startAddress') or ''),
        'range_end': str(obj.get('endAddress') or ''), 'cidr': ','.join(cidrs[:4]), 'rdap_url': url,
        'error': None, 'json': json.dumps(obj, sort_keys=True)[:200000],
    }


def fetch_rdap_one(ip, timeout=8):
    # rdap.org is an IANA bootstrap redirector; transient TCP resets are common
    # enough that one short retry is worthwhile before counting the lookup failed.
    url = 'https://rdap.org/ip/' + ip
    last_error = None
    for attempt in range(2):
        req = urllib.request.Request(url, headers={'User-Agent': 'SentinelDiff-IPIntel/0.2'})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as response:
                data = json.loads(response.read().decode('utf-8', 'replace'))
                final_url = response.geturl() or url
            row = parse_rdap(ip, data, final_url)
            if not row.get('registry') and final_url:
                row['registry'] = final_url.split('//')[-1].split('/')[0]
            return row
        except urllib.error.HTTPError as e:
            # A definitive registry answer should not be retried aggressively.
            return {'ip': ip, 'ts': nowiso(), 'source': 'rdap', 'registry': '', 'country': '', 'organization': '',
                    'network_name': '', 'range_start': '', 'range_end': '', 'cidr': '', 'rdap_url': url,
                    'error': 'http_' + str(e.code), 'json': '{}'}
        except Exception as e:
            last_error = e
            if attempt == 0:
                time.sleep(0.4)
    e = last_error
    return {'ip': ip, 'ts': nowiso(), 'source': 'rdap', 'registry': '', 'country': '', 'organization': '',
            'network_name': '', 'range_start': '', 'range_end': '', 'cidr': '', 'rdap_url': url,
            'error': type(e).__name__ + ':' + str(e)[:180], 'json': '{}'}


def download_geolite_databases(settings, cache_dir):
    """Download GeoLite2 MMDBs when MAXMIND_LICENSE_KEY is present.

    The license key is intentionally environment-only: it is not written to the
    classification config, reports, cache rows, or command lines.
    """
    key = os.environ.get('MAXMIND_LICENSE_KEY') or os.environ.get('GEOIPUPDATE_LICENSE_KEY')
    mirror_enabled = bool(settings.get('geolite_mirror_enabled', False))
    out = {'attempted': True, 'downloaded': [], 'errors': [], 'source': 'maxmind_official' if key else 'local_or_mirror'}
    for cfgkey in ('geolite_asn_db', 'geolite_country_db', 'geolite_city_db'):
        value = configured(settings, cfgkey)
        if not value:
            continue
        target = Path(value)
        if not target.is_absolute():
            target = cache_dir / target
        edition = target.name.replace('.mmdb', '')
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            local_archive = Path(str(target) + '.gz')
            staged = target.with_suffix(target.suffix + '.tmp')
            if local_archive.is_file():
                with gzip.open(local_archive, 'rb') as source, staged.open('wb') as dst:
                    shutil.copyfileobj(source, dst, length=1024 * 256)
            elif key:
                url = 'https://download.maxmind.com/app/geoip_download?' + urllib.parse.urlencode({
                    'edition_id': edition, 'license_key': key, 'suffix': 'tar.gz'})
                req = urllib.request.Request(url, headers={'User-Agent': 'SentinelDiff-GeoLite/0.2'})
                with urllib.request.urlopen(req, timeout=30, context=ssl.create_default_context()) as response:
                    data = response.read()
                with tempfile.NamedTemporaryFile(delete=False, suffix='.tar.gz') as tmp:
                    tmp.write(data)
                    tmpname = tmp.name
                try:
                    with tarfile.open(tmpname, 'r:gz') as tar:
                        member = next((m for m in tar.getmembers() if m.isfile() and m.name.endswith('.mmdb') and edition in Path(m.name).name), None)
                        if not member:
                            raise ValueError('edition_mmdb_not_found')
                        source = tar.extractfile(member)
                        if not source:
                            raise ValueError('edition_mmdb_unreadable')
                        staged = target.with_suffix(target.suffix + '.tmp')
                        with staged.open('wb') as dst:
                            shutil.copyfileobj(source, dst, length=1024 * 256)
                finally:
                    try:
                        os.unlink(tmpname)
                    except Exception:
                        pass
            elif not mirror_enabled:
                raise ValueError('no_local_archive_license_key_or_enabled_mirror')
            else:
                template = str(settings.get('geolite_mirror_url_template') or 'https://github.com/P3TERX/GeoLite.mmdb/raw/download/{edition}.mmdb')
                url = template.replace('{edition}', edition)
                req = urllib.request.Request(url, headers={'User-Agent': 'SentinelDiff-GeoLite/0.2'})
                with urllib.request.urlopen(req, timeout=45, context=ssl.create_default_context()) as response:
                    data = response.read()
                if len(data) < 1024 * 1024:
                    # The MMDB binary metadata is not at byte zero in every writer version;
                    # size remains the primary shallow validation before maxminddb opens it.
                    if len(data) < 1024 * 1024:
                        raise ValueError('downloaded_mmdb_implausibly_small')
                staged = target.with_suffix(target.suffix + '.tmp')
                staged.write_bytes(data)
            if maxminddb is not None:
                reader = maxminddb.open_database(str(staged))
                meta = getattr(reader, 'metadata', lambda: None)()
                dbtype = str(getattr(meta, 'database_type', '') or '')
                reader.close()
                if 'GeoLite2' not in dbtype:
                    raise ValueError('unexpected_mmdb_type:' + dbtype)
            os.replace(staged, target)
            out['downloaded'].append({'edition': edition, 'path': str(target), 'bytes': target.stat().st_size})
        except Exception as e:
            try:
                staged.unlink(missing_ok=True)
            except Exception:
                pass
            out['errors'].append({'edition': edition, 'error': type(e).__name__ + ':' + str(e)[:200]})
    return out


def geolite_readers(settings, cache_dir):
    readers = {}
    if maxminddb is None:
        return readers, 'maxminddb_python_module_unavailable'
    for key, attr in (('geolite_asn_db', 'asn'), ('geolite_country_db', 'country'), ('geolite_city_db', 'city')):
        value = configured(settings, key)
        if not value:
            continue
        path = Path(value)
        if not path.is_absolute():
            path = cache_dir / path
        try:
            if path.is_file():
                readers[attr] = maxminddb.open_database(str(path))
        except Exception:
            continue
    if not readers:
        return readers, 'geolite_mmdb_not_present'
    return readers, None


def geolite_lookup(ip, readers):
    out = {}
    try:
        if readers.get('asn'):
            row = readers['asn'].get(ip) or {}
            if row.get('autonomous_system_organization'):
                out['organization'] = str(row['autonomous_system_organization'])
            if row.get('autonomous_system_number'):
                out['asn'] = int(row['autonomous_system_number'])
    except Exception:
        pass
    for key in ('country', 'city'):
        try:
            if not readers.get(key):
                continue
            row = readers[key].get(ip) or {}
            country = ((row.get('country') or {}).get('iso_code') or (row.get('registered_country') or {}).get('iso_code'))
            if country and not out.get('country'):
                out['country'] = str(country)
            if key == 'city':
                city = ((row.get('city') or {}).get('names') or {}).get('en')
                subdiv = row.get('subdivisions') or []
                if city:
                    out['city'] = str(city)
                if subdiv:
                    out['region'] = str(((subdiv[0] or {}).get('names') or {}).get('en') or '')
        except Exception:
            pass
    return out


def insert_rows(db, rows):
    with db:
        for r in rows:
            db.execute('''INSERT INTO ip_allocations(ip,asn,city,region,ts,source,registry,country,organization,network_name,range_start,range_end,cidr,rdap_url,error,json)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(ip) DO UPDATE SET asn=excluded.asn,city=excluded.city,region=excluded.region,ts=excluded.ts,source=excluded.source,registry=excluded.registry,country=excluded.country,
                organization=excluded.organization,network_name=excluded.network_name,range_start=excluded.range_start,range_end=excluded.range_end,
                cidr=excluded.cidr,rdap_url=excluded.rdap_url,error=excluded.error,json=excluded.json''',
                (r.get('ip'), r.get('asn'), r.get('city'), r.get('region'), r.get('ts'), r.get('source'), r.get('registry'), r.get('country'), r.get('organization'),
                 r.get('network_name'), r.get('range_start'), r.get('range_end'), r.get('cidr'), r.get('rdap_url'), r.get('error'), r.get('json') or '{}'))


def prepare_ip_intelligence(cfg, evidence_db_path, targets, force=False):
    settings = cfg.get('ip_intelligence') if isinstance(cfg.get('ip_intelligence'), dict) else {}
    result = {'enabled': bool(settings.get('enabled', True)), 'targets': len(set(targets)), 'cache_hits': 0,
              'rdap_attempted': 0, 'rdap_success': 0, 'rdap_errors': [], 'geolite_hits': 0,
              'geolite_status': None, 'cache_db': None}
    if not result['enabled']:
        return {}, result
    cache_dir = Path(evidence_db_path).parent
    cache_name = str(settings.get('cache_db') or 'ip-intel.sqlite')
    cache_path = Path(cache_name)
    if not cache_path.is_absolute():
        cache_path = cache_dir / cache_path
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    result['cache_db'] = str(cache_path)
    db = sqlite3.connect(str(cache_path))
    db.row_factory = sqlite3.Row
    ensure_schema(db)
    seen_targets = set()
    unique_targets = []
    for value in targets:
        text = str(value or '')
        if text and text not in seen_targets:
            seen_targets.add(text)
            unique_targets.append(text)
    rows = {}
    if unique_targets:
        for pos in range(0, len(unique_targets), 500):
            chunk = unique_targets[pos:pos + 500]
            marks = ','.join('?' for _ in chunk)
            for row in db.execute('select * from ip_allocations where ip in (%s)' % marks, chunk):
                intel = row_to_intel(row)
                if (not force) and cache_valid(intel, int(settings.get('cache_days') or 30)):
                    rows[str(row['ip'])] = intel
                    result['cache_hits'] += 1
    download_stats = {'attempted': False}
    missing_geolite = False
    stale_geolite = False
    refresh_days = float(settings.get('geolite_refresh_days') or 7)
    for cfgkey in ('geolite_asn_db', 'geolite_country_db', 'geolite_city_db'):
        value = configured(settings, cfgkey)
        if value:
            path = Path(value)
            if not path.is_absolute():
                path = cache_dir / path
            if not path.is_file():
                missing_geolite = True
            else:
                try:
                    stale_geolite = stale_geolite or (time.time() - path.stat().st_mtime) > refresh_days * 86400
                except Exception:
                    pass
    result['geolite_stale'] = stale_geolite
    if (force or missing_geolite or stale_geolite) and settings.get('geolite_download_enabled', True):
        download_stats = download_geolite_databases(settings, cache_dir)
    result['geolite_download'] = download_stats
    readers, geolite_status = geolite_readers(settings, cache_dir)
    result['geolite_status'] = geolite_status or 'available'
    local_db_path = None
    local_stats = {'enabled': False, 'reason': 'module unavailable'}
    if local_ipdb is not None:
        local_db_path, local_stats = local_ipdb.prepare(settings, cache_dir, force=force)
    result['local_ipdb'] = local_stats
    updates = []
    for ip in unique_targets:
        geo = geolite_lookup(ip, readers)
        local = local_ipdb.lookup(local_db_path, ip) if local_ipdb is not None and local_db_path else None
        if not geo and not local:
            continue
        base = rows.get(ip) or {'ip': ip, 'country': '', 'organization': '', 'network_name': '', 'range_start': '', 'range_end': '', 'cidr': '', 'registry': '', 'rdap_url': '', 'error': None, 'raw': {}}
        if local:
            base.update({
                'organization': local.get('organization') or base.get('organization') or '',
                'network_name': local.get('as_name') or base.get('network_name') or '',
                'range_start': local.get('range_start') or base.get('range_start') or '',
                'range_end': local.get('range_end') or base.get('range_end') or '',
                'asn': local.get('asn') or base.get('asn'),
                'country': base.get('country') or local.get('country') or '',
                'source': 'local_ip2asn',
                'local_ipdb': {'asn': local.get('asn'), 'as_name': local.get('as_name'), 'description': local.get('description'), 'range_start': local.get('range_start'), 'range_end': local.get('range_end')},
            })
        base.update({k: v for k, v in geo.items() if v})
        existing_source = str(base.get('source') or '')
        parts = []
        for part in (existing_source.split('+') if existing_source else []):
            if part and part not in parts:
                parts.append(part)
        if 'geolite' not in parts:
            parts.insert(0, 'geolite')
        base['source'] = '+'.join(parts) or 'geolite'
        base['ts'] = nowiso()
        base['json'] = json.dumps({'geolite': geo, 'rdap': base.get('raw') or {}}, sort_keys=True)
        rows[ip] = base
        updates.append({k: base.get(k) for k in ('ip','asn','city','region','ts','source','registry','country','organization','network_name','range_start','range_end','cidr','rdap_url','error','json')})
        result['geolite_hits'] += 1
    missing = [ip for ip in unique_targets if ip not in rows or not (rows[ip].get('cidr') or rows[ip].get('range_start'))]
    if settings.get('rdap_enabled', True) and missing:
        limit = int(settings.get('max_rdap_lookups') or 40)
        selected = missing[:max(0, limit)]
        result['rdap_attempted'] = len(selected)
        timeout = float(settings.get('rdap_timeout_seconds') or 8)
        with concurrent.futures.ThreadPoolExecutor(max_workers=int(settings.get('rdap_workers') or 6)) as pool:
            futs = {pool.submit(fetch_rdap_one, ip, timeout): ip for ip in selected}
            for fut in concurrent.futures.as_completed(futs):
                row = fut.result()
                ip = row['ip']
                if row.get('error'):
                    result['rdap_errors'].append({'ip': ip, 'error': row['error']})
                else:
                    result['rdap_success'] += 1
                # Do not cache negative failures forever; retain them only for this run.
                if not row.get('error'):
                    existing = rows.get(ip)
                    if existing:
                        geolite_snapshot = dict(existing)
                        for key in ('organization', 'country', 'asn', 'city', 'region'):
                            if existing.get(key) not in (None, ''):
                                row[key] = existing.get(key)
                        row['source'] = 'geolite+rdap' if str(existing.get('source') or '').startswith('geolite') else str(row.get('source') or 'rdap')
                        row['json'] = json.dumps({'geolite': {'organization': geolite_snapshot.get('organization'), 'country': geolite_snapshot.get('country'), 'asn': geolite_snapshot.get('asn'), 'city': geolite_snapshot.get('city'), 'region': geolite_snapshot.get('region')}, 'rdap': json.loads(row.get('json') or '{}')}, sort_keys=True)[:200000]
                    rows[ip] = row
                    updates.append(row)
    if updates:
        insert_rows(db, updates)
    db.close()
    for row in rows.values():
        row.pop('raw', None)
    result['unresolved_count'] = len(unique_targets) - len(rows)
    return rows, result


VENDOR_TOKENS = {
    'microsoft': ('microsoft', 'visualstudio', 'windows', 'office', 'onedrive', 'azure', 'edge'),
    'google': ('google', 'chrome', 'android'),
    'mozilla': ('mozilla', 'firefox', 'thunderbird'),
    'apple': ('apple', 'icloud', 'itunes'),
    'nvidia': ('nvidia',),
    'intel': ('intel',),
    'logitech': ('logitech',),
    'adobe': ('adobe',),
}
MAJOR_PROVIDER_TOKENS = (
    'microsoft', 'azure', 'google', 'amazon', 'aws', 'cloudflare', 'akamai', 'fastly', 'apple',
    'mozilla', 'oracle cloud', 'ibm cloud', 'digitalocean', 'ovh', 'github', 'gitlab'
)


def process_vendor_tokens(process_text):
    text = str(process_text or '').lower()
    return {vendor: [tok for tok in tokens if tok in text] for vendor, tokens in VENDOR_TOKENS.items() if any(tok in text for tok in tokens)}


def evaluate_ip_context(intel, process_text):
    if not intel:
        return {'available': False}
    org = str(intel.get('organization') or intel.get('network_name') or '')
    org_low = org.lower()
    vendors = process_vendor_tokens(process_text)
    aligned = []
    for vendor, tokens in vendors.items():
        if vendor in org_low or any(tok in org_low for tok in tokens if len(tok) > 3):
            aligned.append(vendor)
    major = any(tok in org_low for tok in MAJOR_PROVIDER_TOKENS)
    return {
        'available': True, 'organization': org, 'country': intel.get('country') or '',
        'cidr': intel.get('cidr') or '', 'range_start': intel.get('range_start') or '',
        'range_end': intel.get('range_end') or '', 'city': intel.get('city') or '', 'region': intel.get('region') or '',
        'registry': intel.get('registry') or '',
        'source': intel.get('source') or '', 'asn': intel.get('asn'),
        'vendor_alignment': aligned, 'major_provider': major,
    }
