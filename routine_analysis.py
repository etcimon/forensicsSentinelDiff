#!/usr/bin/env python3
"""Manual/AI-oriented SentinelDiff routine analysis.

The script scans recent SQLite evidence, groups repetitive rows into diveable
findings, classifies them conservatively, and writes actionables/reports. It
never applies firewall changes. Its purpose is to give a human+AI review loop a
small queue of explainable candidates plus exact commands for deeper evidence
inspection and optional manual response.
"""
import argparse
import platform
import gzip
import hashlib
import datetime as dt
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

try:
    import ip_intel
except Exception:
    ip_intel = None

try:
    import analysis_retention
except Exception:
    analysis_retention = None

try:
    import sqlite_query_log
except Exception:
    sqlite_query_log = None

try:
    import wu_diag
except Exception:
    wu_diag = None

try:
    import pkg_diag
except Exception:
    pkg_diag = None

SEVERITY_RANK = {'trace': 0, 'info': 1, 'notice': 2, 'warning': 3, 'critical': 4}
COMMON_PORTS = {20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995, 3389, 5985, 5986}
SCRIPT_INTERPRETERS = {
    'powershell.exe', 'pwsh.exe', 'cmd.exe', 'python.exe', 'pythonw.exe', 'python', 'python3',
    'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'curl.exe', 'curl',
    'wget.exe', 'wget', 'certutil.exe', 'bitsadmin.exe', 'sh', 'bash', 'php', 'perl', 'node.exe', 'node'
}
SYSTEM_IMAGE_NAMES = {
    'svchost.exe', 'lsass.exe', 'services.exe', 'winlogon.exe', 'csrss.exe', 'smss.exe', 'wininit.exe',
    'systemd', 'sshd', 'sshd-session', 'init', 'kthreadd'
}
TELEMETRY_PROCESS_HINTS = {
    'compattelrunner.exe', 'diagtrack', 'googleupdate.exe', 'googlecrashhandler.exe',
    'microsoftedgeupdate.exe', 'crashpad_handler.exe', 'mozilla maintenance service.exe',
    'maintenanceservice.exe', 'crashreporter.exe', 'updater.exe'
}
TELEMETRY_TEXT_HINTS = (
    'telemetry', 'sentry', 'crashreport', 'crashpad', 'update.googleapis', 'windowsupdate',
    'microsoftupdate', 'vortex.data.microsoft', 'watson.telemetry', 'oca.telemetry',
    'adobestats', 'adobe.io', 'mozilla.org', 'google-analytics', 'doubleclick', 'measurement',
    )
OPERATIONAL_PROCESS_HINTS = {
    'sshd', 'sshd-session', 'nginx', 'postfix', 'master', 'dovecot', 'imap-login', 'radicale',
    'firefox.exe', 'chrome.exe', 'msedge.exe', 'thunderbird.exe', 'adguardhome', 'devin.exe'
}
DOWNLOAD_CRADLE_RE = re.compile(
    r'invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|start-bitstransfer|certutil\s+.*-urlcache|'
    r'curl\.exe?\s+.*https?://|wget\.exe?\s+.*https?://|base64|encodedcommand|frombase64string|(^|\s)-(e|enc|ec)(\s|$)',
    re.IGNORECASE)
RANDOMISH_RE = re.compile(r'^(?:[a-f0-9]{12,}|[a-z0-9]*\d[a-z0-9]*[a-f0-9]{6,}|[bcdfghjklmnpqrstvwxz_-]{14,})(?:\.exe)?$', re.IGNORECASE)
DOMAIN_NAME_RE = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')

# Curated seed categories extrapolated from the supplied AdGuard-style rules.
# The original allow/block action is deliberately discarded: these are evidence
# categories, not firewall policy. Broad CDN/DNS infrastructure is informational
# so a malicious hosted subdomain is not treated as benign merely because the
# parent infrastructure is legitimate.
DOMAIN_SEED_RULES = [
    ('microsoft_telemetry', 'telemetry_likely', 1, 'Microsoft/vendor telemetry or product analytics endpoint', (
        'telemetry.microsoft.com','telemetry.appex.bing.net','telemetry.remoteapp.windowsazure.com',
        'telemetry.urs.microsoft.com','events.data.microsoft.com','web.vortex.data.microsoft.com',
        'vortex.data.microsoft.com','pipe.aria.microsoft.com','settings-win.data.microsoft.com',
        'msftspeechmodelsprod.azureedge.net','activity.windows.com','activity-geo.trafficmanager.net',
        'livetileedge.dsx.mp.microsoft.com')),
    ('vendor_telemetry_or_analytics', 'telemetry_likely', 1, 'vendor analytics, crash-reporting, measurement, or product telemetry endpoint', (
        'telemetry.mozilla.org','telemetry.malwarebytes.com','bugsnag.com','sessions.bugsnag.com',
        'mobile-collector.newrelic.com','app-measurement.com','segment.io','hotjar.com','leanplum.com',
        'repo.leanplum.com','sanalytics.disneyplus.com','events.gfe.nvidia.com','boldchat.com',
        'salesforceliveagent.com','tvpnlogopus.samsungcloud.tv','aibixby.com','mobilecrashreporting.googleapis.com')),
    ('advertising_tracking', 'telemetry_likely', 1, 'advertising, attribution, or tracking infrastructure', (
        'googlesyndication.com','ade.googlesyndication.com','applovin.com','applvn.com','iadsdk.apple.com',
        'ads.superawesome.tv','doubleclick.net')),
    ('external_dns_resolver', None, 1, 'public/external DNS or DNS-over-HTTPS resolver infrastructure', (
        'dns.google','dns.cloudflare.com','1dot1dot1dot1.cloudflare-dns.com','security.cloudflare-dns.com',
        'family.cloudflare-dns.com','doh.opendns.com','dns9.quad9.net','dns.adguard.com','dns-family.adguard.com',
        'dns.nextdns.io','doh.cleanbrowsing.org','doh.dns.sb','ordns.he.net','odvr.nic.cz','dns.circl.lu',
        'dns.alidns.com','doh.pub','doh.powerdns.org','dnsforge.de','doh.libredns.gr','doh.li','yepdns.com')),
    ('dns_cdn_infrastructure', None, 0, 'DNS/CDN infrastructure domain; operational context only, not a benign verdict', (
        'cloudfront.net','azure-dns.net','azure-dns.org','azure-dns.info','yahoodns.net','alibabadns.com',
        'trafficmanager.net','edgecastdns.net','ecdns.net','boltdns.net','incapdns.net','ovscdns.net',
        'akamai.net','akadns.net','akadns6.net','footprintdns.com','dns.azurefd.net','in-addr.arpa')),
    ('microsoft_operational_service', 'operational_or_benign', 0, 'Microsoft update, store, identity, documentation, or productivity service', (
        'microsoft.com','windowsupdate.com','update.microsoft.com','download.windowsupdate.com',
        'catalog.update.microsoft.com','ctldl.windowsupdate.com','definitionupdates.microsoft.com',
        'smartscreen-prod.microsoft.com','nav.smartscreen.microsoft.com','download.microsoft.com',
        'software-download.microsoft.com','support.microsoft.com','developer.microsoft.com','docs.microsoft.com',
        'devblogs.microsoft.com','dotnet.microsoft.com','visualstudio.microsoft.com','download.visualstudio.microsoft.com',
        'update.code.visualstudio.com','dc.services.visualstudio.com','store.microsoft.com','store-images.microsoft.com',
        'mp.microsoft.com','go.microsoft.com','login.microsoftonline.com','login.live.com','live.com','graph.microsoft.com',
        'onedrive.live.com','storage.live.com','svc.ms','msidentity.com','1drv.com','appcenter.ms','licensing.mp.microsoft.com')),
    ('vendor_update_or_product_service', 'operational_or_benign', 0, 'vendor update, licensing, or product-service endpoint', (
        'autodesk.com','foxitservice.com','foxitsoftware.com','foxitcloud.com','cdn01.foxitsoftware.com',
        'logitech.com','intel.com','downloadmirror.intel.com','downloadcenter.intel.com','software.intel.com',
        'update.libreoffice.org','autoupdate.geo.opera.com','aus5.mozilla.org','aus.thunderbird.net',
        'versioncheck.addons.mozilla.org','wireguard.com','linksys.com','ospserver.net','gstatic.com',
        'fontawesome.com','apple-dns.net','ocsp2.apple.com','steamcommunity.com','steam-chat.com')),
    ('adult_or_piracy_content', None, 0, 'adult, piracy, or content-policy category evidence', (
        'thepiratebay.org','spankbang.com','sb-cd.com','redgifs.com','luscious.net','nudostar.com','nsimg.net','ptgncdn.com')),
    ('gambling_or_trading_service', None, 0, 'gambling, trading, or finance-oriented service evidence', (
        'espacejeux.org','xtb.com','finance.yahoo.com','marketwatch.com','tradingview.com','investing.com',
        'bitcoinprice.org','coinmarketcap.com')),
]
SEED_DOMAIN_LOOKUP = {}
for _category, _hint, _weight, _reason, _domains in DOMAIN_SEED_RULES:
    for _domain in _domains:
        SEED_DOMAIN_LOOKUP[_domain] = {
            'category': _category, 'classification_hint': _hint, 'weight': _weight,
            'reason': _reason, 'source': 'curated-adguard-seed', 'source_type': 'seed', 'domain': _domain,
        }


def deep_merge(base, override):
    """Recursively merge runtime configuration; override keys win."""
    out = dict(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def default_classification_config():
    return {
        'version': 1,
        'download_cradle_regex': DOWNLOAD_CRADLE_RE.pattern,
        'lists': {
            'telemetry_process_hints': sorted(TELEMETRY_PROCESS_HINTS),
            'telemetry_text_hints': sorted(TELEMETRY_TEXT_HINTS),
            'operational_process_hints': sorted(OPERATIONAL_PROCESS_HINTS),
            'script_interpreters': sorted(SCRIPT_INTERPRETERS),
            'system_image_names': sorted(SYSTEM_IMAGE_NAMES),
            'common_ports': sorted(COMMON_PORTS),
            'management_ports': [22, 3389, 5985, 5986],
        },
        'weights': {
            'system_mismatch': 4, 'temp_path': 3, 'download_cradle': 3,
            'script_interpreter': 1, 'randomish_name': 3, 'unattributed': 3,
            'integrity_changed': 4, 'user_writable': 1, 'missing_path': 1,
            'unusual_public_port': 1, 'one_shot_public': 1,
        },
        'thresholds': {'malware_suspected': 8, 'trojan_like': 6, 'suspicious': 4},
        'actions': {
            'malware_suspected': 'review_block_candidate',
            'trojan_like': 'review_block_candidate',
            'suspicious': 'review_block_candidate',
            'telemetry_likely': 'telemetry_policy_candidate',
            'management_sensitive': 'do_not_block_management_endpoint',
            'operational_or_benign': 'report_only',
            'unknown_review': 'investigate_only',
        },
        'actionable_actions': ['review_block_candidate', 'telemetry_policy_candidate'],
        'process_walk': {
            'enabled': True,
            'limit': 3,
            'timeout_seconds': 55,
            'classifications': ['malware_suspected', 'trojan_like', 'suspicious'],
            'required_for_block_classes': ['malware_suspected', 'trojan_like', 'suspicious'],
        },
        'domain_categorization': {
            'enabled': True,
            'cache_dir': 'domain-cache',
            'cache_hours': 24,
            'timeout_seconds': 15,
            'sources': [
                {'name': 'blocklistproject-phishing', 'enabled': True, 'category': 'phishing_host', 'classification_hint': 'suspicious', 'weight': 4, 'url': 'https://blocklistproject.github.io/Lists/adguard/phishing-ags.txt'},
                {'name': 'blocklistproject-ransomware', 'enabled': True, 'category': 'ransomware_host', 'classification_hint': 'suspicious', 'weight': 5, 'url': 'https://blocklistproject.github.io/Lists/adguard/ransomware-ags.txt'},
                {'name': 'blocklistproject-scam', 'enabled': True, 'category': 'scam_host', 'classification_hint': 'suspicious', 'weight': 4, 'url': 'https://blocklistproject.github.io/Lists/adguard/scam-ags.txt'},
                {'name': 'blocklistproject-fraud', 'enabled': True, 'category': 'fraud_host', 'classification_hint': 'suspicious', 'weight': 4, 'url': 'https://blocklistproject.github.io/Lists/adguard/fraud-ags.txt'},
                {'name': 'blocklistproject-redirect', 'enabled': True, 'category': 'redirect_host', 'classification_hint': 'suspicious', 'weight': 3, 'url': 'https://blocklistproject.github.io/Lists/adguard/redirect-ags.txt'},
                {'name': 'blocklistproject-crypto', 'enabled': True, 'category': 'crypto_abuse_host', 'classification_hint': 'suspicious', 'weight': 3, 'url': 'https://blocklistproject.github.io/Lists/adguard/crypto-ags.txt'},
                {'name': 'blocklistproject-tracking', 'enabled': True, 'category': 'tracking_host', 'classification_hint': 'telemetry_likely', 'weight': 1, 'url': 'https://blocklistproject.github.io/Lists/adguard/tracking-ags.txt'},
                {'name': 'blocklistproject-ads', 'enabled': True, 'category': 'advertising_host', 'classification_hint': 'telemetry_likely', 'weight': 1, 'url': 'https://blocklistproject.github.io/Lists/adguard/ads-ags.txt'},
                {'name': 'blocklistproject-malware', 'enabled': False, 'category': 'malware_host', 'classification_hint': 'suspicious', 'weight': 5, 'url': 'https://blocklistproject.github.io/Lists/adguard/malware-ags.txt', 'note': 'large list; enable deliberately after accepting first-download size'},
            ],
        },
        'custom_rules': [],
    }


def configured_list(cfg, name):
    lists = cfg.get('lists') or {}
    defaults = default_classification_config()['lists'].get(name, [])
    if name in lists:
        values = set(str(x).lower() for x in (lists.get(name) or []))
    else:
        values = set(str(x).lower() for x in defaults)
    values -= set(str(x).lower() for x in (lists.get('exclude_' + name) or []))
    values |= set(str(x).lower() for x in (lists.get('extra_' + name) or []))
    return values


def configured_ports(cfg, name):
    values = configured_list(cfg, name)
    out = set()
    for value in values:
        try:
            out.add(int(value))
        except Exception:
            pass
    return out


def load_classification_config(path):
    cfg = default_classification_config()
    path = Path(path) if path else None
    if path and path.exists():
        try:
            user_cfg = json.loads(path.read_text(encoding='utf-8'))
        except Exception as exc:
            raise ValueError(f'invalid classification config {path}: {exc}') from exc
        cfg = deep_merge(cfg, user_cfg)
    try:
        cfg['_download_cradle_compiled'] = re.compile(cfg.get('download_cradle_regex') or DOWNLOAD_CRADLE_RE.pattern, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f'invalid download_cradle_regex in classification config: {exc}') from exc
    return cfg


def normalize_domain(value):
    value = str(value or '').strip().lower().strip('.')
    if not value or endpoint_ip(value):
        return ''
    if '://' in value:
        value = value.split('://', 1)[1]
    value = value.split('/', 1)[0].split('?', 1)[0].split('#', 1)[0]
    if value.startswith('['):
        return ''
    if ':' in value:
        value = value.rsplit(':', 1)[0]
    if value.startswith('*.'):
        value = value[2:]
    return value if DOMAIN_NAME_RE.match(value) else ''


def domain_candidates(domain):
    parts = normalize_domain(domain).split('.')
    return ['.'.join(parts[i:]) for i in range(len(parts) - 1)] if len(parts) >= 2 else []


def parse_adguard_domain(line):
    line = str(line or '').strip()
    if not line or line.startswith(('!', '#')):
        return ''
    if line.startswith('@@'):
        line = line[2:]
    if line.startswith('||'):
        line = line[2:]
    elif line.startswith('|') or line.startswith('/'):
        return ''
    else:
        parts = line.split()
        if len(parts) > 1 and endpoint_ip(parts[0]):
            line = parts[1]
        else:
            line = parts[0]
    line = line.split('$', 1)[0].split('^', 1)[0].split('/', 1)[0].strip()
    return normalize_domain(line)


def ensure_domain_cache_schema(db):
    with db:
        db.execute('''CREATE TABLE IF NOT EXISTS domain_hits(
            domain TEXT NOT NULL, source TEXT NOT NULL, category TEXT NOT NULL,
            classification_hint TEXT, weight INTEGER NOT NULL DEFAULT 0, reason TEXT,
            updated_ts TEXT NOT NULL, PRIMARY KEY(domain,source))''')
        db.execute('''CREATE TABLE IF NOT EXISTS domain_sources(
            name TEXT PRIMARY KEY, url TEXT NOT NULL, fetched_ts TEXT,
            entries INTEGER NOT NULL DEFAULT 0, error TEXT)''')
        db.execute('CREATE INDEX IF NOT EXISTS idx_domain_hits_domain ON domain_hits(domain)')


def prepare_domain_cache(cfg, evidence_db_path, force=False):
    settings = cfg.get('domain_categorization') or {}
    if not settings.get('enabled', True):
        return {'enabled': False, 'sources': [], 'errors': []}
    cache_dir = Path(settings.get('cache_dir') or 'domain-cache')
    if not cache_dir.is_absolute():
        cache_dir = Path(evidence_db_path).parent / cache_dir
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_db_path = cache_dir / 'domain-intel.sqlite'
    cache_db = connect(str(cache_db_path))
    ensure_domain_cache_schema(cache_db)
    stats = {'enabled': True, 'db': str(cache_db_path), 'sources': [], 'errors': []}
    timeout = float(settings.get('timeout_seconds') or 15)
    cache_seconds = float(settings.get('cache_hours') or 24) * 3600
    for source in settings.get('sources') or []:
        if not source.get('enabled', True):
            continue
        name = str(source.get('name') or source.get('url'))
        url = str(source.get('url') or '')
        row = cache_db.execute('select entries,error from domain_sources where name=?', (name,)).fetchone()
        raw_path = cache_dir / (re.sub(r'[^a-zA-Z0-9_.-]+', '-', name) + '.txt')
        stale = force or not raw_path.exists() or (time.time() - raw_path.stat().st_mtime) > cache_seconds
        error = None
        if stale and url:
            tmp = raw_path.with_suffix('.tmp')
            try:
                with urllib.request.urlopen(url, timeout=timeout) as response:
                    data = response.read()
                tmp.write_bytes(data)
                tmp.replace(raw_path)
            except Exception as exc:
                error = str(exc)
                try: tmp.unlink()
                except Exception: pass
        entries = int(row['entries'] if row else 0)
        need_load = raw_path.exists() and (force or entries == 0 or stale)
        if need_load:
            loaded = 0; batch = []; ts = nowiso()
            try:
                with raw_path.open('r', encoding='utf-8', errors='replace') as fh:
                    for line in fh:
                        domain = parse_adguard_domain(line)
                        if not domain: continue
                        batch.append((domain, name, str(source.get('category') or name), source.get('classification_hint'), int(source.get('weight') or 0), str(source.get('reason') or (str(source.get('name') or 'domain intelligence') + ' category ' + str(source.get('category') or name))), ts))
                        loaded += 1
                        if len(batch) >= 1000:
                            cache_db.executemany('insert or replace into domain_hits(domain,source,category,classification_hint,weight,reason,updated_ts) values(?,?,?,?,?,?,?)', batch)
                            batch.clear()
                    if batch:
                        cache_db.executemany('insert or replace into domain_hits(domain,source,category,classification_hint,weight,reason,updated_ts) values(?,?,?,?,?,?,?)', batch)
                with cache_db:
                    cache_db.execute('delete from domain_hits where source=? and updated_ts<>?', (name, ts))
                    cache_db.execute('insert or replace into domain_sources(name,url,fetched_ts,entries,error) values(?,?,?,?,?)', (name, url, ts, loaded, error))
                entries = loaded
            except Exception as exc:
                error = str(exc)
        if error:
            stats['errors'].append({'source': name, 'error': error, 'using_stale_cache': raw_path.exists()})
        stats['sources'].append({'name': name, 'entries': entries, 'cached_file': str(raw_path), 'error': error})
    cfg['_domain_cache_db'] = cache_db
    cfg['_domain_cache_stats'] = stats
    return stats


def lookup_domain_intel(cfg, hostname):
    hostname = normalize_domain(hostname)
    if not hostname:
        return None
    db = cfg.get('_domain_cache_db')
    if db:
        for candidate in domain_candidates(hostname):
            try:
                rows = list(db.execute('select * from domain_hits where domain=?', (candidate,)))
            except Exception:
                rows = []
            if rows:
                row = sorted(rows, key=lambda x: int(x['weight'] or 0), reverse=True)[0]
                return {'domain': candidate, 'matched_hostname': hostname, 'category': row['category'],
                    'classification_hint': row['classification_hint'], 'weight': int(row['weight'] or 0),
                    'reason': row['reason'], 'source': row['source'], 'source_type': 'dynamic_blocklist_cache'}
    for candidate in domain_candidates(hostname):
        hit = SEED_DOMAIN_LOOKUP.get(candidate)
        if hit:
            out = dict(hit); out['matched_hostname'] = hostname
            return out
    return None


def group_domain_hit(cfg, group):
    for ev in group['events']:
        hit = lookup_domain_intel(cfg, ev.get('ptr'))
        if hit:
            return hit
    return None


def regex_or_substring(pattern, text):
    if not pattern:
        return False
    try:
        return bool(re.search(pattern, text or '', re.IGNORECASE))
    except re.error:
        return pattern.lower() in (text or '').lower()


def custom_rule_match(rule, group):
    newest = max(group['events'], key=lambda x: x['id'])
    proc = newest['process_name'] or ''
    exe = newest['exe'] or ''
    cmd = newest['cmdline'] or ''
    ptr = newest.get('ptr') or ''
    target = group['target'] or ''
    match = rule.get('match') or {}
    if match.get('direction') and match.get('direction') != group['direction']:
        return False
    if match.get('protocol') and str(match.get('protocol')).lower() != group['protocol']:
        return False
    if match.get('port') and int(match.get('port')) != int(group.get('port') or 0):
        return False
    fields = {
        'process_regex': proc, 'process': proc, 'exe_regex': exe, 'exe': exe,
        'cmdline_regex': cmd, 'cmdline': cmd, 'ptr_regex': ptr, 'ptr': ptr,
        'target_regex': target, 'target': target,
    }
    for key, text in fields.items():
        if match.get(key) and not regex_or_substring(str(match.get(key)), text):
            return False
    events = match.get('events') or []
    if events and not ({x['event'] for x in group['events']} & set(events)):
        return False
    return True


def matching_custom_rule(cfg, group):
    for rule in cfg.get('custom_rules') or []:
        if not rule.get('enabled', True):
            continue
        if custom_rule_match(rule, group):
            return rule
    return None


def nowiso():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='milliseconds')


def parse_ts(value):
    try:
        return dt.datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except Exception:
        return None


def jload(text, default=None):
    try:
        return json.loads(text or '')
    except Exception:
        return default if default is not None else {}


def jdump(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), default=str)

def event_payload_hash(payload):
    try:
        obj = payload if isinstance(payload, dict) else json.loads(payload)
        text = jdump(obj)
    except Exception:
        text = str(payload or '')
    return hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest()


def rotated_event_row(obj, row_id, source, line_number):
    payload = dict(obj)
    payload['rotated_log_source'] = {'archive': str(source), 'line_number': int(line_number), 'compressed': True}
    novelty = payload.get('novelty') or {}
    primary = novelty.get('primary') or {}
    return {
        'id': int(row_id), 'ts': payload.get('ts') or '', 'event': payload.get('event') or '',
        'severity': payload.get('severity') or 'info', 'novelty_score': int(novelty.get('score') or 0),
        'primary_category': primary.get('id'), 'primary_kind': primary.get('kind'),
        'json': jdump(payload),
    }


def load_rotated_log_rows(logdir, cutoff_s, include_trace=False, existing_hashes=None, limit=100000):
    """Decompress rotated event archives and return supplemental evidence rows.

    SQLite remains authoritative. Rotated JSONL rows are deduplicated by canonical
    payload hash; rows already present in SQLite are counted as coverage validation
    rather than duplicated. Supplemental rows receive negative synthetic IDs because
    they are not SQLite rowids.
    """
    stats = {
        'enabled': True, 'archives_scanned': 0, 'archive_bytes_compressed': 0,
        'archive_bytes_decompressed_estimate': 0, 'lines_scanned': 0,
        'window_lines': 0, 'duplicate_lines': 0, 'supplemental_rows': 0,
        'malformed_lines': 0, 'errors': [], 'limited': False,
    }
    rows = []
    existing = set(existing_hashes or set())
    row_id = -1000000000
    try:
        archives = sorted(Path(logdir).glob('events-*.jsonl.gz'), key=lambda p: p.name, reverse=True)
    except Exception as e:
        stats['enabled'] = False
        stats['errors'].append(type(e).__name__ + ':' + str(e))
        return rows, stats
    for archive in archives:
        if len(rows) >= int(limit):
            stats['limited'] = True
            break
        try:
            stats['archives_scanned'] += 1
            stats['archive_bytes_compressed'] += int(archive.stat().st_size)
            with gzip.open(archive, 'rt', encoding='utf-8', errors='replace') as f:
                for line_number, line in enumerate(f, 1):
                    stats['lines_scanned'] += 1
                    stats['archive_bytes_decompressed_estimate'] += len(line.encode('utf-8', 'replace'))
                    try:
                        obj = json.loads(line)
                    except Exception:
                        stats['malformed_lines'] += 1
                        continue
                    ts = str(obj.get('ts') or '')
                    if ts < cutoff_s:
                        continue
                    stats['window_lines'] += 1
                    if not include_trace and obj.get('severity') == 'trace':
                        continue
                    h = event_payload_hash(obj)
                    if h in existing:
                        stats['duplicate_lines'] += 1
                        continue
                    existing.add(h)
                    rows.append(rotated_event_row(obj, row_id, archive, line_number))
                    row_id += 1
                    stats['supplemental_rows'] += 1
                    if len(rows) >= int(limit):
                        stats['limited'] = True
                        break
        except Exception as e:
            stats['errors'].append({'archive': str(archive), 'error': type(e).__name__ + ':' + str(e)})
    return rows, stats



def split_endpoint(value):
    if not value:
        return '', 0
    value = str(value).strip()
    if value.startswith('['):
        end = value.find(']')
        if end >= 0 and len(value) > end + 2:
            try:
                return value[1:end], int(value[end + 2:])
            except ValueError:
                return value[1:end], 0
        return value.strip('[]'), 0
    host, sep, port = value.rpartition(':')
    if not sep:
        return value, 0
    try:
        return host, int(port)
    except ValueError:
        return value, 0


ROUTINE_SLOW_SQLITE_ENABLED = True
ROUTINE_SLOW_SQLITE_THRESHOLD_MS = 250.0


def connect(path):
    if sqlite_query_log:
        path_obj = Path(path)
        db = sqlite_query_log.connect(path, timeout=10, check_same_thread=False,
                                      log_path=path_obj.parent / 'sqlite-slow-queries.jsonl',
                                      enabled=ROUTINE_SLOW_SQLITE_ENABLED,
                                      threshold_ms=ROUTINE_SLOW_SQLITE_THRESHOLD_MS,
                                      suppress_seconds=60.0,
                                      source='routine-analysis', row_factory=sqlite3.Row)
    else:
        db = sqlite3.connect(path)
        db.row_factory = sqlite3.Row
    return db


def ensure_schema(db):
    with db:
        db.execute('''CREATE TABLE IF NOT EXISTS analysis_runs(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            db_path TEXT NOT NULL,
            window_hours REAL NOT NULL,
            finding_count INTEGER NOT NULL,
            actionable_count INTEGER NOT NULL,
            json TEXT NOT NULL
        )''')
        db.execute('''CREATE TABLE IF NOT EXISTS analysis_findings(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            ts TEXT NOT NULL,
            classification TEXT NOT NULL,
            severity TEXT NOT NULL,
            confidence TEXT NOT NULL,
            recommended_action TEXT NOT NULL,
            target TEXT,
            direction TEXT,
            protocol TEXT,
            port INTEGER,
            process_name TEXT,
            exe TEXT,
            reason TEXT NOT NULL,
            json TEXT NOT NULL
        )''')
        cols = {row[1] for row in db.execute('pragma table_info(analysis_findings)')}
        for name, ddl in (
            ('bytes_up', 'alter table analysis_findings add column bytes_up INTEGER'),
            ('bytes_down', 'alter table analysis_findings add column bytes_down INTEGER'),
            ('total_bytes', 'alter table analysis_findings add column total_bytes INTEGER'),
            ('traffic_measured', 'alter table analysis_findings add column traffic_measured INTEGER NOT NULL DEFAULT 0'),
        ):
            if name not in cols:
                db.execute(ddl)
        db.execute('CREATE INDEX IF NOT EXISTS idx_analysis_findings_run ON analysis_findings(run_id)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_analysis_findings_target ON analysis_findings(target)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_analysis_findings_class ON analysis_findings(classification)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_analysis_findings_process ON analysis_findings(process_name)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_analysis_findings_target_process ON analysis_findings(target,process_name)')
        if analysis_retention:
            analysis_retention.ensure_analysis_retention_schema(db)


def max_severity(values):
    return max(values, key=lambda x: SEVERITY_RANK.get(x, 0)) if values else 'info'


def norm_name(value):
    return (value or '').strip().lower()


def endpoint_ip(value):
    try:
        return ipaddress.ip_address(value)
    except Exception:
        return None


def extract_event(row):
    payload = jload(row['json'])
    sock = payload.get('socket') or {}
    proc = sock.get('process') or payload.get('process') or {}
    remote = sock.get('remote') or ''
    remote_host = sock.get('remote_host') or split_endpoint(remote)[0]
    remote_port = int(sock.get('remote_port') or split_endpoint(remote)[1] or 0)
    local = sock.get('local') or ''
    local_host = sock.get('local_host') or split_endpoint(local)[0]
    local_port = int(sock.get('local_port') or split_endpoint(local)[1] or 0)
    direction = sock.get('direction') or ('inbound' if 'inbound' in row['event'] else 'outbound')
    if direction not in ('inbound', 'outbound'):
        direction = 'outbound'
    protocol = str(sock.get('protocol') or 'tcp').lower()
    ripinfo = sock.get('remote_ip') or {}
    ipobj = endpoint_ip(remote_host)
    scope = ripinfo.get('scope') or ('public' if ipobj and ipobj.is_global else 'private' if ipobj and ipobj.is_private else 'unknown')
    cmdline = proc.get('cmdline') or []
    if isinstance(cmdline, list):
        cmdtext = ' '.join(str(x) for x in cmdline)
    else:
        cmdtext = str(cmdline or '')
    parent = proc.get('parent') or {}
    backend = payload.get('backend') or payload.get('backend_evidence') or {}
    novelty = payload.get('novelty') or {}
    return {
        'id': row['id'], 'ts': row['ts'], 'event': row['event'], 'severity': row['severity'],
        'novelty_score': int(row['novelty_score'] or 0), 'primary_kind': row['primary_kind'],
        'payload': payload, 'direction': direction, 'protocol': protocol,
        'remote': remote, 'remote_host': remote_host, 'remote_port': remote_port,
        'local': local, 'local_host': local_host, 'local_port': local_port,
        'remote_scope': scope, 'ptr': ripinfo.get('ptr') or ((backend.get('socket') or {}).get('destination_hostname') if isinstance(backend, dict) else None), 'pid': sock.get('pid') or proc.get('pid'),
        'process': proc, 'process_name': proc.get('name') or payload.get('process_name') or 'unknown',
        'exe': proc.get('exe') or '', 'exe_sha256': proc.get('exe_sha256') or '',
        'cmdline': cmdtext, 'parent': parent, 'backend': backend,
        'backend_corroborated': backend.get('event_type') == 'network_connect',
        'novelty': novelty,
    }


def group_events(rows):
    grouped = {}
    for row in rows:
        ev = extract_event(row)
        if not ev['remote_host']:
            continue
        ipobj = endpoint_ip(ev['remote_host'])
        if not ipobj or ipobj.is_unspecified or ipobj.is_multicast:
            continue
        firewall_port = ev['local_port'] if ev['direction'] == 'inbound' else ev['remote_port']
        prockey = (ev['exe'] or '').lower() or ev['exe_sha256'] or norm_name(ev['process_name']) or f"pid:{ev['pid']}"
        key = (ev['remote_host'], ev['direction'], ev['protocol'], firewall_port, prockey)
        item = grouped.setdefault(key, {
            'target': ev['remote_host'], 'direction': ev['direction'], 'protocol': ev['protocol'],
            'port': firewall_port or None, 'process_key': prockey, 'events': [], 'event_ids': [],
            'severities': [], 'first_ts': ev['ts'], 'last_ts': ev['ts'],
        })
        item['events'].append(ev)
        item['event_ids'].append(ev['id'])
        item['severities'].append(ev['severity'])
        item['first_ts'] = min(item['first_ts'], ev['ts'])
        item['last_ts'] = max(item['last_ts'], ev['ts'])
    return list(grouped.values())


def exe_path_indicators(exe, name, system_names=None):
    # Normalize Windows and POSIX separators to forward slashes without fragile
    # backslash-heavy literals.
    low = (exe or '').replace(chr(92), '/').lower()
    n = norm_name(name)
    system_names = set(system_names or SYSTEM_IMAGE_NAMES)
    temp = any(x in low for x in ('/temp/', '/tmp/', '/var/tmp/', 'appdata/local/temp'))
    user_writable = any(x in low for x in ('/users/', 'appdata/', '/home/', '/run/user/')) and not any(
        x in low for x in ('programs/devin', 'programs/windsurf', 'mozilla', 'thunderbird'))
    randomish = bool(RANDOMISH_RE.match(n or '')) and not any(ch in n for ch in ('service', 'update', 'daemon'))
    system_mismatch = False
    if n in system_names:
        if n.endswith('.exe'):
            system_mismatch = bool(low) and '/windows/system32/' not in low and '/windows/syswow64/' not in low
        elif n in {'sshd', 'sshd-session'}:
            system_mismatch = bool(low) and '/usr/sbin/' not in low and '/usr/bin/' not in low
        elif n in {'systemd', 'init', 'kthreadd'}:
            system_mismatch = bool(low) and not low.startswith(('/usr/lib/systemd', '/sbin/', '/usr/sbin/'))
    missing_path = not bool(exe)
    return temp, user_writable, randomish, system_mismatch, missing_path


def text_contains_any(text, needles):
    low = (text or '').lower()
    return [x for x in needles if x in low]

def process_privilege_context(group):
    observations = []
    for ev in group.get('events') or []:
        pv = ((ev.get('process') or {}).get('process_privilege') or {})
        if isinstance(pv, dict) and pv:
            observations.append(pv)
    if not observations:
        return {'state': 'not_collected', 'privilege_class': 'unknown', 'sandboxed': None, 'elevated': None, 'superuser': None}
    newest = observations[0]
    for ev in group.get('events') or []:
        if ev is newest:
            break
    # Prefer the observation attached to the newest event because PID reuse can make older rows stale.
    newest_ev = max(group.get('events') or [], key=lambda x: x.get('id') or 0)
    newest = ((newest_ev.get('process') or {}).get('process_privilege') or observations[0] or {})
    roles = sorted({str(x.get('service_role')) for x in observations if x.get('service_role')})
    classes = sorted({str(x.get('privilege_class')) for x in observations if x.get('privilege_class')})
    return {
        'state': 'collected', 'privilege_class': newest.get('privilege_class') or 'unknown',
        'privilege_classes': classes, 'service_role': newest.get('service_role') or (roles[0] if roles else None),
        'service_roles': roles, 'username': newest.get('username'), 'primary_group': newest.get('primary_group'),
        'groups': newest.get('groups') or [], 'sandboxed': newest.get('sandboxed'),
        'elevated': newest.get('elevated'), 'superuser': newest.get('superuser'),
        'main_user': newest.get('main_user'), 'access_scope': newest.get('access_scope'),
        'token_elevated': newest.get('token_elevated'), 'source': newest.get('source'),
    }


def process_activity_context(group):
    observations = []
    for ev in group.get('events') or []:
        wa = ((ev.get('process') or {}).get('window_activity') or {})
        if isinstance(wa, dict) and wa:
            observations.append(wa)
    supported = [x for x in observations if x.get('supported')]
    if not supported:
        return {'state': 'not_collected', 'supported': False, 'backgrounded': None,
                'observation_count': len(observations), 'privacy': 'window_titles_not_collected'}
    active = [x for x in supported if x.get('application_active') or x.get('window_active') or x.get('backgrounded') is False]
    backgrounded = [x for x in supported if x.get('backgrounded') is True]
    states = sorted({str(x.get('state') or 'unknown') for x in supported})
    newest = max(supported, key=lambda x: 1 if x.get('state') in ('active_foreground', 'application_foreground') else 0)
    if active and backgrounded:
        state = 'mixed_active_and_backgrounded'
    elif active:
        state = 'active_foreground'
    elif backgrounded:
        state = 'backgrounded'
    else:
        state = 'observed_unknown'
    return {
        'state': state, 'supported': True,
        'backgrounded': False if active and not backgrounded else True if backgrounded and not active else None,
        'observation_count': len(supported), 'states': states,
        'active_observations': len(active), 'backgrounded_observations': len(backgrounded),
        'newest_process_state': newest.get('state'), 'method': newest.get('method'),
        'foreground_identity': newest.get('foreground_identity'),
        'privacy': newest.get('privacy') or 'window_titles_not_collected',
    }


def classify_group(group, cfg):
    evs = group['events']
    newest = max(evs, key=lambda x: x['id'])
    name = norm_name(newest['process_name'])
    exe = newest['exe'] or ''
    cmd = newest['cmdline'] or ''
    ptr = newest.get('ptr') or ''
    target = group['target']
    direction = group['direction']
    port = int(group.get('port') or 0)
    ipobj = endpoint_ip(target)
    public = bool(ipobj and ipobj.is_global)
    private = bool(ipobj and ipobj.is_private and not ipobj.is_loopback)
    loopback = bool(ipobj and ipobj.is_loopback)
    remote_hostport = f"{target}:{newest['remote_port']}" if newest['remote_port'] else target
    proc_label = newest['process_name'] or 'unknown process'
    telemetry_process_hints = configured_list(cfg, 'telemetry_process_hints')
    telemetry_text_hints = configured_list(cfg, 'telemetry_text_hints')
    operational_hints = configured_list(cfg, 'operational_process_hints')
    script_interpreters = configured_list(cfg, 'script_interpreters')
    system_names = configured_list(cfg, 'system_image_names')
    common_ports = configured_ports(cfg, 'common_ports')
    management_ports = configured_ports(cfg, 'management_ports')
    weights = cfg.get('weights') or {}
    thresholds = cfg.get('thresholds') or {}
    actions = cfg.get('actions') or {}
    actionable_actions = set(cfg.get('actionable_actions') or [])
    custom = matching_custom_rule(cfg, group)
    domain_hit = group_domain_hit(cfg, group)
    process_activity = process_activity_context(group)
    privilege = process_privilege_context(group)
    allocation = (cfg.get('_ip_intel') or {}).get(target) if isinstance(cfg.get('_ip_intel'), dict) else None
    process_identity_text = ' '.join(str(x or '') for x in (name, exe, cmd, ptr))
    ip_context = ip_intel.evaluate_ip_context(allocation, process_identity_text) if ip_intel and allocation else {'available': False}

    temp, user_writable, randomish, system_mismatch, missing_path = exe_path_indicators(exe, name, system_names)
    script_interp = name in script_interpreters
    cradle = bool((cfg.get('_download_cradle_compiled') or DOWNLOAD_CRADLE_RE).search(cmd))
    telemetry_proc = name in telemetry_process_hints or any(x in name for x in ('telemetry', 'crashhandler', 'crashpad', 'updater'))
    telemetry_text = text_contains_any(' '.join([cmd, ptr, exe, name]), telemetry_text_hints)
    operational = name in operational_hints or any(x in name for x in ('firefox', 'chrome', 'msedge', 'thunderbird'))
    one_shot = len(group['event_ids']) <= 2
    backend_corroborated = any(x['backend_corroborated'] for x in evs)
    unattributed = any(x['event'] == 'unattributed_remote_activity' for x in evs)
    critical_integrity = any(x['event'] == 'self_integrity_changed' for x in evs)
    unusual_port = bool(port and port not in common_ports and not (49152 <= port <= 65535 and direction == 'inbound'))
    management = (direction == 'inbound' and port in management_ports) or name.startswith(('sshd', 'sshguard'))

    indicators = []
    score = 0
    if system_mismatch:
        score += int(weights.get('system_mismatch', 1)); indicators.append('system process name is running from an unexpected image path')
    if temp:
        score += int(weights.get('temp_path', 1)); indicators.append('executable path is temporary or volatile')
    if cradle:
        score += int(weights.get('download_cradle', 1)); indicators.append('command line contains download, URL, or encoded-content execution patterns')
    if script_interp:
        score += int(weights.get('script_interpreter', 1)); indicators.append('network activity is attributed to a script interpreter or living-off-the-land binary')
    if randomish:
        score += int(weights.get('randomish_name', 1)); indicators.append('process name appears random/generated')
    if unattributed:
        score += int(weights.get('unattributed', 1)); indicators.append('remote activity was initially unattributed or weakly attributed')
    if critical_integrity:
        score += int(weights.get('integrity_changed', 1)); indicators.append('collector self-integrity changed in the same evidence stream')
    if user_writable:
        score += int(weights.get('user_writable', 1)); indicators.append('executable resides in a user-writable location')
    if missing_path:
        score += int(weights.get('missing_path', 1)); indicators.append('executable path is unavailable, often because the process exited or metadata collection was blocked')
    if unusual_port and public:
        score += int(weights.get('unusual_public_port', 1)); indicators.append('destination uses an uncommon public service port')
    if one_shot and public:
        score += int(weights.get('one_shot_public', 1)); indicators.append('activity is rare/one-shot within the selected evidence window')

    if privilege.get('state') == 'collected':
        label = str(privilege.get('privilege_class') or 'unknown')
        role = str(privilege.get('service_role') or '')
        user = str(privilege.get('username') or 'unknown-user')
        indicators.append('process privilege context ' + label + ('/' + role if role else '') + ' as ' + user)
        if privilege.get('superuser') or privilege.get('elevated'):
            indicators.append('process executes with elevated/system-wide capability; impact scope is broader than ordinary user-file access')
        elif privilege.get('sandboxed'):
            indicators.append('process is confined to a service-specific account/group rather than the primary interactive user')
    if privilege.get('state') == 'collected' and (privilege.get('superuser') or privilege.get('elevated')) and any((system_mismatch, temp, cradle, randomish, unattributed, critical_integrity)):
        score += int(weights.get('elevated_risky_process', 1))
        indicators.append('risk-bearing process activity has elevated or superuser impact scope')

    if process_activity.get('supported'):
        indicators.append('process window activity evaluated as ' + str(process_activity.get('state')))
    if ip_context.get('available'):
        org = ip_context.get('organization') or 'unknown organization'
        country = ip_context.get('country') or 'unknown-country'
        rng = ip_context.get('cidr') or (str(ip_context.get('range_start') or '') + '-' + str(ip_context.get('range_end') or '')).strip('-')
        indicators.append(f'network allocation owner {org} ({country}) range {rng}')
        if ip_context.get('vendor_alignment'):
            indicators.append('network allocation organization aligns with process vendor/path identity: ' + ','.join(ip_context.get('vendor_alignment') or []))
        elif ip_context.get('major_provider'):
            indicators.append('network allocation is a major cloud/CDN/provider; shared infrastructure is not inherently benign')
    if process_activity.get('state') == 'backgrounded' and any((system_mismatch, temp, cradle, randomish, unattributed, critical_integrity)):
        score += int(weights.get('backgrounded_risky_process', 1))
        indicators.append('risk-bearing process activity occurred while no matching application window was foreground-active')
    elif process_activity.get('state') == 'active_foreground' and not any((system_mismatch, temp, cradle, randomish, unattributed, critical_integrity)):
        score = max(0, score - int(weights.get('active_foreground_reduction', 1)))
        indicators.append('matching application window was foreground-active, consistent with user-initiated interactive use')

    event_names = {x['event'] for x in evs}
    domain_security = bool(domain_hit and str(domain_hit.get('classification_hint') or '') in ('suspicious', 'trojan_like', 'malware_suspected'))
    strong_indicator = any((system_mismatch, temp, cradle, randomish, unattributed, critical_integrity, domain_security))
    if domain_hit and int(domain_hit.get('weight') or 0):
        score += int(domain_hit.get('weight') or 0)
        indicators.append(f"domain intelligence category {domain_hit.get('category')} from {domain_hit.get('source')} matched {domain_hit.get('matched_hostname')}")
    if custom and custom.get('risk_score_adjust'):
        score += int(custom.get('risk_score_adjust'))
    if custom and custom.get('reason'):
        indicators.insert(0, f"runtime rule {custom.get('name') or 'custom'}: {custom.get('reason')}")
    if custom and custom.get('classification'):
        classification = str(custom.get('classification'))
        confidence = str(custom.get('confidence') or 'medium')
    elif management:
        classification = 'management_sensitive'
        confidence = 'high'
    elif score >= int(thresholds.get('malware_suspected', 8)):
        classification = 'malware_suspected'
        confidence = 'medium'
    elif score >= int(thresholds.get('trojan_like', 6)):
        classification = 'trojan_like'
        confidence = 'medium'
    elif score >= int(thresholds.get('suspicious', 4)) and strong_indicator:
        classification = 'suspicious'
        confidence = 'medium' if backend_corroborated else 'low'
    elif domain_security:
        classification = str(domain_hit.get('classification_hint') or 'suspicious')
        confidence = 'medium'
    elif privilege.get('service_role') in ('webserver', 'database_server', 'mail_server', 'dns_server', 'application_server') and not strong_indicator:
        classification = 'operational_or_benign'
        confidence = 'medium'
    elif privilege.get('sandboxed') and privilege.get('service_role') and not strong_indicator:
        classification = 'operational_or_benign'
        confidence = 'medium'
    elif ip_context.get('vendor_alignment') and not strong_indicator:
        classification = 'operational_or_benign'
        confidence = 'medium'
    elif (ip_context.get('major_provider') and public and port in common_ports and not strong_indicator
          and not missing_path and not script_interp and backend_corroborated):
        classification = 'operational_or_benign'
        confidence = 'low'
    elif telemetry_proc or telemetry_text or (domain_hit and domain_hit.get('classification_hint') == 'telemetry_likely'):
        classification = 'telemetry_likely'
        confidence = 'medium'
    elif operational or private or loopback or (domain_hit and domain_hit.get('classification_hint') == 'operational_or_benign'):
        classification = 'operational_or_benign'
        confidence = 'medium'
    else:
        classification = 'unknown_review'
        confidence = 'low'

    recommended = str((custom or {}).get('action') or actions.get(classification) or 'investigate_only')
    if classification == 'management_sensitive':
        recommended = 'do_not_block_management_endpoint'
    if custom and 'actionable' in custom:
        actionable = bool(custom.get('actionable')) and public
    else:
        actionable = recommended in actionable_actions and public
    if not public and recommended in ('review_block_candidate', 'telemetry_policy_candidate'):
        actionable = False

    severity = max_severity(group['severities'])
    if classification in ('malware_suspected', 'trojan_like') and SEVERITY_RANK[severity] < SEVERITY_RANK['warning']:
        severity = 'warning'
    return {
        'classification': classification, 'confidence': confidence, 'severity': severity,
        'recommended_action': recommended, 'actionable': actionable, 'risk_score': score,
        'indicators': indicators, 'newest': newest, 'oldest': min(evs, key=lambda x: x['id']),
        'backend_corroborated': backend_corroborated, 'telemetry_hints': telemetry_text,
        'public': public, 'private': private, 'loopback': loopback,
        'remote_hostport': remote_hostport, 'process_label': proc_label, 'one_shot': one_shot,
        'custom_rule': custom, 'domain_intel': domain_hit,
        'ip_intel': ip_context if ip_context.get('available') else None,
        'process_activity': process_activity, 'process_privilege': privilege,
    }

def rationale(group, cls):
    target = group['target']
    port = group.get('port')
    endpoint = f"{target}:{port}" if port else target
    proc = cls['process_label']
    direction_word = 'outbound connection to' if group['direction'] == 'outbound' else 'inbound peer activity against'
    corroboration = 'corroborated by elevated backend telemetry' if cls['backend_corroborated'] else 'not directly corroborated by elevated backend telemetry'
    first_last = f"first seen in this grouping at {group['first_ts']} and last seen at {group['last_ts']}"
    indicators = '; '.join(cls['indicators'][:4]) if cls['indicators'] else 'no high-confidence host indicator was present'

    custom = cls.get('custom_rule') or {}
    if custom.get('reason'):
        return (f"Runtime classification rule `{custom.get('name') or 'custom'}` matched this activity: {custom.get('reason')}. "
                f"{proc} had an {direction_word} {endpoint}, {first_last}, and the evidence was {corroboration}. "
                "This remains a review candidate rather than an automatic enforcement decision; inspect the linked evidence before manually applying any block.")

    if cls['classification'] == 'management_sensitive':
        return (f"Do not block this automatically: {proc} is associated with a management or remote-administration path involving {endpoint}. "
                f"The evidence was {corroboration}, but blocking SSH/RDP/WinRM exposure can lock out the administrator. "
                "Use a separate network-control decision with an out-of-band recovery path before changing these endpoints.")
    if cls['classification'] == 'telemetry_likely':
        hints = ', '.join(cls['telemetry_hints'][:3]) if cls['telemetry_hints'] else 'the process/updater pattern'
        return (f"This traffic resembles vendor telemetry, update, crash-reporting, or product-service communication because of {hints}. "
                f"{proc} made an {direction_word} {endpoint}, {first_last}; the activity was {corroboration}. "
                "Blocking is a policy choice rather than a malware response: it can reduce data sharing but may also impair updates, synchronization, licensing, or product functionality.")
    if cls['classification'] in ('malware_suspected', 'trojan_like', 'suspicious'):
        label = cls['classification'].replace('_', '-')
        return (f"This is a {label} review candidate, not a malware verdict. {proc} had an {direction_word} {endpoint}, {first_last}, and the evidence was {corroboration}. "
                f"Important risk indicators were: {indicators}. "
                "Before blocking, inspect the parent/command-line provenance, executable hash/signer, package ownership, persistence entries, and destination ownership; rollback commands are included with the actionable.")
    if cls['classification'] == 'operational_or_benign':
        return (f"This appears consistent with an operational service, browser, local-network endpoint, or otherwise expected host behavior. "
                f"{proc} had an {direction_word} {endpoint}, and the activity was {corroboration}. "
                "It is retained for drill-down context but is not a default block candidate.")
    return (f"This evidence does not yet meet a clear benign, telemetry, trojan-like, or malware-suspected classification. "
            f"{proc} had an {direction_word} {endpoint}, and the activity was {corroboration}. "
            "Use the investigation commands and raw event IDs to inspect provenance before considering any firewall action.")


def commands_for(group, cls, root):
    target = group['target']
    reason = f"SentinelDiff {cls['classification']} events {','.join(map(str, group['event_ids'][:6]))}"
    response = Path(root) / 'response' / 'firewall_response.py'
    investigate = Path(root) / 'investigate.py'
    block = [sys.executable, str(response), 'block', '--target', target, '--direction', group['direction'], '--protocol', group['protocol'], '--reason', reason]
    if group.get('port'):
        block += ['--port', str(group['port'])]
    unblock = [sys.executable, str(response), 'unblock', '--target', target, '--direction', group['direction'], '--protocol', group['protocol']]
    if group.get('port'):
        unblock += ['--port', str(group['port'])]
    event_id = cls['newest']['id']
    if int(event_id or 0) < 0:
        investigate_cmd = [sys.executable, str(investigate), '--db', '{db}', '--remote', target, '--window-minutes', '20', '--json']
    else:
        investigate_cmd = [sys.executable, str(investigate), '--db', '{db}', '--event', str(event_id), '--window-minutes', '20', '--json']
    walker = Path(root) / 'process_walker.py'
    ev = cls['newest']
    process_walk = [sys.executable, str(walker), 'scan', '--db', '{db}', '--process-name', str(ev['process_name'] or '')]
    if ev.get('exe'):
        process_walk += ['--exe', ev['exe']]
    if ev.get('pid'):
        process_walk += ['--pid', str(ev['pid'])]
    clean_dry = [sys.executable, str(walker), 'clean', '--report', '{process_walk_report}', '--entry-id', '<selected-entry-id>']
    packet_probe = [sys.executable, str(Path(root) / 'packet_probe.py'), '--host', target, '--port', str(group.get('port') or ev.get('remote_port') or 0),
                    '--protocol', group['protocol'], '--direction', group['direction'], '--timeout', '8', '--max-payload-bytes', '256']
    return {
        'investigate': investigate_cmd, 'block_dry_run': block, 'unblock_after_review': unblock,
        'process_walk': process_walk, 'process_clean_dry_run': clean_dry, 'packet_probe': packet_probe,
        'apply_requires': 'manual --apply plus explicit policy confirmation after evidence review',
        'clean_apply_requires': 'manual --apply --confirm-policy with explicit entry IDs; process termination is optional and separately selected',
    }


def substitute_db(cmd, db_path):
    return [str(db_path) if x == '{db}' else x for x in cmd]


def process_walk_cfg(cfg, args):
    settings = dict((cfg.get('process_walk') or {}))
    if getattr(args, 'no_walk_processes', False):
        settings['enabled'] = False
    if getattr(args, 'walk_limit', None) is not None:
        settings['limit'] = args.walk_limit
    return settings


def enrich_with_process_walks(findings, root, outdir, db_path, cfg, args):
    settings = process_walk_cfg(cfg, args)
    if not settings.get('enabled', True):
        return {'enabled': False, 'attempted': 0, 'succeeded': 0, 'reason': 'disabled by runtime configuration or command line'}
    classes = set(settings.get('classifications') or [])
    limit = int(settings.get('limit') or 0)
    timeout = int(settings.get('timeout_seconds') or 55)
    attempted = succeeded = 0
    for finding in findings:
        if attempted >= limit:
            break
        if finding.get('classification') not in classes:
            continue
        exe = (finding.get('process') or {}).get('exe') or ''
        if not exe:
            finding['process_walk'] = {'status': 'unavailable', 'error': 'no executable path in attributed evidence'}
            attempted += 1
            continue
        cmd = substitute_db((finding.get('commands') or {}).get('process_walk') or [], db_path)
        if not cmd:
            continue
        attempted += 1
        try:
            proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
            summary = None
            try:
                summary = json.loads(proc.stdout)
            except Exception:
                pass
            compact = {'status': 'ok' if proc.returncode == 0 and summary else 'error',
                       'returncode': proc.returncode, 'command': cmd,
                       'stderr': (proc.stderr or '')[-800:]}
            if summary:
                compact.update({k: summary.get(k) for k in ('report', 'latest_report', 'binary_format', 'binary_error', 'address_evidence_count', 'persistence_match_count', 'persistence_mechanisms', 'cleaning_entry_count')})
                report_path = summary.get('report')
                if report_path and Path(report_path).exists():
                    try:
                        walk = json.loads(Path(report_path).read_text(encoding='utf-8'))
                        compact['root_cause_hypotheses'] = walk.get('root_cause_hypotheses') or []
                        compact['startup_entries'] = [{
                            'entry_id': x.get('entry_id'), 'mechanism': x.get('mechanism'), 'location': x.get('location'),
                            'name': x.get('name'), 'action_type': (x.get('action') or {}).get('type'),
                            'risk': (x.get('action') or {}).get('risk'),
                        } for x in ((walk.get('cleaning_plan') or {}).get('entries') or [])[:20]]
                        compact['ioc_summary'] = ((walk.get('binary') or {}).get('ioc_summary') or {})
                        compact['deinit_possibilities'] = ((walk.get('cleaning_plan') or {}).get('deinit_possibilities') or [])
                    except Exception as exc:
                        compact['report_parse_error'] = str(exc)
            else:
                compact['stdout'] = (proc.stdout or '')[-800:]
            finding['process_walk'] = compact
            if compact.get('status') == 'ok':
                succeeded += 1
                if compact.get('startup_entries'):
                    finding['persistence_review_actionable'] = True
        except Exception as exc:
            finding['process_walk'] = {'status': 'error', 'error': str(exc), 'command': cmd}
    return {'enabled': True, 'attempted': attempted, 'succeeded': succeeded, 'limit': limit, 'classifications': sorted(classes)}


def evaluate_policy_confirmation(finding, cfg):
    checks = []
    violations = []
    def check(ok, name, detail=''):
        item = {'check': name, 'detail': detail}
        (checks if ok else violations).append(item)
    check(bool(finding.get('event_ids')), 'raw_event_ids_present')
    check(bool(finding.get('reason')) and len(finding.get('reason') or '') >= 80, 'evidence_based_reason_present')
    commands = finding.get('commands') or {}
    check(bool(commands.get('investigate')), 'investigation_command_present')
    check(bool(commands.get('block_dry_run')), 'firewall_dry_run_command_present')
    check(bool(commands.get('unblock_after_review')), 'rollback_command_present')
    check(bool(commands.get('process_walk')), 'process_walk_command_present')
    check(finding.get('recommended_action') != 'do_not_block_management_endpoint' or not finding.get('actionable'), 'management_endpoint_not_actionable')
    check(bool(finding.get('target_scope') == 'public') or not finding.get('actionable'), 'non_public_target_not_firewall_actionable')
    allowed = set((cfg.get('actions') or {}).values()) | set(cfg.get('actionable_actions') or []) | {'do_not_block_management_endpoint'}
    check(finding.get('recommended_action') in allowed, 'recommended_action_configured', str(finding.get('recommended_action')))
    required = set(((cfg.get('process_walk') or {}).get('required_for_block_classes')) or [])
    if finding.get('classification') in required and finding.get('recommended_action') == 'review_block_candidate':
        walk = finding.get('process_walk') or {}
        check(walk.get('status') == 'ok', 'process_walk_completed_before_block_candidate', str(walk.get('error') or walk.get('stderr') or '')[:300])
    checks.append({'check': 'manual_confirmation_required', 'detail': 'a human/AI reviewer must explicitly confirm before apply'})
    checks.append({'check': 'auto_apply_disallowed', 'detail': 'analysis and response tooling never auto-apply firewall or cleaning actions'})
    return {
        'policy': 'AGENTS-policy-runtime.md', 'policy_compliant': not violations,
        'manual_confirmation_required': True, 'human_confirmed': False, 'auto_apply_allowed': False,
        'checks': checks, 'violations': violations,
        'confirmation_required_text': 'I reviewed the raw events, process walk/persistence evidence, impact, and rollback command.',
    }


def apply_policy_confirmation(findings, cfg):
    downgraded = 0
    for finding in findings:
        policy = evaluate_policy_confirmation(finding, cfg)
        finding['policy_confirmation'] = policy
        if finding.get('actionable') and not policy['policy_compliant']:
            finding['actionable'] = False
            finding['recommended_action'] = 'investigate_only'
            finding['policy_downgraded'] = True
            downgraded += 1
    return downgraded


def compact_packet_probe(row):
    payload = jload(row['json'])
    probe = payload.get('probe') or {}
    corr = payload.get('correlation') or {}
    packet = probe.get('packet') or {}
    tcp = packet.get('tcp') or {}
    udp = packet.get('udp') or {}
    tls = packet.get('tls') or {}
    quic = packet.get('quic') or {}
    pdata = packet.get('payload') or {}
    return {
        'event_id': row['id'], 'ts': row['ts'], 'status': probe.get('status'), 'capture_method': probe.get('capture_method'),
        'capture_timing': probe.get('capture_timing'),
        'trigger': probe.get('trigger') or {}, 'correlation': corr,
        'tcp': {k: tcp.get(k) for k in ('source_port', 'destination_port', 'sequence', 'acknowledgement', 'flags', 'window', 'options') if tcp.get(k) is not None},
        'udp': {k: udp.get(k) for k in ('source_port', 'destination_port', 'length') if udp.get(k) is not None},
        'tls': {k: tls.get(k) for k in ('content_type', 'record_version_hex', 'record_length', 'handshake_type', 'sni', 'extension_types', 'handshake_truncated') if tls.get(k) is not None},
        'quic': quic or None,
        'payload': {k: pdata.get(k) for k in ('captured_length', 'sample_length', 'sample_truncated', 'sha256', 'ascii') if pdata.get(k) is not None},
        'error': probe.get('error'), 'raw_sql': f"select json from events where id={int(row['id'])};",
    }


def load_packet_probes(db, cutoff_s, limit=1000):
    try:
        rows = list(db.execute("select * from events where ts>=? and event='packet_structure_probe' order by id desc limit ?", (cutoff_s, int(limit))))
    except Exception:
        return []
    return [compact_packet_probe(row) for row in rows]


def packet_probe_matches(probe, finding):
    corr = probe.get('correlation') or {}
    trig = probe.get('trigger') or {}
    host = str(trig.get('host') or '')
    if host != str(finding.get('target') or ''):
        return False
    if str(trig.get('protocol') or '') != str(finding.get('protocol') or ''):
        return False
    if str(trig.get('direction') or '') != str(finding.get('direction') or ''):
        return False
    try:
        probe_port = int(trig.get('port') or 0)
    except Exception:
        probe_port = 0
    candidate_ports = {int(finding.get('observed_remote_port') or 0), int(finding.get('port') or 0)}
    if probe_port and probe_port not in candidate_ports:
        return False
    cp = corr.get('process') or {}
    fp = finding.get('process') or {}
    if cp.get('exe_sha256') and fp.get('exe_sha256'):
        return cp.get('exe_sha256') == fp.get('exe_sha256')
    if cp.get('exe') and fp.get('exe'):
        return str(cp.get('exe')).lower() == str(fp.get('exe')).lower()
    if cp.get('name') and fp.get('name'):
        return norm_name(cp.get('name')) == norm_name(fp.get('name'))
    # Only correlate unattributed probes with unattributed findings. Treating a
    # missing probe process as a wildcard would attach one packet to unrelated
    # processes sharing the same destination.
    finding_unattributed = not any((fp.get('exe_sha256'), fp.get('exe'), fp.get('name'))) or norm_name(fp.get('name')) in ('', 'unknown')
    return finding_unattributed


def apply_late_domain_intel(cfg, finding):
    if finding.get('domain_intel') or not finding.get('observed_tls_sni'):
        return False
    hit = lookup_domain_intel(cfg, finding.get('observed_tls_sni'))
    if not hit:
        return False
    finding['domain_intel'] = hit
    weight = int(hit.get('weight') or 0)
    if weight:
        finding['risk_score'] = int(finding.get('risk_score') or 0) + weight
    finding.setdefault('indicators', []).append(f"domain intelligence category {hit.get('category')} from {hit.get('source')} matched TLS SNI {hit.get('matched_hostname')}")
    finding['reason'] = (finding.get('reason') or '') + (f" Domain intelligence categorized TLS SNI `{hit.get('matched_hostname')}` as `{hit.get('category')}` from {hit.get('source')}; block/allow posture is not inherited.")
    hint = hit.get('classification_hint')
    ipobj = endpoint_ip(finding.get('target'))
    public = bool(ipobj and ipobj.is_global)
    if hint in ('suspicious', 'trojan_like', 'malware_suspected') and finding.get('classification') in ('unknown_review', 'operational_or_benign', 'telemetry_likely'):
        finding['classification'] = hint
        finding['classification_confidence'] = 'medium'
        finding['recommended_action'] = 'review_block_candidate'
        finding['actionable'] = public
        if finding.get('severity') in ('trace', 'info', 'notice'):
            finding['severity'] = 'warning'
    elif hint == 'telemetry_likely' and finding.get('classification') in ('unknown_review', 'operational_or_benign'):
        finding['classification'] = 'telemetry_likely'
        finding['classification_confidence'] = 'medium'
        finding['recommended_action'] = 'telemetry_policy_candidate'
        finding['actionable'] = public
    elif hint == 'operational_or_benign' and finding.get('classification') == 'unknown_review':
        finding['classification'] = 'operational_or_benign'
        finding['classification_confidence'] = 'medium'
        finding['recommended_action'] = 'report_only'
        finding['actionable'] = False
    return True


def attach_packet_probe_evidence(findings, probes):
    attached = 0
    for finding in findings:
        matches = [x for x in probes if packet_probe_matches(x, finding)]
        if not matches:
            continue
        best = matches[0]
        finding['packet_probe'] = best
        attached += 1
        tls = best.get('tls') or {}
        quic = best.get('quic') or {}
        if tls.get('sni'):
            finding['observed_tls_sni'] = tls['sni']
            finding['indicators'].append('tls_sni_observed:' + tls['sni'])
        elif tls.get('handshake_type'):
            finding['indicators'].append('tls_' + str(tls['handshake_type']) + '_observed')
        if quic:
            finding['indicators'].append('quic_like_udp_header_observed')
        if best.get('status') in ('captured', 'captured_or_decoded'):
            if best.get('capture_method') == 'linux_af_packet_ring':
                detail = ' Packet-structure evidence captured one packet already present in the bounded pre-event packet ring for this exact process/destination pattern'
            else:
                detail = ' Packet-structure evidence captured one subsequent packet for this exact process/destination pattern'
            if tls.get('sni'):
                detail += f"; TLS ClientHello SNI was `{tls['sni']}`"
            elif tls.get('handshake_type'):
                detail += f"; TLS handshake type was `{tls['handshake_type']}`"
            elif quic:
                detail += '; UDP payload had QUIC-like header structure'
            detail += '. The full bounded header/payload decode remains in the raw SQLite event referenced by `packet_probe.event_id`.'
            finding['reason'] = (finding.get('reason') or '') + detail
    return attached


def load_transfer_stats(db, cutoff_s, limit=100000):
    try:
        rows = list(db.execute('''select * from traffic_stats where last_seen>=? order by last_seen desc limit ?''', (cutoff_s, int(limit))))
    except Exception:
        return []
    return [dict(row) for row in rows]


def transfer_process_matches(row, proc):
    rp = {
        'pid': row.get('pid'), 'name': row.get('process_name'), 'exe': row.get('exe'), 'exe_sha256': row.get('exe_sha256'),
    }
    if rp.get('exe_sha256') and proc.get('exe_sha256'):
        return rp.get('exe_sha256') == proc.get('exe_sha256')
    if rp.get('exe') and proc.get('exe'):
        return str(rp.get('exe')).lower() == str(proc.get('exe')).lower()
    if rp.get('name') and proc.get('name') and norm_name(rp.get('name')) == norm_name(proc.get('name')):
        return True
    try:
        return bool(rp.get('pid') and proc.get('pid') and int(rp['pid']) == int(proc['pid']))
    except Exception:
        return False


def transfer_row_matches(row, finding):
    if str(row.get('remote_host') or '') != str(finding.get('target') or ''):
        return False
    if str(row.get('protocol') or '').lower() != str(finding.get('protocol') or '').lower():
        return False
    if str(row.get('direction') or '') and str(row.get('direction')) != str(finding.get('direction')):
        return False
    port = int(finding.get('port') or 0)
    remote_port = int(row.get('remote_port') or 0)
    local_port = int(row.get('local_port') or 0)
    if finding.get('direction') == 'inbound':
        if port and local_port and port != local_port:
            return False
    elif port and remote_port and port != remote_port and int(finding.get('observed_remote_port') or 0) != remote_port:
        return False
    return transfer_process_matches(row, finding.get('process') or {})


def attach_transfer_bytes(findings, rows):
    attached = 0
    for finding in findings:
        matches = [row for row in rows if transfer_row_matches(row, finding)]
        if not matches:
            finding['transfer_bytes'] = {
                'measured': False, 'bytes_up': None, 'bytes_down': None, 'total_bytes': None,
                'reason': 'no per-flow byte counter was available for this process/endpoint; zero transfer is not inferred',
            }
            continue
        up = sum(int(row.get('bytes_up') or 0) for row in matches)
        down = sum(int(row.get('bytes_down') or 0) for row in matches)
        sources = sorted({str(row.get('measurement_source') or 'unknown') for row in matches})
        scopes = sorted({str(row.get('measurement_scope') or 'unknown') for row in matches})
        flow_keys = [str(row.get('flow_key')) for row in matches]
        finding['transfer_bytes'] = {
            'measured': True,
            'bytes_up': up, 'bytes_down': down, 'total_bytes': up + down,
            'flow_count': len(matches), 'sample_count': sum(int(row.get('sample_count') or 0) for row in matches),
            'measurement_sources': sources, 'measurement_scopes': scopes,
            'window_aligned': False,
            'complete': False,
            'caveat': 'cumulative payload bytes since the platform measurement point; not packet/header bytes and not strictly bounded to the analysis window',
            'first_seen': min(str(row.get('first_seen') or '') for row in matches),
            'last_seen': max(str(row.get('last_seen') or '') for row in matches),
            'flow_keys': flow_keys[:20],
            'flows': [{
                'flow_key': str(row.get('flow_key')), 'bytes_up': int(row.get('bytes_up') or 0), 'bytes_down': int(row.get('bytes_down') or 0),
                'local_host': row.get('local_host'), 'local_port': int(row.get('local_port') or 0),
                'remote_host': row.get('remote_host'), 'remote_port': int(row.get('remote_port') or 0),
                'measurement_source': row.get('measurement_source'), 'last_seen': row.get('last_seen'),
            } for row in matches[:20]],
            'suggested_sql': "select flow_key,process_name,remote_host,remote_port,bytes_up,bytes_down,measurement_source,last_seen,json from traffic_stats where flow_key in (%s);" % ','.join("'" + x.replace("'", "''") + "'" for x in flow_keys[:20]),
        }
        finding.setdefault('indicators', []).append('transfer_bytes_measured:up=%d,down=%d' % (up, down))
        attached += 1
    return attached



def transfer_embedded_process(row):
    try:
        payload = json.loads(row.get('json') or '{}')
    except Exception:
        payload = {}
    proc = payload.get('process') if isinstance(payload.get('process'), dict) else {}
    return payload, proc


def infer_transfer_service_role(row, proc):
    privilege = proc.get('process_privilege') if isinstance(proc.get('process_privilege'), dict) else {}
    if privilege.get('service_role'):
        return str(privilege.get('service_role')), 'captured_process_privilege'
    parent = proc.get('parent') if isinstance(proc.get('parent'), dict) else {}
    cmd = proc.get('cmdline')
    cmd_text = ' '.join(str(x or '') for x in cmd) if isinstance(cmd, list) else str(cmd or '')
    pcmd = parent.get('cmdline')
    pcmd_text = ' '.join(str(x or '') for x in pcmd) if isinstance(pcmd, list) else str(pcmd or '')
    values = [row.get('process_name'), row.get('exe'), proc.get('name'), proc.get('exe'), proc.get('username'), cmd_text, parent.get('name'), pcmd_text]
    text = ' '.join(str(x or '').lower() for x in values)
    if any(x in text for x in ('php-fpm', 'php-cgi')):
        return 'webserver', 'php_fpm_process_identity'
    if any(x in text for x in ('nginx', 'apache', 'httpd', 'caddy', 'lighttpd', 'haproxy', 'traefik')):
        return 'webserver', 'webserver_process_identity'
    if any(x in text for x in ('valkey', 'redis', 'postgres', 'mysql', 'mariadb', 'mongodb')):
        return 'database_server', 'database_process_identity'
    if any(x in text for x in ('postfix', 'smtpd', 'dovecot', 'imap-login', 'opendkim', 'spamd', 'spamc')):
        return 'mail_server', 'mail_process_identity'
    if any(x in text for x in ('named', 'unbound', 'dnsmasq', 'adguardhome', 'systemd-resolve')):
        return 'dns_server', 'dns_process_identity'
    if any(x in text for x in ('pm2', 'node', 'nodejs', 'bun', 'deno', 'next-server', 'vite', 'uvicorn', 'gunicorn', '/opt/testharness/', '/opt/')):
        return 'application_server', 'application_runtime_process_identity'
    if 'routine_analysis.py' in text or 'sentineldiff.py' in text:
        return 'monitoring_or_management', 'sentineldiff_process_identity'
    return '', ''


def enrich_transfer_process_context(findings, rows, cfg):
    attached = reclassified = high_transfer_flagged = 0
    actions = cfg.get('actions') or {}
    high_transfer = int(((cfg.get('traffic_transfer_review') or {}).get('high_transfer_bytes')) or 10 * 1024 * 1024)
    inventory = {}
    for row in rows:
        try:
            name_key = norm_name(row.get('process_name') or '')
            if name_key:
                inventory.setdefault(name_key, []).append(row)
        except Exception:
            pass
    for finding in findings:
        matches = [row for row in rows if transfer_row_matches(row, finding)]
        inventory_match = False
        if not matches:
            proc_identity = finding.get('process') if isinstance(finding.get('process'), dict) else {}
            matches = inventory.get(norm_name(proc_identity.get('name') or ''), [])[:30]
            inventory_match = bool(matches)
        if not matches:
            continue
        evidence = []
        for row in matches:
            payload, proc = transfer_embedded_process(row)
            role, role_source = infer_transfer_service_role(row, proc)
            evidence.append((str(row.get('last_seen') or ''), row, proc, role, role_source))
        evidence.sort(key=lambda x: x[0])
        newest_ts, newest_row, newest_proc, newest_role, newest_role_source = evidence[-1]
        roles = sorted({x[3] for x in evidence if x[3]})
        users = sorted({str(x[2].get('username') or '') for x in evidence if x[2].get('username')})
        privs = []
        cmdlines = []
        for _, _, proc, _, _ in evidence:
            pv = proc.get('process_privilege') if isinstance(proc.get('process_privilege'), dict) else None
            if pv and pv not in privs:
                privs.append(pv)
            cmd = proc.get('cmdline')
            text = ' '.join(str(x) for x in cmd) if isinstance(cmd, list) else str(cmd or '')
            if text and text not in cmdlines:
                cmdlines.append(text)
        parent_names = sorted({str((x[2].get('parent') or {}).get('name') or '') for x in evidence if isinstance(x[2].get('parent'), dict) and (x[2].get('parent') or {}).get('name')})
        context = {
            'measured': not inventory_match, 'inferred_from_process_inventory': inventory_match, 'service_roles': roles, 'usernames': users, 'parent_names': parent_names,
            'privilege_classes': sorted({str(x.get('privilege_class')) for x in privs if x.get('privilege_class')}),
            'cmdline_samples': cmdlines[:5], 'process_snapshot_count': len(evidence),
            'newest_process': {
                'pid': newest_proc.get('pid') or newest_row.get('pid'), 'name': newest_proc.get('name') or newest_row.get('process_name'),
                'exe': newest_proc.get('exe') or newest_row.get('exe'), 'username': newest_proc.get('username'),
                'cwd': newest_proc.get('cwd'), 'parent': newest_proc.get('parent'),
                'process_privilege': newest_proc.get('process_privilege'),
            },
            'role_inference': newest_role_source or None,
        }
        finding.setdefault('transfer_bytes', {})['process_context'] = context
        attached += 1
        proc_out = finding.setdefault('process', {})
        for key in ('cmdline', 'parent'):
            if not proc_out.get(key) and newest_proc.get(key):
                proc_out[key] = newest_proc.get(key)
        if not proc_out.get('exe') and newest_proc.get('exe'):
            proc_out['exe'] = newest_proc.get('exe')
        if not proc_out.get('process_privilege') and newest_proc.get('process_privilege'):
            proc_out['process_privilege'] = newest_proc.get('process_privilege')
        if (finding.get('process_privilege') or {}).get('state') == 'not_collected' and newest_proc.get('process_privilege'):
            finding['process_privilege'] = dict(newest_proc.get('process_privilege'))
            finding['process_privilege']['state'] = 'collected_from_transfer_process_snapshot'
        total = int((finding.get('transfer_bytes') or {}).get('total_bytes') or 0)
        if total >= high_transfer:
            high_transfer_flagged += 1
            finding.setdefault('indicators', []).append('high_transfer_process_review:total_bytes=%d' % total)
        strong = str(finding.get('classification') or '') in ('suspicious', 'trojan_like', 'malware_suspected')
        if (not strong and str(finding.get('classification') or '') == 'unknown_review' and roles
                and any(r in ('webserver', 'database_server', 'mail_server', 'dns_server', 'application_server', 'monitoring_or_management') for r in roles)
                and int(finding.get('risk_score') or 0) < int((cfg.get('thresholds') or {}).get('suspicious', 4))):
            finding['classification'] = 'operational_or_benign'
            finding['classification_confidence'] = 'low' if newest_role_source != 'captured_process_privilege' else 'medium'
            finding['recommended_action'] = str(actions.get('operational_or_benign') or 'report_only')
            finding['actionable'] = False
            finding.setdefault('indicators', []).append('service role organization from traffic process context: ' + ','.join(roles))
            finding['reason'] = (finding.get('reason') or '') + (' Traffic-byte process evidence reorganized this connection as `%s` service activity (%s). This is role organization, not a trust verdict.' % (','.join(roles), newest_role_source or 'process identity'))
            reclassified += 1
    return {'attached': attached, 'service_role_reclassified': reclassified, 'high_transfer_flagged': high_transfer_flagged, 'enabled': True}

def load_daily_traffic(db, days=30, limit=100000):
    meta = {'enabled': True, 'history_days': int(days), 'error': None, 'oldest_day': None}
    try:
        oldest = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=max(1, int(days)))).date().isoformat()
        meta['oldest_day'] = oldest
        rows = list(db.execute('select * from traffic_daily where day>=? order by day desc,last_seen desc limit ?', (oldest, int(limit))))
    except Exception as e:
        return [], {'enabled': False, 'history_days': int(days), 'error': type(e).__name__ + ':' + str(e)}
    return [dict(row) for row in rows], meta


def load_retention_aggregation(db, days=30, per_table_limit=500):
    oldest = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=max(1, int(days)))).date().isoformat()
    out = {'enabled': True, 'history_days': int(days), 'oldest_day': oldest, 'tables': {}, 'summary': {},
           'analysis_hint': 'aggregates preserve counts, process/endpoint dimensions, and first/last timestamps after low-detail SQLite rows are pruned; use those timestamps to locate exact packet/event payloads in compressed rotated logs'}
    tables = {
        'event_retention_daily': 'low-severity SQLite events',
        'backend_event_retention_daily': 'backend process-create/network-connect telemetry',
        'socket_retention_daily': 'inactive socket rows',
    }
    total_groups = 0
    total_rows = 0
    try:
        for table, description in tables.items():
            count_row = db.execute('select count(*),coalesce(sum(row_count),0) from %s where day>=?' % table, (oldest,)).fetchone()
            rows = []
            for row in db.execute('select * from %s where day>=? order by row_count desc,last_ts desc limit ?' % table if table != 'socket_retention_daily' else 'select * from %s where day>=? order by row_count desc,last_seen desc limit ?' % table, (oldest, int(per_table_limit))):
                item = dict(row)
                try:
                    item['json'] = json.loads(item.get('json') or '{}')
                except Exception:
                    pass
                rows.append(item)
            entry = {'description': description, 'group_rows': int(count_row[0] or 0), 'aggregated_source_rows': int(count_row[1] or 0), 'top_groups': rows}
            out['tables'][table] = entry
            total_groups += entry['group_rows']
            total_rows += entry['aggregated_source_rows']
        out['summary'] = {'group_rows': total_groups, 'aggregated_source_rows': total_rows}
    except Exception as e:
        return {'enabled': False, 'history_days': int(days), 'oldest_day': oldest, 'error': type(e).__name__ + ':' + str(e),
                'tables': {}, 'summary': {'group_rows': 0, 'aggregated_source_rows': 0}}
    return out


def daily_traffic_row_matches(row, finding):
    if str(row.get('remote_host') or '') != str(finding.get('target') or ''):
        return False
    if str(row.get('protocol') or '').lower() != str(finding.get('protocol') or '').lower():
        return False
    if str(row.get('direction') or '') and str(row.get('direction')) != str(finding.get('direction')):
        return False
    if str(finding.get('direction') or '') == 'outbound':
        port = int(finding.get('port') or finding.get('observed_remote_port') or 0)
        remote_port = int(row.get('remote_port') or 0)
        if port and remote_port and port != remote_port:
            return False
    return transfer_process_matches(row, finding.get('process') or {})


def daily_reassess_settings(cfg):
    defaults = {
        'enabled': True, 'history_days': 30, 'sustained_days': 3,
        'high_volume_bytes': 50 * 1024 * 1024, 'upload_dominance_ratio': 10,
        'upload_dominance_min_bytes': 10 * 1024 * 1024, 'low_volume_bytes': 1024 * 1024,
        'escalate_repeated_upload_anomaly': True, 'reclassify_recurring_operational': True,
    }
    supplied = cfg.get('traffic_daily_reassessment') if isinstance(cfg.get('traffic_daily_reassessment'), dict) else {}
    out = dict(defaults); out.update(supplied)
    return out


def apply_daily_traffic_context(findings, rows, cfg):
    settings = daily_reassess_settings(cfg)
    if not settings.get('enabled', True):
        return {'attached': 0, 'reclassified_up': 0, 'reclassified_down': 0, 'enabled': False}
    attached = up_count = down_count = 0
    actions = cfg.get('actions') or {}
    actionable_actions = set(cfg.get('actionable_actions') or [])
    sustained_days = max(1, int(settings.get('sustained_days') or 3))
    high_volume = int(settings.get('high_volume_bytes') or 0)
    dominance_ratio = float(settings.get('upload_dominance_ratio') or 10)
    dominance_min = int(settings.get('upload_dominance_min_bytes') or 0)
    low_volume = int(settings.get('low_volume_bytes') or 0)
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    for finding in findings:
        matches = [row for row in rows if daily_traffic_row_matches(row, finding)]
        if not matches:
            finding['daily_traffic_context'] = {
                'measured': False,
                'reason': 'no categorical daily traffic rollup matched this exact process/endpoint behavior; absence is not evidence of zero historical transfer',
            }
            continue
        attached += 1
        days = sorted({str(row.get('day') or '') for row in matches if row.get('day')})
        up = sum(int(row.get('bytes_up') or 0) for row in matches)
        down = sum(int(row.get('bytes_down') or 0) for row in matches)
        total = up + down
        service_categories = sorted({str(row.get('service_category') or 'unknown') for row in matches})
        process_categories = sorted({str(row.get('process_category') or 'unknown') for row in matches})
        endpoint_scopes = sorted({str(row.get('endpoint_scope') or 'unknown') for row in matches})
        max_day_total = max((int(row.get('total_bytes') or 0) for row in matches), default=0)
        rollup_keys = sorted({'%s|%s' % (row.get('day'), row.get('category_key')) for row in matches})
        upload_dominant = up >= dominance_min and (down == 0 or (float(up) / max(1, down)) >= dominance_ratio)
        sustained = len(days) >= sustained_days
        high_upload_anomaly = upload_dominant and (sustained or max_day_total >= high_volume)
        low_volume_recurring = sustained and total <= max(1, low_volume) * max(1, len(days))
        benign_service = any(x in ('dns', 'ntp', 'web_tls', 'web_plain', 'mail') for x in service_categories)
        risky_process = any(x in ('script_or_command_tool', 'application_or_unknown') for x in process_categories)
        operational_process = any(x in ('browser', 'system_service', 'updater_or_installer', 'telemetry_or_crash_reporting') for x in process_categories)
        adjustment = 0
        notes = []
        if high_upload_anomaly and risky_process:
            adjustment += 2 if sustained else 1
            notes.append('sustained or high-volume upload-dominant transfer history for a script/unknown process category')
        elif upload_dominant:
            adjustment += 1
            notes.append('upload-dominant historical traffic pattern')
        if low_volume_recurring and benign_service and operational_process and not risky_process:
            adjustment -= 1
            notes.append('recurring low-volume behavior matches an operational/service traffic category')
        old_classification = str(finding.get('classification') or '')
        new_score = max(0, int(finding.get('risk_score') or 0) + adjustment)
        finding['risk_score'] = new_score
        target_ip = endpoint_ip(finding.get('target'))
        public = bool(target_ip and target_ip.is_global)
        changed = None
        if adjustment > 0 and settings.get('escalate_repeated_upload_anomaly', True) and old_classification == 'unknown_review' and new_score >= int((cfg.get('thresholds') or {}).get('suspicious', 4)):
            finding['classification'] = 'suspicious'
            finding['classification_confidence'] = 'low'
            finding['recommended_action'] = str(actions.get('suspicious') or 'review_block_candidate')
            finding['actionable'] = public and finding['recommended_action'] in actionable_actions
            changed = 'elevated_unknown_to_suspicious'; up_count += 1
        elif adjustment < 0 and settings.get('reclassify_recurring_operational', True) and old_classification == 'unknown_review':
            if 'telemetry_or_measurement' in service_categories or 'telemetry_or_crash_reporting' in process_categories:
                finding['classification'] = 'telemetry_likely'
            else:
                finding['classification'] = 'operational_or_benign'
            finding['classification_confidence'] = 'low'
            finding['recommended_action'] = str(actions.get(finding['classification']) or 'report_only')
            finding['actionable'] = public and finding['recommended_action'] in actionable_actions
            changed = 'reclassified_unknown_from_recurring_operational_history'; down_count += 1
        if adjustment:
            finding.setdefault('indicators', []).append('daily_traffic_reassessment:adjustment=%+d,%s' % (adjustment, ';'.join(notes)))
        context = {
            'measured': True, 'history_days': len(days), 'first_day': days[0] if days else None, 'last_day': days[-1] if days else None,
            'bytes_up': up, 'bytes_down': down, 'total_bytes': total,
            'today_bytes_up': sum(int(row.get('bytes_up') or 0) for row in matches if str(row.get('day') or '') == today),
            'today_bytes_down': sum(int(row.get('bytes_down') or 0) for row in matches if str(row.get('day') or '') == today),
            'flow_count': sum(int(row.get('flow_count') or 0) for row in matches),
            'sample_count': sum(int(row.get('sample_count') or 0) for row in matches),
            'detail_rows_truncated': sum(int(row.get('detail_rows_truncated') or 0) for row in matches),
            'rollup_count': len(matches), 'rollup_keys': rollup_keys[:40],
            'service_categories': service_categories, 'process_categories': process_categories, 'endpoint_scopes': endpoint_scopes,
            'max_single_day_total_bytes': max_day_total, 'sustained': sustained, 'upload_dominant': upload_dominant,
            'risk_score_adjustment': adjustment, 'reassessment_notes': notes,
            'classification_before': old_classification, 'classification_after': finding.get('classification'), 'classification_changed': changed,
            'caveat': 'daily rows are categorical rollups of cumulative payload counters attributed to UTC last_seen day; they are historical context, not exact per-day wire totals',
            'suggested_sql': "select day,category_key,process_name,remote_host,remote_port,direction,bytes_up,bytes_down,total_bytes,flow_count,service_category,process_category,json from traffic_daily where remote_host='%s' and protocol='%s' and direction='%s' order by day desc;" % (str(finding.get('target') or '').replace("'", "''"), str(finding.get('protocol') or '').replace("'", "''"), str(finding.get('direction') or '').replace("'", "''")),
        }
        context['today_total_bytes'] = context['today_bytes_up'] + context['today_bytes_down']
        finding['daily_traffic_context'] = context
        if changed:
            finding['reason'] = (finding.get('reason') or '') + (' Daily categorical traffic history changed the review classification from `%s` to `%s`: %s. This is still a review classification, not a malware verdict or automatic enforcement decision.' % (old_classification, finding.get('classification'), '; '.join(notes)))
        elif notes:
            finding['reason'] = (finding.get('reason') or '') + (' Daily categorical traffic history was considered: %s.' % ('; '.join(notes)))
    return {'attached': attached, 'reclassified_up': up_count, 'reclassified_down': down_count, 'enabled': True}


def format_bytes(value):
    if value is None:
        return 'unmeasured'
    try:
        value = int(value)
    except Exception:
        return 'unmeasured'
    units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
    amount = float(value)
    unit = units[0]
    for unit in units:
        if amount < 1024 or unit == units[-1]:
            break
        amount /= 1024.0
    if unit == 'B':
        return f'{value} B'
    return f'{amount:.1f} {unit}'


def build_findings(db, rows, root, cfg):
    findings = []
    for group in group_events(rows):
        cls = classify_group(group, cfg)
        ev = cls['newest']
        reason = rationale(group, cls)
        if cls.get('domain_intel'):
            hit = cls['domain_intel']
            reason += (f" Domain intelligence categorized `{hit.get('matched_hostname')}` as `{hit.get('category')}` from "
                       f"{hit.get('source')} ({hit.get('source_type')}); the original block/allow posture is not inherited, so this is context for review rather than an enforcement decision.")
        context_bits = []
        if cls.get('ip_intel'):
            ipx = cls['ip_intel']
            owner = ipx.get('organization') or 'unknown owner'
            country = ipx.get('country') or 'unknown-country'
            locality = '/'.join(x for x in (ipx.get('region') or '', ipx.get('city') or '') if x)
            if locality:
                country += '/' + locality
            rng = ipx.get('cidr') or ((str(ipx.get('range_start') or '') + '-' + str(ipx.get('range_end') or '')).strip('-') or 'unknown-range')
            asn = (' ASN ' + str(ipx.get('asn'))) if ipx.get('asn') else ''
            context_bits.append(f"network allocation {owner}{asn}, {country}, range {rng}; ownership is attribution evidence, not a trust verdict")
        if (cls.get('process_privilege') or {}).get('state') == 'collected':
            pv = cls['process_privilege']
            role = '/' + str(pv.get('service_role')) if pv.get('service_role') else ''
            context_bits.append(f"process privilege {pv.get('privilege_class')}{role} with access scope {pv.get('access_scope')}")
        if (cls.get('process_activity') or {}).get('supported'):
            context_bits.append(f"window activity {cls['process_activity'].get('state')}; window titles are not collected")
        if context_bits:
            reason += ' Context: ' + '; '.join(context_bits) + '.'
        finding = {
            'finding_key': f"{group['target']}|{group['direction']}|{group['protocol']}|{group.get('port') or 0}|{group['process_key']}",
            'event_ids': group['event_ids'], 'event_count': len(group['event_ids']),
            'first_ts': group['first_ts'], 'last_ts': group['last_ts'],
            'classification': cls['classification'], 'classification_confidence': cls['confidence'],
            'severity': cls['severity'], 'recommended_action': cls['recommended_action'],
            'actionable': cls['actionable'], 'risk_score': cls['risk_score'],
            'target': group['target'], 'target_scope': ev['remote_scope'], 'ptr': ev.get('ptr'),
            'direction': group['direction'], 'protocol': group['protocol'], 'port': group.get('port'),
            'observed_remote_port': ev['remote_port'] or None, 'observed_local_port': ev['local_port'] or None,
            'process': {
                'pid': ev['pid'], 'name': ev['process_name'], 'exe': ev['exe'], 'exe_sha256': ev['exe_sha256'],
                'cmdline': ev['cmdline'], 'parent': ev['parent'],
                'window_activity': (ev.get('process') or {}).get('window_activity'),
                'process_privilege': (ev.get('process') or {}).get('process_privilege'),
            },
            'backend_corroborated': cls['backend_corroborated'],
            'backend': ev['backend'] or None,
            'novelty': ev['novelty'], 'primary_kind': ev['primary_kind'],
            'indicators': cls['indicators'], 'custom_rule': cls.get('custom_rule'), 'domain_intel': cls.get('domain_intel'),
            'ip_intel': cls.get('ip_intel'), 'process_activity': cls.get('process_activity'),
            'process_privilege': cls.get('process_privilege'), 'reason': reason,
            'commands': commands_for(group, cls, root),
            'drilldown': {
                'sqlite_event_ids': group['event_ids'],
                'suggested_sql': f"select id,ts,event,severity,primary_kind,json from events where id in ({','.join(map(str, group['event_ids'][:20]))}) order by id;",
                'evidence_fields': ['process.parent', 'process.cmdline', 'process.exe_sha256', 'backend', 'novelty', 'remote_ip', 'categories', 'backend_events', 'packet_structure_probe', 'traffic_stats.bytes_up', 'traffic_stats.bytes_down', 'traffic_daily.bytes_up', 'traffic_daily.bytes_down'],
            },
        }
        findings.append(finding)
    rank_action = {'review_block_candidate': 0, 'telemetry_policy_candidate': 1, 'do_not_block_management_endpoint': 2, 'investigate_only': 3, 'report_only': 4}
    findings.sort(key=lambda x: (rank_action.get(x['recommended_action'], 9), -SEVERITY_RANK.get(x['severity'], 0), -x['risk_score'], x['last_ts']))
    return findings

def md_escape(value):
    return str(value if value is not None else '').replace('|', chr(92) + '|').replace(chr(10), ' ')


def kernel_module_review(rows):
    events = []
    def rv(row, key):
        try:
            return row[key]
        except Exception:
            return None
    for row in rows:
        name = str(rv(row, 'event') or '')
        if 'kernel_module' not in name:
            continue
        payload = jload(rv(row, 'json') or '{}')
        events.append({'id': rv(row, 'id'), 'ts': rv(row, 'ts'), 'event': name, 'severity': rv(row, 'severity'),
                       'module': payload.get('module'), 'changed_fields': payload.get('changed_fields'),
                       'manual_validation_required': bool(payload.get('manual_validation_required', True))})
    counts = {}
    for ev in events:
        counts[ev['event']] = counts.get(ev['event'], 0) + 1
    return {'event_count': len(events), 'counts': counts, 'events': events[-100:],
            'manual_validation_required': bool(events),
            'note': 'kernel module additions, removals, and metadata changes are evidence for manual validation; no automatic response is taken'}


def mirror_computer_identity(db_path):
    """Return non-secret fleet computer identity associated with an evidence DB.
    API keys in computer-identity.json are deliberately never read into reports."""
    path = Path(db_path).resolve()
    candidates = []
    if path.parent.name == 'logs':
        candidates.append(path.parent.parent / 'baseline' / 'computer-identity.json')
    for parent in [path.parent] + list(path.parents)[:4]:
        candidates.append(parent / 'baseline' / 'computer-identity.json')
    for candidate in candidates:
        try:
            if candidate.exists():
                data = json.loads(candidate.read_text(encoding='utf-8'))
                cid = data.get('computer_id')
                if cid:
                    return {'computer_id': cid, 'identity_path': str(candidate)}
        except Exception:
            continue
    return {'computer_id': None, 'identity_path': None}


def write_reports(findings, outdir, db_path, window_hours, config_path=None, extra_sections=None):
    outdir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    json_path = outdir / f'actionables-{stamp}.json'
    md_path = outdir / f'analysis-{stamp}.md'
    actionables = [x for x in findings if x['actionable']]
    computer_identity = mirror_computer_identity(db_path)
    payload = {
        'generated_ts': nowiso(), 'database': str(db_path), 'window_hours': window_hours,
        'computer_id': computer_identity.get('computer_id'),
        'manual_ai_workflow': True, 'auto_block': False,
        'finding_count': len(findings), 'actionable_count': len(actionables),
        'classification_counts': {}, 'classification_config': str(config_path) if config_path else None,
        'actionables': actionables, 'findings': findings,
    }
    if isinstance(extra_sections, dict):
        payload.update(extra_sections)
    measured_transfers = [x for x in findings if (x.get('transfer_bytes') or {}).get('measured')]
    unique_flows = {}
    for finding in measured_transfers:
        for flow in (finding.get('transfer_bytes') or {}).get('flows') or []:
            key = flow.get('flow_key')
            if not key:
                continue
            previous = unique_flows.get(key)
            if previous is None or int(flow.get('bytes_up') or 0) + int(flow.get('bytes_down') or 0) > int(previous.get('bytes_up') or 0) + int(previous.get('bytes_down') or 0):
                unique_flows[key] = flow
    payload['traffic_summary'] = {
        'measured_finding_count': len(measured_transfers),
        'unmeasured_finding_count': len(findings) - len(measured_transfers),
        'unique_flow_count': len(unique_flows),
        'bytes_up': sum(int(x.get('bytes_up') or 0) for x in unique_flows.values()),
        'bytes_down': sum(int(x.get('bytes_down') or 0) for x in unique_flows.values()),
        'window_aligned': False,
        'caveat': 'byte totals are deduplicated by flow key where possible, but remain cumulative payload counters since the platform measurement point, not packet/header totals or strict window totals',
    }
    payload['traffic_summary']['total_bytes'] = payload['traffic_summary']['bytes_up'] + payload['traffic_summary']['bytes_down']
    daily_contexts = [x.get('daily_traffic_context') or {} for x in findings]
    measured_daily = [x for x in daily_contexts if x.get('measured')]
    unique_rollups = {}
    for ctx in measured_daily:
        for key in ctx.get('rollup_keys') or []:
            unique_rollups[key] = True
    payload['traffic_summary']['daily_rollup'] = {
        'measured_finding_count': len(measured_daily),
        'unmeasured_finding_count': len(findings) - len(measured_daily),
        'unique_rollup_count': len(unique_rollups),
        'bytes_up': sum(int(x.get('bytes_up') or 0) for x in measured_daily),
        'bytes_down': sum(int(x.get('bytes_down') or 0) for x in measured_daily),
        'classification_changed_count': sum(1 for x in measured_daily if x.get('classification_changed')),
        'caveat': 'matched daily totals can overlap across findings and are historical categorical context, not exact per-day wire totals',
    }
    payload['traffic_summary']['daily_rollup']['total_bytes'] = payload['traffic_summary']['daily_rollup']['bytes_up'] + payload['traffic_summary']['daily_rollup']['bytes_down']
    for x in findings:
        payload['classification_counts'][x['classification']] = payload['classification_counts'].get(x['classification'], 0) + 1
    json_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding='utf-8')

    lines = [
        '# SentinelDiff manual/AI analysis report', '',
        f'- generated: `{payload["generated_ts"]}`',
        f'- database: `{db_path}`',
        f'- computer_id: `{payload.get("computer_id")}`',
        f'- window hours: `{window_hours}`',
        f'- findings: `{len(findings)}`',
        f'- actionable review candidates: `{len(actionables)}`',
        '- enforcement: **manual only; no firewall action was applied**', '',
        '## Classification counts', ''
    ]
    for k, v in sorted(payload['classification_counts'].items()):
        lines.append(f'- `{k}`: {v}')
    lines += ['', '## Actionable candidates', '',
              '| classification | severity | target | direction | port | process | up | down | reason |',
              '|---|---|---|---|---:|---|---:|---:|---|']
    for x in actionables[:80]:
        transfer = x.get('transfer_bytes') or {}
        lines.append('| ' + ' | '.join([
            md_escape(x['classification']), md_escape(x['severity']), md_escape(x['target']), md_escape(x['direction']),
            md_escape(x['port'] or ''), md_escape(x['process']['name']),
            md_escape(format_bytes(transfer.get('bytes_up')) if transfer.get('measured') else 'unmeasured'),
            md_escape(format_bytes(transfer.get('bytes_down')) if transfer.get('measured') else 'unmeasured'),
            md_escape(x['reason'][:420])
        ]) + ' |')
    if not actionables:
        lines.append('| none | | | | | | No actionable candidates in this window. |')
    lines += ['', '## Drill-down workflow', '',
              '1. Open the JSON copy of this report and select a finding.',
              '2. Run the finding `commands.investigate` command after replacing `{db}` with the SQLite path, or use `investigate.py --event <id>`.',
              '3. Inspect parent lineage, command line, hash/signer, backend corroboration, category first-seen history, and surrounding timeline.',
              '4. For high-risk candidates, inspect `process_walk` or run `commands.process_walk`; review root-cause hypotheses and startup-trigger entries before deciding whether network blocking is sufficient.',
              '5. Only if the evidence supports it, run the `commands.block_dry_run` command, review the exact firewall operation, then repeat it manually with `--apply --confirm-policy`.',
              '6. If persistence cleaning is justified, run `commands.process_clean_dry_run` with explicit entry IDs; apply only with `--apply --confirm-policy` after preserving rollback material.',
              '7. Record the decision and keep the rollback command from `commands.unblock_after_review` plus the process-walk JSON report.', '',
              '## Compact finding index', '',
              '| id/class | target | process | action | confidence | up/down |',
              '|---|---|---|---|---|---|']
    for x in findings[:160]:
        transfer = x.get('transfer_bytes') or {}
        byte_text = (format_bytes(transfer.get('bytes_up')) + ' / ' + format_bytes(transfer.get('bytes_down'))) if transfer.get('measured') else 'unmeasured'
        lines.append('| ' + ' | '.join([
            md_escape(f"{x['event_ids'][-1]} / {x['classification']}"), md_escape(x['target']),
            md_escape(x['process']['name']), md_escape(x['recommended_action']), md_escape(x['classification_confidence']),
            md_escape(byte_text)
        ]) + ' |')
    md_path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    (outdir / 'latest-actionables.json').write_text(json_path.read_text(encoding='utf-8'), encoding='utf-8')
    (outdir / 'latest-analysis.md').write_text(md_path.read_text(encoding='utf-8'), encoding='utf-8')
    return json_path, md_path, payload


def store_run(db, payload):
    ensure_schema(db)
    with db:
        cur = db.execute('INSERT INTO analysis_runs(ts,db_path,window_hours,finding_count,actionable_count,json) VALUES(?,?,?,?,?,?)',
                         (payload['generated_ts'], payload['database'], payload['window_hours'], payload['finding_count'], payload['actionable_count'], json.dumps(payload['classification_counts'], sort_keys=True)))
        run_id = cur.lastrowid
        for x in payload['findings']:
            transfer = x.get('transfer_bytes') or {}
            db.execute('''INSERT INTO analysis_findings
                (run_id,ts,classification,severity,confidence,recommended_action,target,direction,protocol,port,process_name,exe,reason,json,bytes_up,bytes_down,total_bytes,traffic_measured)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (run_id, x['last_ts'], x['classification'], x['severity'], x['classification_confidence'], x['recommended_action'],
                 x['target'], x['direction'], x['protocol'], x['port'], x['process']['name'], x['process']['exe'], x['reason'], jdump(x),
                 transfer.get('bytes_up'), transfer.get('bytes_down'), transfer.get('total_bytes'), 1 if transfer.get('measured') else 0))
    return run_id

def ranked_public_ip_targets(rows):
    ranked = {}
    for row in rows:
        try:
            ev = extract_event(row)
        except Exception:
            continue
        target = ev.get('remote_host')
        ipobj = endpoint_ip(target)
        if not ipobj or not ipobj.is_global:
            continue
        sev = SEVERITY_RANK.get(str(ev.get('severity') or 'info'), 1)
        weight = 1 + sev + min(5, int(ev.get('novelty_score') or 0) // 5)
        if ev.get('event') in ('unattributed_remote_activity', 'self_integrity_changed'):
            weight += 3
        item = ranked.setdefault(target, {'target': target, 'rank': 0, 'events': 0})
        item['rank'] += weight
        item['events'] += 1
    return [x['target'] for x in sorted(ranked.values(), key=lambda x: (-x['rank'], -x['events'], x['target']))]


def main():
    ap = argparse.ArgumentParser(description='Manual/AI SentinelDiff routine analyzer')
    ap.add_argument('--db', default=str(Path(__file__).resolve().parent / 'logs' / 'sentineldiff.sqlite'))
    ap.add_argument('--hours', type=float, default=24.0, help='recent evidence window')
    ap.add_argument('--limit', type=int, default=5000, help='maximum raw events scanned')
    ap.add_argument('--out-dir', default=None, help='report output directory; default <db parent>/analysis')
    ap.add_argument('--include-trace', action='store_true', help='include trace socket-instance context rows; grouping keeps output compact')
    ap.add_argument('--no-store', action='store_true', help='do not insert analysis run/findings back into SQLite')
    ap.add_argument('--print-json', action='store_true', help='print full JSON payload to stdout')
    ap.add_argument('--classification-config', default=str(Path(__file__).resolve().parent / 'classification-config.json'),
                    help='runtime classification JSON; loaded on every analysis run')
    ap.add_argument('--analysis-db', default=None,
                    help='separate writable analysis-results SQLite database; default <out-dir>/sentineldiff-analysis.sqlite')
    ap.add_argument('--no-walk-processes', action='store_true', help='disable automatic read-only process walking for suspicious classifications')
    ap.add_argument('--walk-limit', type=int, default=None, help='override maximum process walks per run')
    ap.add_argument('--refresh-domain-cache', action='store_true', help='refresh configured remote domain-category lists before analysis')
    ap.add_argument('--no-domain-cache', action='store_true', help='disable dynamic and curated domain categorization for this run')
    ap.add_argument('--no-rotated-log-ingest', action='store_true', help='do not decompress rotated events-*.jsonl.gz archives as supplemental evidence')
    ap.add_argument('--no-ip-intel', action='store_true', help='disable GeoLite/RDAP IP allocation enrichment')
    ap.add_argument('--refresh-ip-cache', action='store_true', help='ignore cached RDAP allocation age and refresh selected allocations')
    ap.add_argument('--ip-rdap-limit', type=int, default=None, help='override maximum live RDAP lookups per run')
    ap.add_argument('--rotated-log-limit', type=int, default=100000, help='maximum supplemental rotated-log rows ingested')
    ap.add_argument('--no-analysis-cleanup', action='store_true', help='do not aggregate/compact/prune the analysis-results database after storing this run')
    ap.add_argument('--cleanup-analysis-db', action='store_true', help='run analysis-results aggregation/compaction/pruning and exit')
    ap.add_argument('--no-wu-diag', action='store_true', help='disable the windows update diagnostic follow-through (windows only)')
    ap.add_argument('--no-online-kb', action='store_true', help='skip live KB article validation in the windows update diagnostic')
    ap.add_argument('--no-p2p-enforce', action='store_true', help='do not enforce delivery-optimization P2P default-off in the windows update diagnostic')
    ap.add_argument('--no-slow-sqlite-log', action='store_true', help='disable slow SQLite query timing logs for this analysis run')
    ap.add_argument('--slow-sqlite-ms', type=float, default=250.0, help='slow SQLite query logging threshold in milliseconds')
    args = ap.parse_args()
    global ROUTINE_SLOW_SQLITE_ENABLED, ROUTINE_SLOW_SQLITE_THRESHOLD_MS
    ROUTINE_SLOW_SQLITE_ENABLED = not args.no_slow_sqlite_log
    ROUTINE_SLOW_SQLITE_THRESHOLD_MS = max(0.0, float(args.slow_sqlite_ms))

    if args.cleanup_analysis_db:
        outdir0 = Path(args.out_dir) if args.out_dir else Path(args.db).parent / 'analysis'
        analysis_path0 = Path(args.analysis_db) if args.analysis_db else outdir0 / 'sentineldiff-analysis.sqlite'
        if not analysis_path0.exists():
            print(json.dumps({'enabled': False, 'error': 'analysis database not found', 'analysis_db': str(analysis_path0)}, indent=2))
            return 2
        cfg0 = load_classification_config(args.classification_config)
        adb = connect(str(analysis_path0))
        ensure_schema(adb)
        with adb:
            cleanup0 = analysis_retention.cleanup_analysis_db(adb, cfg0, force=True) if analysis_retention else {'enabled': False, 'error': 'analysis_retention module unavailable'}
        adb.close()
        print(json.dumps({'analysis_db': str(analysis_path0), 'cleanup': cleanup0}, indent=2, sort_keys=True))
        return 0

    db_path = Path(args.db)
    if not db_path.exists():
        print(f'error: database not found: {db_path}', file=sys.stderr)
        return 2
    root = Path(__file__).resolve().parent
    outdir = Path(args.out_dir) if args.out_dir else db_path.parent / 'analysis'
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=args.hours)
    cutoff_s = cutoff.isoformat(timespec='milliseconds')
    # Evidence SQLite is opened read-only in practice. Analysis output is stored
    # in a separate writable database so annotations never mutate the evidence
    # of record and unprivileged users can still build a diveable work product.
    db = connect(str(db_path))
    cfg = load_classification_config(args.classification_config)
    if args.no_domain_cache:
        cfg['domain_categorization']['enabled'] = False
    if args.no_ip_intel:
        cfg.setdefault('ip_intelligence', {})['enabled'] = False
    if args.ip_rdap_limit is not None:
        cfg.setdefault('ip_intelligence', {})['max_rdap_lookups'] = args.ip_rdap_limit
    domain_cache_stats = prepare_domain_cache(cfg, db_path, force=args.refresh_domain_cache)
    store = not args.no_store
    if args.include_trace:
        rows = list(db.execute('select * from events where ts>=? order by id desc limit ?', (cutoff_s, args.limit)))
    else:
        rows = list(db.execute("select * from events where ts>=? and severity<>'trace' order by id desc limit ?", (cutoff_s, args.limit)))
    sqlite_event_count = len(rows)
    rotated_log_stats = {'enabled': False, 'reason': 'disabled by command line'}
    rotated_rows = []
    if not args.no_rotated_log_ingest:
        existing_hashes = {event_payload_hash(row['json']) for row in rows}
        rotated_rows, rotated_log_stats = load_rotated_log_rows(db_path.parent, cutoff_s, include_trace=args.include_trace,
                                                                 existing_hashes=existing_hashes, limit=args.rotated_log_limit)
        rows.extend(rotated_rows)
    ip_intel_rows = {}
    ip_intel_stats = {'enabled': False, 'reason': 'module unavailable or disabled'}
    if ip_intel and (cfg.get('ip_intelligence') or {}).get('enabled', True):
        ip_targets = ranked_public_ip_targets(rows)
        ip_intel_rows, ip_intel_stats = ip_intel.prepare_ip_intelligence(cfg, db_path, ip_targets, force=args.refresh_ip_cache)
        cfg['_ip_intel'] = ip_intel_rows
    findings = build_findings(db, rows, root, cfg)
    for finding in findings:
        for key, value in (finding.get('commands') or {}).items():
            if isinstance(value, list):
                finding['commands'][key] = substitute_db(value, db_path)
    packet_probes = load_packet_probes(db, cutoff_s)
    packet_probe_attached = attach_packet_probe_evidence(findings, packet_probes)
    transfer_rows = load_transfer_stats(db, cutoff_s)
    transfer_attached = attach_transfer_bytes(findings, transfer_rows)
    transfer_process_stats = enrich_transfer_process_context(findings, transfer_rows, cfg)
    late_domain_hits = sum(1 for finding in findings if apply_late_domain_intel(cfg, finding))
    daily_settings = daily_reassess_settings(cfg)
    daily_rows, daily_meta = load_daily_traffic(db, daily_settings.get('history_days', 30))
    daily_stats = apply_daily_traffic_context(findings, daily_rows, cfg)
    retention_aggregation = load_retention_aggregation(db, days=30)
    walk_summary = enrich_with_process_walks(findings, root, outdir, db_path, cfg, args)
    policy_downgraded = apply_policy_confirmation(findings, cfg)
    kernel_review = kernel_module_review(rows)
    # Platform-specific supply-chain diagnostics: the same conceptual model
    # (root-of-trust invariants, traffic alignment, ledger analysis, deviation
    # reporting) instantiated per platform — wu_diag on Windows, pkg_diag on
    # Linux — and executed after the service-attributed traffic categorization
    # above so BITS/DoSvc and apt-method evidence is already in the database.
    wu_diag_report = {'enabled': False, 'reason': 'module unavailable or platform unsupported'}
    if not args.no_wu_diag:
        try:
            if platform.system().lower() == 'windows' and wu_diag:
                wu_diag_report = wu_diag.run_wu_diagnostics(
                    str(db_path), str(outdir / 'wu-diag-state.sqlite'), hours=max(args.hours, 72.0),
                    online_kb=not args.no_online_kb, p2p_enforce=not args.no_p2p_enforce)
            elif platform.system().lower() == 'linux' and pkg_diag:
                wu_diag_report = pkg_diag.run_pkg_diagnostics(
                    str(db_path), str(outdir / 'pkg-diag-state.sqlite'), hours=max(args.hours, 72.0))
                wu_diag_report['diag_family'] = 'linux_package_manager'
            else:
                wu_diag_report = {'enabled': False, 'reason': 'module unavailable for this platform'}
        except Exception as exc:
            wu_diag_report = {'enabled': False, 'error': f'{type(exc).__name__}: {exc}'}
    json_path, md_path, payload = write_reports(findings, outdir, db_path, args.hours, args.classification_config,
                                                {'kernel_module_review': kernel_review, 'retention_aggregation': retention_aggregation,
                                                 'windows_update_diag': wu_diag_report})
    run_id = None
    analysis_db_path = None
    analysis_cleanup = {'enabled': False, 'reason': 'analysis storage disabled'}
    if store:
        analysis_db_path = Path(args.analysis_db) if args.analysis_db else outdir / 'sentineldiff-analysis.sqlite'
        analysis_db_path.parent.mkdir(parents=True, exist_ok=True)
        analysis_db = connect(str(analysis_db_path))
        ensure_schema(analysis_db)
        run_id = store_run(analysis_db, payload)
        if not args.no_analysis_cleanup and analysis_retention:
            with analysis_db:
                analysis_cleanup = analysis_retention.cleanup_analysis_db(analysis_db, cfg)
        analysis_db.close()
    summary = {
        'database': str(db_path), 'computer_id': payload.get('computer_id'), 'window_hours': args.hours, 'raw_events_scanned': len(rows),
        'sqlite_events_scanned': sqlite_event_count, 'rotated_log_rows_ingested': len(rotated_rows), 'rotated_log_validation': rotated_log_stats,
        'finding_count': len(findings), 'actionable_count': payload['actionable_count'],
        'classification_counts': payload['classification_counts'], 'run_id': run_id,
        'json_report': str(json_path), 'markdown_report': str(md_path),
        'latest_json': str(outdir / 'latest-actionables.json'), 'latest_markdown': str(outdir / 'latest-analysis.md'),
        'manual_only': True, 'firewall_applied': False, 'sqlite_analysis_stored': bool(run_id),
        'classification_config': args.classification_config, 'analysis_db': str(analysis_db_path) if analysis_db_path else None,
        'process_walk': walk_summary, 'policy_downgraded_count': policy_downgraded,
        'packet_probes_scanned': len(packet_probes), 'packet_probe_attached': packet_probe_attached, 'late_domain_hits': late_domain_hits,
        'traffic_rows_scanned': len(transfer_rows), 'traffic_attached': transfer_attached, 'traffic_process_context': transfer_process_stats,
        'traffic_daily_rows_scanned': len(daily_rows), 'traffic_daily_meta': daily_meta, 'traffic_daily_reassessment': daily_stats,
        'retention_aggregation': retention_aggregation.get('summary'), 'retention_aggregation_enabled': retention_aggregation.get('enabled'),
        'analysis_cleanup': analysis_cleanup,
        'domain_cache': {'enabled': domain_cache_stats.get('enabled'), 'db': domain_cache_stats.get('db'), 'sources': len(domain_cache_stats.get('sources') or []), 'entries': sum(int(x.get('entries') or 0) for x in (domain_cache_stats.get('sources') or [])), 'errors': domain_cache_stats.get('errors') or []},
        'ip_intelligence': ip_intel_stats, 'kernel_module_review': {k: kernel_review.get(k) for k in ('event_count','counts','manual_validation_required')},
        'wu_diag': {k: wu_diag_report.get(k) for k in ('supported', 'deviation_count', 'p2p_enforced', 'enabled', 'reason', 'error') if k in wu_diag_report},
    }
    try:
        if cfg.get('_domain_cache_db'):
            cfg['_domain_cache_db'].close()
    except Exception:
        pass
    if args.print_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
