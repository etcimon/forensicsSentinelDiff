#!/usr/bin/env python3
"""Dovecot/Postfix/SpamAssassin journal-to-Maildir reconciliation monitor."""
import datetime as dt
import email
import email.policy
import email.utils
import json
import os
import platform
try:
    import pwd
except ImportError:
    pwd = None
import re
import shutil
import subprocess
import time
from pathlib import Path

UTC = dt.timezone.utc
VERSION = '0.1.1'
QID_RE = re.compile(r'^([0-9A-Z]{6,24}):\s*(.*)$')
STORE_RE = re.compile(r'(?:lmtp|lda)\((?P<user>[^)]+)\)(?:<(?P<pid>\d+)>)?(?:<(?P<session>[^>]*)>)?:.*?msgid=(?P<msgid>\S+).*?stored mail into mailbox [\'\"](?P<mailbox>[^\'\"]+)', re.I)
SPAM_PROCESS_RE = re.compile(r'spamd:\s+processing message\s+(?P<msgid><[^>]+>|\S+)', re.I)
SPAM_RESULT_RE = re.compile(r'spamd:\s+result:\s+(?P<spam>Y|\.)\s+(?P<score>-?\d+)\s+-\s+(?P<rules>\S+).*?mid=(?P<msgid><[^>]+>|[^,\s]+)', re.I)
TO_RE = re.compile(r'to=<(?P<to>[^>]+)>')
ORIG_TO_RE = re.compile(r'orig_to=<(?P<to>[^>]+)>')


def utcnow():
    return dt.datetime.now(UTC).isoformat(timespec='milliseconds')


def load_json(path, default):
    try:
        row = json.load(open(path, encoding='utf-8'))
        return row if isinstance(row, type(default)) else default
    except Exception:
        return default


def save_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + '.tmp')
    tmp.write_text(json.dumps(obj, indent=2, sort_keys=True), encoding='utf-8')
    os.replace(tmp, path)


def norm_msgid(value):
    value = str(value or '').strip().strip(';,')
    angled = re.search(r'<([^<>]+)>', value)
    if angled:
        value = angled.group(1)
    elif value.startswith('<') and value.endswith('>'):
        value = value[1:-1]
    value = value.rstrip(':;,')
    return re.sub(r'\s+', '', value).lower()


def display_msgid(value):
    value = norm_msgid(value)
    return '<' + value + '>' if value else ''


def parse_date_header(value):
    try:
        row = email.utils.parsedate_to_datetime(str(value or '').strip())
        if row is None:
            return None
        if row.tzinfo is None:
            row = row.replace(tzinfo=UTC)
        return row.astimezone(UTC).timestamp()
    except Exception:
        return None


def header_block(path, limit=65536):
    data = b''
    try:
        with open(path, 'rb') as f:
            while len(data) < limit:
                chunk = f.read(min(8192, limit - len(data)))
                if not chunk:
                    break
                data += chunk
                if b'\n\n' in data or b'\r\n\r\n' in data:
                    break
    except Exception:
        return {}
    for marker in (b'\r\n\r\n', b'\n\n'):
        pos = data.find(marker)
        if pos >= 0:
            data = data[:pos]
            break
    try:
        msg = email.message_from_bytes(data, policy=email.policy.default)
        return {str(k).lower(): str(v) for k, v in msg.items()}
    except Exception:
        return {}


def maildir_folder_path(maildir, mailbox):
    maildir = Path(maildir)
    mailbox = str(mailbox or 'INBOX').strip() or 'INBOX'
    return maildir if mailbox.upper() == 'INBOX' else maildir / ('.' + mailbox.replace('/', '.'))


def run_capture(cmd, timeout=8):
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except Exception as e:
        return 127, '', str(e)


def systemctl_active(unit):
    if not shutil.which('systemctl'):
        return False
    rc, out, _err = run_capture(['systemctl', 'is-active', unit], timeout=3)
    return rc == 0 and out.strip() == 'active'


def parse_doveconf(text):
    out = {'keys': {}, 'userdb_driver': '', 'junk_mailbox': ''}
    for line in text.splitlines():
        m = re.match(r'^([A-Za-z0-9_]+)\s*=\s*(.*)$', line.strip())
        if m:
            out['keys'][m.group(1)] = m.group(2).strip()
    um = re.search(r'userdb\s*\{(?P<body>.*?)\n\}', text, re.S)
    if um:
        dm = re.search(r'driver\s*=\s*(\S+)', um.group('body'))
        out['userdb_driver'] = dm.group(1) if dm else ''
    for bm in re.finditer(r'mailbox\s+(?P<name>"[^"]+"|\S+)\s*\{(?P<body>.*?)\n\s*\}', text, re.S):
        name = bm.group('name').strip('"')
        if '\\Junk' in bm.group('body') or name.lower() in ('junk', 'spam'):
            out['junk_mailbox'] = name
            break
    return out


def valid_maildir(path):
    path = Path(path)
    return all((path / sub).is_dir() for sub in ('new', 'cur', 'tmp'))


def passwd_maildirs():
    rows = {}
    try:
        if pwd is None:
            return rows
        for user in pwd.getpwall():
            path = Path(user.pw_dir) / 'Maildir'
            if valid_maildir(path):
                rows[user.pw_name] = {'user': user.pw_name, 'maildir': str(path), 'kind': 'passwd'}
    except Exception:
        pass
    return rows


def virtual_maildirs(root='/var/vmail'):
    rows = {}
    try:
        for domain in Path(root).iterdir():
            if not domain.is_dir():
                continue
            for userdir in domain.iterdir():
                path = userdir / 'Maildir'
                if valid_maildir(path):
                    rows[(domain.name.lower(), userdir.name.lower())] = {'user': userdir.name, 'maildir': str(path), 'kind': 'virtual', 'domain': domain.name.lower()}
    except Exception:
        pass
    return rows


def postconf_value(name):
    if not shutil.which('postconf'):
        return ''
    rc, out, _err = run_capture(['postconf', '-h', name], timeout=4)
    return out.strip() if rc == 0 else ''


def postmap_lookup(table, address):
    if not table or not shutil.which('postmap'):
        return ''
    table = table.split(',', 1)[0].strip()
    if table.startswith('hash:'):
        path = table[5:]
        if not (Path(path).exists() or Path(path + '.db').exists()):
            return ''
    rc, out, _err = run_capture(['postmap', '-q', address, table], timeout=4)
    return out.strip() if rc == 0 else ''


def extract_journal_json_lines(text):
    for line in text.splitlines():
        try:
            row = json.loads(line)
        except Exception:
            continue
        if not row.get('MESSAGE'):
            continue
        try:
            ts = int(row.get('__REALTIME_TIMESTAMP') or 0) / 1000000.0
        except Exception:
            ts = 0.0
        yield {'ts': ts, 'message': str(row['MESSAGE']), 'unit': row.get('_SYSTEMD_UNIT') or '', 'identifier': row.get('SYSLOG_IDENTIFIER') or row.get('_COMM') or ''}


def journal_entries(units, since_ts, timeout=10):
    since = dt.datetime.fromtimestamp(max(0, since_ts), UTC).strftime('%Y-%m-%d %H:%M:%S')
    cmd = ['journalctl', '--no-pager', '-q', '-o', 'json', '--since', since]
    for unit in units:
        cmd.extend(['-u', unit])
    rc, out, err = run_capture(cmd, timeout=timeout)
    if rc not in (0, 1):
        raise RuntimeError((err or out or 'journalctl failed').strip()[:500])
    return list(extract_journal_json_lines(out))


def discovery_recipients(days=7, max_lines=5000):
    since = (dt.datetime.now(UTC) - dt.timedelta(days=days)).strftime('%Y-%m-%d %H:%M:%S')
    cmd = ['journalctl', '--no-pager', '-q', '-o', 'json', '--since', since, '-n', str(max_lines), '-u', 'postfix']
    rc, out, _err = run_capture(cmd, timeout=12)
    counts = {}
    if rc not in (0, 1):
        return counts
    for row in extract_journal_json_lines(out):
        msg = row['message']
        if 'status=sent' not in msg and 'transport=lmtp' not in msg:
            continue
        found = []
        for regex in (TO_RE, ORIG_TO_RE):
            m = regex.search(msg)
            if m:
                addr = m.group('to').strip().lower()
                if '@' in addr and addr not in found:
                    found.append(addr)
        for addr in found:
            counts[addr] = counts.get(addr, 0) + 1
    return counts


def virtual_file_addresses(table):
    table = str(table or '').split(',', 1)[0].strip()
    if table.startswith('hash:'):
        table = table[5:]
    if not table or table.startswith(('regexp:', 'pcre:', 'ldap:', 'mysql:', 'pgsql:', 'sqlite:')):
        return []
    path = Path(table)
    if not path.exists() or not path.is_file():
        return []
    out = []
    try:
        for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                continue
            key = stripped.split()[0].lower()
            if '@' in key and key not in out:
                out.append(key)
    except Exception:
        pass
    return out


def resolve_recipient(address, passwd_rows, virtual_rows, virtual_table):
    address = str(address or '').strip().lower()
    if '@' not in address:
        return None, 'not-an-email-address'
    local, domain = address.split('@', 1)
    targets, seen, current = [], set(), address
    for _ in range(4):
        if current in seen:
            break
        seen.add(current)
        mapped = postmap_lookup(virtual_table, current)
        if not mapped:
            break
        first = re.split(r'[,\s]+', mapped.strip())[0].strip().lower()
        if not first or first == current:
            break
        targets.append(first)
        current = first
        if '@' not in first:
            break
    candidates = []
    for target in reversed(targets):
        if '@' in target:
            tlocal, tdomain = target.split('@', 1)
            candidates.append((tdomain, tlocal, 'postfix-virtual-address'))
        else:
            candidates.append(('', target, 'postfix-virtual-user'))
    candidates.append((domain, local, 'recipient-localpart'))
    for tdomain, user, how in candidates:
        if user in passwd_rows:
            return dict(passwd_rows[user], resolved_by=how), how
        row = virtual_rows.get((tdomain or domain, user))
        if row:
            return dict(row, resolved_by=how), how
    return None, 'no-local-maildir-mapping'


def detect_spamassassin_unit():
    for unit in ('spamassassin.service', 'spamassassin', 'spamd.service', 'spamd'):
        if systemctl_active(unit):
            return unit
    return ''


def discover_config(root, journal_days=7):
    doveconf = {'keys': {}, 'userdb_driver': '', 'junk_mailbox': ''}
    errors = []
    if shutil.which('doveconf'):
        rc, out, err = run_capture(['doveconf', '-n'], timeout=8)
        if rc == 0:
            doveconf = parse_doveconf(out)
        else:
            errors.append('doveconf failed: ' + (err or out).strip()[:200])
    passwd_rows, virtual_rows = passwd_maildirs(), virtual_maildirs()
    virtual_maps = postconf_value('virtual_alias_maps')
    virtual_table = virtual_maps.split(',', 1)[0].strip() if virtual_maps else ''
    mydestination = postconf_value('mydestination')
    recipient_counts = discovery_recipients(journal_days)
    for alias in virtual_file_addresses(virtual_table):
        recipient_counts.setdefault(alias, 0)
    grouped, unresolved = {}, {}
    for address, count in sorted(recipient_counts.items(), key=lambda x: (-x[1], x[0])):
        row, how = resolve_recipient(address, passwd_rows, virtual_rows, virtual_table)
        if not row:
            unresolved[address] = {'count': count, 'reason': how}
            continue
        key = (row['user'], row['maildir'])
        item = grouped.setdefault(key, {'user': row['user'], 'maildir': row['maildir'], 'kind': row.get('kind'), 'addresses': {}})
        item['addresses'][address] = item['addresses'].get(address, 0) + count
    if not grouped:
        domains = [x.strip() for x in re.split(r'[\s,]+', mydestination) if x.strip() and not x.startswith('$') and 'localhost' not in x]
        domain = domains[0] if domains else ''
        for row in list(passwd_rows.values()) + list(virtual_rows.values()):
            if domain:
                grouped[(row['user'], row['maildir'])] = {'user': row['user'], 'maildir': row['maildir'], 'kind': row.get('kind'), 'addresses': {row['user'] + '@' + domain: 0}}
    accounts = []
    configured_junk = doveconf.get('junk_mailbox') or 'Junk'
    for (_user, _maildir), row in sorted(grouped.items(), key=lambda x: x[0][0]):
        addresses = sorted(row['addresses'], key=lambda a: (-row['addresses'][a], a))
        if not addresses:
            continue
        maildir = Path(row['maildir'])
        junk_name = configured_junk
        spam_path = maildir_folder_path(maildir, junk_name)
        if not spam_path.exists():
            for alternate in ('Junk', 'Spam', 'INBOX.Junk', 'INBOX.Spam'):
                alt = maildir_folder_path(maildir, alternate)
                if alt.exists():
                    junk_name, spam_path = alternate, alt
                    break
        accounts.append({'email': addresses[0], 'recipient_addresses': addresses, 'user': row['user'], 'maildir': str(maildir),
                         'inbox_mailbox': 'INBOX', 'inbox_path': str(maildir), 'spam_mailbox': junk_name,
                         'spam_path': str(spam_path), 'spam_path_detected': spam_path.exists(), 'enabled': True,
                         'auto_discovered': True, 'discovery_method': row.get('kind') or 'unknown'})
    spam_unit = detect_spamassassin_unit()
    return {'schema': 1, 'enabled': True, 'created_ts': utcnow(), 'created_by': 'sentineldiff-dovecot-monitor-autodiscovery',
            'journal_units': ['dovecot', 'postfix', 'opendkim', 'spamassassin', 'spamd'],
            'poll_interval_seconds': 60, 'initial_lookback_seconds': 180, 'journal_overlap_seconds': 180,
            'verification_delay_seconds': 20, 'spam_pipeline_delay_seconds': 60, 'problem_confirm_seconds': 120,
            'pending_ttl_seconds': 3600, 'candidate_window_seconds': 600, 'date_header_tolerance_seconds': 300,
            'require_date_header_match': True, 'max_candidate_files': 100, 'header_read_bytes': 65536,
            'log_successful_matches': False, 'accounts': accounts,
            'spamassassin': {'enabled': bool(spam_unit), 'service_detected': bool(spam_unit), 'active_unit': spam_unit,
                             'journal_detection': 'spamd processing/result lines are correlated by Message-ID; postfix/pipe relay=spamassassin handoffs start delivery expectations',
                             'default_spam_mailbox': configured_junk},
            'discovery': {'dovecot': {'mail_location': doveconf.get('keys', {}).get('mail_location'), 'mail_home': doveconf.get('keys', {}).get('mail_home'),
                                      'auth_username_format': doveconf.get('keys', {}).get('auth_username_format'), 'userdb_driver': doveconf.get('userdb_driver'),
                                      'junk_mailbox': doveconf.get('junk_mailbox') or configured_junk},
                          'postfix': {'mydestination': mydestination, 'virtual_alias_maps': virtual_maps},
                          'recipient_counts': recipient_counts, 'unresolved_recipients': unresolved, 'errors': errors}}


class DovecotMonitor:
    def __init__(self, root, emit_event=None, debug=False, config_path=None, state_path=None):
        self.root = Path(root)
        self.config_path = Path(config_path) if config_path else self.root / 'dovecot-monitor.json'
        self.state_path = Path(state_path) if state_path else self.root / 'baseline' / 'dovecot-monitor-state.json'
        self.emit_event = emit_event or (lambda obj: None)
        self.debug = debug
        self.last_run = 0.0
        self.last_active = None

    def event(self, obj):
        obj.setdefault('tool', 'sentineldiff-dovecot-monitor')
        obj.setdefault('monitor_version', VERSION)
        self.emit_event(obj)

    def service_active(self):
        return systemctl_active('dovecot.service') or systemctl_active('dovecot')

    def ensure_config(self):
        if self.config_path.exists():
            return load_json(self.config_path, {}), False
        cfg = discover_config(self.root)
        try:
            save_json(self.config_path, cfg)
        except Exception as e:
            self.event({'event': 'dovecot_monitor_config_error', 'severity': 'warning', 'error': str(e), 'path': str(self.config_path)})
            return cfg, False
        self.event({'event': 'dovecot_monitor_config_created', 'severity': 'notice', 'path': str(self.config_path),
                    'accounts': len(cfg.get('accounts') or []), 'spamassassin_detected': bool((cfg.get('spamassassin') or {}).get('service_detected')),
                    'meaning': 'configuration was auto-populated from doveconf, postfix maps, passwd/virtual Maildirs, and recent journal recipients'})
        return cfg, True

    def account_indexes(self, cfg):
        by_email, by_user = {}, {}
        for acct in cfg.get('accounts') or []:
            if not isinstance(acct, dict) or not acct.get('enabled', True):
                continue
            addresses = {str(acct.get('email') or '').lower()}
            addresses.update(str(x).lower() for x in acct.get('recipient_addresses') or [])
            for addr in addresses:
                if addr:
                    by_email[addr] = acct
            user = str(acct.get('user') or '').lower()
            if user and user not in by_user:
                by_user[user] = acct
        return by_email, by_user

    def account_for(self, by_email, by_user, recipient='', user=''):
        recipient, user = str(recipient or '').lower(), str(user or '').lower()
        if recipient in by_email:
            return by_email[recipient]
        if recipient and '@' in recipient and recipient.split('@', 1)[0] in by_user:
            return by_user[recipient.split('@', 1)[0]]
        return by_user.get(user)

    def correlate(self, entries):
        queues, messages, deliveries = {}, {}, []

        def qrow(qid):
            return queues.setdefault(qid, {'queue_id': qid, 'dkim': [], 'first_seen': 0.0})

        def mrow(mid):
            return messages.setdefault(norm_msgid(mid), {'message_id': display_msgid(mid), 'queue_ids': [], 'dkim': [], 'spam': {}, 'sender': '', 'size': 0, 'first_seen': 0.0})

        for entry in entries:
            ts, msg = float(entry.get('ts') or 0), entry.get('message') or ''
            qm = QID_RE.match(msg)
            if qm:
                qid, body = qm.group(1), qm.group(2)
                qr = qrow(qid)
                qr['first_seen'] = qr['first_seen'] or ts
                mm = re.match(r'message-id=(?P<msgid>\S+)', body, re.I)
                if mm:
                    mid = display_msgid(mm.group('msgid'))
                    qr['message_id'] = mid
                    if mid:
                        mr = mrow(mid)
                        if qid not in mr['queue_ids']:
                            mr['queue_ids'].append(qid)
                        mr['first_seen'] = mr['first_seen'] or ts
                    continue
                pum = re.match(r'uid=(?P<uid>\d+)\s+from=<(?P<sender>[^>]*)>', body, re.I)
                if pum:
                    qr['pickup_uid'] = int(pum.group('uid'))
                    qr['pickup_sender'] = pum.group('sender').lower()
                    qr['pickup_ts'] = ts
                    continue
                fm = re.match(r'from=<(?P<sender>[^>]*)>,\s*size=(?P<size>\d+)', body, re.I)
                if fm:
                    qr['sender'], qr['size'] = fm.group('sender'), int(fm.group('size'))
                    continue
                lowbody = body.lower()
                if 'dkim verification successful' in lowbody or 'dkim verification failed' in lowbody:
                    qr['dkim'].append({'result': 'success' if 'successful' in lowbody else 'fail', 'ts': ts})
                    continue
                pm = re.match(r'passing\s+<(?P<recipient>[^>]+)>\s+to\s+transport=(?P<transport>\S+)', body, re.I)
                if pm and 'lmtp' in pm.group('transport').lower():
                    deliveries.append({'kind': 'postfix_lmtp_passing', 'ts': ts, 'queue_id': qid, 'recipient': pm.group('recipient')})
                    continue
                tm = re.match(r'to=<(?P<recipient>[^>]+)>(?P<rest>.*)', body, re.I)
                if tm and 'status=sent' in lowbody:
                    om = ORIG_TO_RE.search(tm.group('rest') or '')
                    row = {'ts': ts, 'queue_id': qid, 'recipient': tm.group('recipient'), 'orig_to': om.group('to') if om else '', 'raw_status': body[:500]}
                    if 'relay=spamassassin' in lowbody:
                        row['kind'] = 'spamassassin_handoff'
                        deliveries.append(row)
                    elif ('dovecot' in lowbody or 'lmtp' in lowbody) and 'saved' in lowbody:
                        row['kind'] = 'postfix_lmtp_sent'
                        sm = re.search(r'\s(?P<session>[A-Za-z0-9+/=_-]+)\s+Saved\)?', body)
                        row['session_id'] = sm.group('session') if sm else ''
                        deliveries.append(row)
                    continue
            sm = SPAM_PROCESS_RE.search(msg)
            if sm:
                mr = mrow(sm.group('msgid'))
                mr['spam']['processing_seen'] = True
                mr['spam']['processing_ts'] = ts
                continue
            sr = SPAM_RESULT_RE.search(msg)
            if sr:
                mr = mrow(sr.group('msgid'))
                mr['spam'].update({'scanned': True, 'scan_ts': ts, 'classified_spam': sr.group('spam').upper() == 'Y',
                                   'score': int(sr.group('score')), 'rules': sr.group('rules')[:500], 'result_line_seen': True})
                continue
            if 'stored mail into mailbox' in msg.lower():
                st = STORE_RE.search(msg)
                if st:
                    deliveries.append({'kind': 'dovecot_stored', 'ts': ts, 'user': st.group('user'), 'lmtp_pid': int(st.group('pid') or 0),
                                       'session_id': st.group('session') or '', 'message_id': display_msgid(st.group('msgid')),
                                       'mailbox': st.group('mailbox') or 'INBOX', 'fileinto_action': 'fileinto action' in msg.lower()})
        for delivery in deliveries:
            if delivery.get('kind') != 'spamassassin_handoff':
                continue
            oldq = queues.get(delivery.get('queue_id') or '')
            if not oldq:
                continue
            sender = str(oldq.get('sender') or '').lower()
            if not sender:
                continue
            handoff_ts = float(delivery.get('ts') or 0)
            candidates = []
            for newqid, newq in queues.items():
                if newqid == delivery.get('queue_id') or not newq.get('pickup_ts'):
                    continue
                if str(newq.get('pickup_sender') or '').lower() != sender:
                    continue
                delta = abs(float(newq.get('pickup_ts') or 0) - handoff_ts)
                if delta <= 5.0:
                    candidates.append((delta, newqid, newq))
            if len(candidates) != 1:
                continue
            _delta, newqid, newq = sorted(candidates)[0]
            oldq['reinjected_queue_id'] = newqid
            newq['original_queue_id'] = delivery.get('queue_id')
            newq['reinjection_confidence'] = 'single_sender_time_pickup_within_5s'
            new_mid = norm_msgid(newq.get('message_id'))
            if new_mid and new_mid in messages:
                mr = messages[new_mid]
                for linked_qid in (delivery.get('queue_id'), newqid):
                    if linked_qid and linked_qid not in mr['queue_ids']:
                        mr['queue_ids'].append(linked_qid)
                mr['reinjection'] = {'original_queue_id': delivery.get('queue_id'), 'reinjected_queue_id': newqid,
                                     'confidence': newq['reinjection_confidence']}
        for qid, qr in queues.items():
            mid = norm_msgid(qr.get('message_id'))
            if not mid or mid not in messages:
                linked = qr.get('reinjected_queue_id')
                if linked:
                    mid = norm_msgid((queues.get(linked) or {}).get('message_id'))
            if not mid or mid not in messages:
                continue
            mr = messages[mid]
            mr['sender'] = mr.get('sender') or qr.get('sender') or ''
            mr['size'] = mr.get('size') or int(qr.get('size') or 0)
            mr['dkim'].extend(qr.get('dkim') or [])
            if qr.get('first_seen') and (not mr.get('first_seen') or qr['first_seen'] < mr['first_seen']):
                mr['first_seen'] = qr['first_seen']
        return queues, messages, deliveries

    def mailbox_path(self, account, mailbox):
        mailbox = str(mailbox or 'INBOX')
        if mailbox.upper() == 'INBOX':
            return Path(account.get('inbox_path') or account.get('maildir'))
        if mailbox.lower() in {str(account.get('spam_mailbox') or '').lower(), 'junk', 'spam'} and account.get('spam_path'):
            return Path(account.get('spam_path'))
        return maildir_folder_path(account.get('maildir'), mailbox)

    def upsert_expectation(self, pending, completed, delivery, messages, account, cfg):
        qid = delivery.get('queue_id') or ''
        msg = messages.get(norm_msgid(delivery.get('message_id'))) if delivery.get('message_id') else None
        if not msg:
            for candidate in messages.values():
                if qid and qid in (candidate.get('queue_ids') or []):
                    msg = candidate
                    break
        mid = norm_msgid((msg or {}).get('message_id') or delivery.get('message_id'))
        recipient = delivery.get('recipient') or ''
        user = delivery.get('user') or (recipient.split('@', 1)[0] if '@' in recipient else recipient)
        key = (mid or ('qid:' + qid)) + '|' + str(user or recipient or qid or 'unknown').lower()
        if key in completed:
            return None
        exp = pending.setdefault(key, {'key': key, 'created_ts': time.time(), 'recipient': recipient, 'user': user,
                                       'account_email': account.get('email'), 'message_id': display_msgid(mid), 'queue_ids': [],
                                       'mailbox': '', 'evidence': {}, 'first_journal_ts': delivery.get('ts') or time.time()})
        if qid and qid not in exp['queue_ids']:
            exp['queue_ids'].append(qid)
        exp['recipient'] = exp.get('recipient') or recipient
        exp['user'] = exp.get('user') or user
        if msg:
            exp['message_id'] = exp.get('message_id') or msg.get('message_id')
            exp['sender_size'] = int(msg.get('size') or 0)
            exp['dkim_validated'] = any(x.get('result') == 'success' for x in msg.get('dkim') or [])
            exp['dkim_results'] = (msg.get('dkim') or [])[-4:]
            if msg.get('spam'):
                exp['spamassassin'] = msg.get('spam')
            if msg.get('first_seen'):
                exp['first_journal_ts'] = min(float(exp.get('first_journal_ts') or msg['first_seen']), float(msg['first_seen']))
        ev = exp.setdefault('evidence', {})
        ev[delivery.get('kind')] = {'ts': delivery.get('ts'), 'queue_id': qid, 'recipient': recipient, 'orig_to': delivery.get('orig_to') or ''}
        if delivery.get('kind') == 'dovecot_stored':
            exp['mailbox'] = delivery.get('mailbox') or exp.get('mailbox') or ''
            exp['session_id'] = delivery.get('session_id') or exp.get('session_id') or ''
            exp['lmtp_pid'] = int(delivery.get('lmtp_pid') or exp.get('lmtp_pid') or 0)
            exp['delivery_ts'] = delivery.get('ts')
            exp['fileinto_action'] = bool(delivery.get('fileinto_action'))
        elif delivery.get('kind') == 'postfix_lmtp_sent':
            exp['session_id'] = delivery.get('session_id') or exp.get('session_id') or ''
            exp['delivery_ts'] = delivery.get('ts')
        elif delivery.get('kind') == 'spamassassin_handoff':
            exp.setdefault('spam_handoff_ts', delivery.get('ts'))
        elif delivery.get('kind') == 'postfix_lmtp_passing':
            exp.setdefault('lmtp_passing_ts', delivery.get('ts'))
        if exp.get('delivery_ts'):
            exp['due_monotonic'] = float(exp['delivery_ts']) + float(cfg.get('verification_delay_seconds', 20))
        elif exp.get('spam_handoff_ts'):
            exp['due_monotonic'] = float(exp['spam_handoff_ts']) + float(cfg.get('spam_pipeline_delay_seconds', 60))
        elif exp.get('lmtp_passing_ts'):
            exp['due_monotonic'] = float(exp['lmtp_passing_ts']) + float(cfg.get('verification_delay_seconds', 20)) + 15
        else:
            exp['due_monotonic'] = time.time() + float(cfg.get('verification_delay_seconds', 20))
        exp['updated_monotonic'] = time.time()
        return exp

    def scan_candidates(self, path, reference_ts, msgid, pid, recipient, expected_size, cfg):
        path = Path(path)
        result = {'path': str(path), 'exists': path.exists(), 'candidates': [], 'tmp_candidates': [], 'errors': []}
        if not path.exists():
            return result
        window, tolerance = float(cfg.get('candidate_window_seconds', 600)), float(cfg.get('date_header_tolerance_seconds', 300))
        rows = []
        for sub in ('new', 'cur', 'tmp'):
            try:
                with os.scandir(path / sub) as it:
                    for ent in it:
                        try:
                            if not ent.is_file():
                                continue
                            st = ent.stat(follow_symlinks=False)
                            if reference_ts and abs(float(st.st_mtime) - float(reference_ts)) <= window:
                                rows.append({'path': ent.path, 'name': ent.name, 'mtime': float(st.st_mtime), 'size': int(st.st_size), 'sub': sub})
                        except OSError:
                            pass
            except Exception as e:
                result['errors'].append(sub + ':' + str(e)[:160])
        rows.sort(key=lambda x: x['mtime'], reverse=True)
        for row in rows[:int(cfg.get('max_candidate_files', 100))]:
            headers = header_block(row['path'], int(cfg.get('header_read_bytes', 65536)))
            file_mid = norm_msgid(headers.get('message-id'))
            date_ts = parse_date_header(headers.get('date'))
            date_delta = abs(date_ts - reference_ts) if date_ts and reference_ts else None
            date_status = 'missing' if not date_ts else ('valid' if date_delta is not None and date_delta <= tolerance else 'outside_tolerance')
            item = dict(row)
            item.update({'message_id': display_msgid(file_mid), 'message_id_match': bool(msgid and file_mid == norm_msgid(msgid)),
                         'date_ts': date_ts, 'date_delta_seconds': round(date_delta, 3) if date_delta is not None else None,
                         'date_status': date_status, 'pid_match': bool(pid and ('P' + str(pid)) in row['name']),
                         'recipient_match': bool(recipient and recipient.lower() in headers.get('delivered-to', '').lower()),
                         'size_plausible': bool(expected_size and row['size'] >= expected_size and row['size'] <= expected_size + 8192)})
            item['score'] = (100 if item['message_id_match'] else 0) + (30 if item['pid_match'] else 0) + (20 if item['recipient_match'] else 0) + (15 if date_status == 'valid' else 0) + (10 if item['size_plausible'] else 0)
            (result['tmp_candidates'] if row['sub'] == 'tmp' else result['candidates']).append(item)
        return result

    def verify_expectation(self, exp, account, cfg):
        reference_ts = float(exp.get('delivery_ts') or exp.get('spam_handoff_ts') or exp.get('first_journal_ts') or time.time())
        mailbox = exp.get('mailbox') or account.get('inbox_mailbox') or 'INBOX'
        expected_path = self.mailbox_path(account, mailbox)
        search = [(str(expected_path), True)]
        if exp.get('spamassassin') or not exp.get('mailbox'):
            for mbox in (account.get('inbox_mailbox') or 'INBOX', account.get('spam_mailbox') or 'Junk'):
                p = str(self.mailbox_path(account, mbox))
                if p not in [x[0] for x in search]:
                    search.append((p, False))
        scans = []
        for p, expected in search:
            row = self.scan_candidates(p, reference_ts, exp.get('message_id'), exp.get('lmtp_pid'), exp.get('recipient'), int(exp.get('sender_size') or 0), cfg)
            row['expected_location'] = expected
            scans.append(row)
        candidates = [x for scan in scans for x in scan.get('candidates', [])]
        tmp_candidates = [x for scan in scans for x in scan.get('tmp_candidates', [])]
        require_date = bool(cfg.get('require_date_header_match', True))
        exact_valid, exact_invalid = [], []
        scan_by_candidate = {}
        for scan in scans:
            for cand in scan.get('candidates', []):
                scan_by_candidate[cand['path']] = bool(scan.get('expected_location'))
        for cand in candidates:
            cand['expected_location'] = scan_by_candidate.get(cand['path'], False)
            if cand.get('message_id_match'):
                (exact_valid if cand.get('date_status') == 'valid' or not require_date else exact_invalid).append(cand)
        base = {'mailbox': mailbox, 'expected_path': str(expected_path), 'candidate_count': len(candidates), 'tmp_candidate_count': len(tmp_candidates),
                'scan_paths': [x['path'] for x in scans], 'scan_errors': [err for scan in scans for err in scan.get('errors') or []]}
        if exact_valid:
            return {'status': 'matched', 'match_confidence': 'message_id+date', 'file': sorted(exact_valid, key=lambda x: (x['expected_location'], x['score'], x['mtime']), reverse=True)[0], **base}
        if exact_invalid:
            return {'status': 'date_mismatch', 'match_confidence': 'message_id_but_invalid_date', 'file': sorted(exact_invalid, key=lambda x: (x['score'], x['mtime']), reverse=True)[0], **base}
        strong = [x for x in candidates if x.get('score', 0) >= 65 and x.get('date_status') == 'valid']
        if strong and not exp.get('message_id'):
            return {'status': 'matched', 'match_confidence': 'inferred_pid_date_size', 'file': sorted(strong, key=lambda x: (x['score'], x['mtime']), reverse=True)[0], **base}
        if tmp_candidates:
            return {'status': 'tmp_only', 'file': sorted(tmp_candidates, key=lambda x: (x['score'], x['mtime']), reverse=True)[0], **base}
        return {'status': 'missing', **base}

    def completion_event(self, exp, result):
        spam, file_info = exp.get('spamassassin') or {}, result.get('file') or {}
        obj = {'email': exp.get('account_email') or exp.get('recipient'), 'recipient': exp.get('recipient'), 'user': exp.get('user'),
               'mailbox': result.get('mailbox'), 'queue_ids': exp.get('queue_ids'), 'message_id': exp.get('message_id'),
               'dkim_validated': bool(exp.get('dkim_validated')),
               'spamassassin': {'scanned': bool(spam.get('scanned') or spam.get('processing_seen')), 'classified_spam': bool(spam.get('classified_spam')),
                                 'score': spam.get('score'), 'scan_ts': spam.get('scan_ts')},
               'evidence': exp.get('evidence'), 'candidate_count': result.get('candidate_count'), 'tmp_candidate_count': result.get('tmp_candidate_count'),
               'scan_paths': result.get('scan_paths'), 'scan_errors': result.get('scan_errors'),
               'date_header_tolerance_seconds': 'configured +/- tolerance applied to journal delivery time'}
        if file_info:
            obj['file'] = {k: file_info.get(k) for k in ('path', 'sub', 'size', 'mtime', 'message_id', 'message_id_match', 'date_ts', 'date_delta_seconds', 'date_status', 'pid_match', 'recipient_match', 'size_plausible', 'expected_location')}
        return obj

    def finish_pending(self, state, key, status):
        state.setdefault('completed', {})[key] = {'ts': time.time(), 'status': status}
        state.setdefault('pending', {}).pop(key, None)

    def prune_state(self, state):
        completed = state.setdefault('completed', {})
        if len(completed) > 2000:
            for key, _row in sorted(completed.items(), key=lambda x: x[1].get('ts', 0))[:len(completed) - 2000]:
                completed.pop(key, None)

    def run(self, force=False):
        if platform.system().lower() != 'linux':
            return {'enabled': False, 'reason': 'linux-only'}
        now = time.time()
        active = self.service_active()
        if active != self.last_active:
            self.event({'event': 'dovecot_monitor_service_active' if active else 'dovecot_monitor_service_inactive', 'severity': 'debug' if active else 'notice', 'active': active,
                        'meaning': 'Dovecot journal/Maildir reconciliation runs only while dovecot.service is active'})
            self.last_active = active
        if not active:
            return {'enabled': False, 'reason': 'dovecot-inactive', 'active': False}
        cfg, created = self.ensure_config()
        if not cfg.get('enabled', True):
            return {'enabled': False, 'reason': 'disabled', 'active': True}
        if not force and now - self.last_run < float(cfg.get('poll_interval_seconds', 60)):
            return None
        self.last_run = now
        state = load_json(self.state_path, {'schema': 1, 'last_journal_ts': 0, 'pending': {}, 'completed': {}, 'stats': {}})
        state.setdefault('pending', {})
        state.setdefault('completed', {})
        by_email, by_user = self.account_indexes(cfg)
        last_ts = float(state.get('last_journal_ts') or 0)
        since = max(0.0, last_ts - float(cfg.get('journal_overlap_seconds', 180))) if last_ts else now - float(cfg.get('initial_lookback_seconds', 180))
        stats = {'active': True, 'entries': 0, 'deliveries': 0, 'pending': len(state['pending']), 'unmonitored': 0, 'validated': 0,
                 'missing': 0, 'date_mismatch': 0, 'tmp_only': 0, 'updated_expectations': 0, 'config_path': str(self.config_path), 'config_created': created}
        try:
            entries = journal_entries(cfg.get('journal_units') or ['dovecot', 'postfix', 'opendkim', 'spamassassin', 'spamd'], since)
        except Exception as e:
            self.event({'event': 'dovecot_monitor_journal_error', 'severity': 'warning', 'error': str(e)[:500]})
            return {'active': True, 'error': str(e)[:500]}
        stats['entries'] = len(entries)
        max_ts = last_ts
        _queues, messages, deliveries = self.correlate(entries)
        stats['deliveries'] = len(deliveries)
        for delivery in sorted(deliveries, key=lambda x: x.get('ts') or 0):
            acct = self.account_for(by_email, by_user, delivery.get('recipient') or delivery.get('orig_to') or '', delivery.get('user') or '')
            if not acct:
                stats['unmonitored'] += 1
                continue
            exp = self.upsert_expectation(state['pending'], state['completed'], delivery, messages, acct, cfg)
            if exp:
                exp['account_snapshot'] = {'email': acct.get('email'), 'user': acct.get('user'), 'maildir': acct.get('maildir'),
                                           'inbox_mailbox': acct.get('inbox_mailbox') or 'INBOX', 'inbox_path': acct.get('inbox_path') or acct.get('maildir'),
                                           'spam_mailbox': acct.get('spam_mailbox') or 'Junk', 'spam_path': acct.get('spam_path') or str(maildir_folder_path(acct.get('maildir'), acct.get('spam_mailbox') or 'Junk'))}
                stats['updated_expectations'] += 1
        for entry in entries:
            max_ts = max(max_ts, float(entry.get('ts') or 0))
        for key, exp in list((state.get('pending') or {}).items()):
            acct = self.account_for(by_email, by_user, exp.get('recipient') or '', exp.get('user') or '') or exp.get('account_snapshot')
            if not acct or now < float(exp.get('due_monotonic') or 0):
                continue
            result = self.verify_expectation(exp, acct, cfg)
            status = result.get('status')
            if status == 'matched':
                stats['validated'] += 1
                spam = exp.get('spamassassin') or {}
                spam_mismatch = bool(spam.get('classified_spam')) and str(result.get('mailbox') or '').lower() != str(acct.get('spam_mailbox') or 'Junk').lower()
                if cfg.get('log_successful_matches') or self.debug or spam_mismatch:
                    obj = self.completion_event(exp, result)
                    obj.update({'event': 'dovecot_spam_folder_mismatch' if spam_mismatch else 'dovecot_message_file_validated',
                                'severity': 'warning' if spam_mismatch else 'debug',
                                'meaning': 'SpamAssassin classified the message as spam but Dovecot stored it outside the configured spam mailbox' if spam_mismatch else 'journal delivery evidence, Message-ID, and Date header were validated against a visible Maildir file'})
                    self.event(obj)
                self.finish_pending(state, key, 'matched')
                continue
            problem_key = 'problem_' + status + '_first_monotonic'
            exp.setdefault(problem_key, now)
            if now - float(exp.get(problem_key) or now) < float(cfg.get('problem_confirm_seconds', 120)):
                continue
            if status in ('missing', 'date_mismatch', 'tmp_only'):
                stats[status] += 1
            obj = self.completion_event(exp, result)
            if status == 'missing':
                obj.update({'event': 'dovecot_message_file_missing', 'severity': 'warning',
                            'meaning': 'journal evidence says the message should have been delivered, but no matching visible Maildir file with matching Message-ID and plausible Date header was found; clients may not see the incoming message'})
            elif status == 'tmp_only':
                obj.update({'event': 'dovecot_message_file_tmp_only', 'severity': 'warning',
                            'meaning': 'a matching message candidate exists only under Maildir tmp, not new/cur, indicating incomplete or failed message recording'})
            else:
                obj.update({'event': 'dovecot_message_date_mismatch', 'severity': 'warning',
                            'meaning': 'a file with matching Message-ID exists, but its Date header is missing/unparseable or outside the configured +/- journal-time tolerance'})
            self.event(obj)
            self.finish_pending(state, key, status)
        for key, exp in list((state.get('pending') or {}).items()):
            if now - float(exp.get('created_ts') or now) > float(cfg.get('pending_ttl_seconds', 3600)):
                self.event({'event': 'dovecot_message_validation_timeout', 'severity': 'warning', 'email': exp.get('account_email'),
                            'recipient': exp.get('recipient'), 'message_id': exp.get('message_id'), 'queue_ids': exp.get('queue_ids'),
                            'meaning': 'delivery evidence remained incomplete beyond the validation TTL'})
                self.finish_pending(state, key, 'timeout')
        self.prune_state(state)
        if max_ts:
            state['last_journal_ts'] = max_ts
        stats['pending'] = len(state.get('pending') or {})
        stats['completed_cache'] = len(state.get('completed') or {})
        stats['accounts'] = len(cfg.get('accounts') or [])
        stats['spamassassin_enabled'] = bool((cfg.get('spamassassin') or {}).get('enabled'))
        stats['ts'] = utcnow()
        state['stats'] = stats
        try:
            save_json(self.state_path, state)
        except Exception as e:
            self.event({'event': 'dovecot_monitor_state_error', 'severity': 'warning', 'error': str(e), 'path': str(self.state_path)})
        return stats


def main():
    import argparse
    ap = argparse.ArgumentParser(description='SentinelDiff Dovecot journal/Maildir reconciliation monitor')
    ap.add_argument('--root', default=str(Path(__file__).resolve().parent))
    ap.add_argument('--once', action='store_true')
    ap.add_argument('--setup-config', action='store_true')
    ap.add_argument('--debug', action='store_true')
    args = ap.parse_args()
    events = []
    mon = DovecotMonitor(args.root, emit_event=lambda obj: events.append(obj), debug=args.debug,
                         state_path=Path(args.root) / 'baseline' / 'dovecot-monitor-diagnostic-state.json')
    if args.setup_config:
        cfg = discover_config(args.root)
        save_json(mon.config_path, cfg)
        print(json.dumps({'config_path': str(mon.config_path), 'accounts': len(cfg.get('accounts') or []), 'config': cfg}, indent=2, sort_keys=True))
        return 0
    print(json.dumps({'result': mon.run(force=True), 'events': events}, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
