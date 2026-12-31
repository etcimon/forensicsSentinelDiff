#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path
sys.path.insert(0, '/opt/anomaly-detection/sentineldiff')
import dovecot_monitor as dm

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else '/opt/anomaly-detection/sentineldiff')
LIMIT = int(os.environ.get('ACCOUNT_MESSAGE_LIMIT', '100'))
cfg = json.load(open(ROOT / 'dovecot-monitor.json'))
mon = dm.DovecotMonitor(ROOT)
by_email, by_user = mon.account_indexes(cfg)
entries = dm.journal_entries(cfg.get('journal_units') or ['dovecot','postfix','opendkim','spamassassin','spamd'], 0, timeout=30)
queues, messages, deliveries = mon.correlate(entries)
pending = {}
unmonitored = []
for delivery in sorted(deliveries, key=lambda x: x.get('ts') or 0):
    acct = mon.account_for(by_email, by_user, delivery.get('recipient') or delivery.get('orig_to') or '', delivery.get('user') or '')
    if not acct:
        unmonitored.append(delivery)
        continue
    exp = mon.upsert_expectation(pending, {}, delivery, messages, acct, cfg)
    if exp:
        exp['account_snapshot'] = {'email':acct.get('email'),'user':acct.get('user'),'maildir':acct.get('maildir'),'inbox_mailbox':acct.get('inbox_mailbox') or 'INBOX','inbox_path':acct.get('inbox_path') or acct.get('maildir'),'spam_mailbox':acct.get('spam_mailbox') or 'Junk','spam_path':acct.get('spam_path') or str(dm.maildir_folder_path(acct.get('maildir'),acct.get('spam_mailbox') or 'Junk'))}

def extract_pid(name):
    import re
    m = re.search(r'P(\d+)', name)
    return int(m.group(1)) if m else 0

def index_maildir(maildir):
    maildir = Path(maildir)
    folders = []
    for root, dirs, files in os.walk(maildir):
        if all(x in dirs for x in ('new','cur','tmp')):
            folders.append(Path(root))
    rows = []
    for folder in folders:
        for sub in ('new','cur','tmp'):
            try:
                with os.scandir(folder / sub) as it:
                    for ent in it:
                        try:
                            if not ent.is_file(): continue
                            st = ent.stat(follow_symlinks=False)
                            rows.append({'path':ent.path,'name':ent.name,'folder':str(folder),'sub':sub,'mtime':float(st.st_mtime),'size':int(st.st_size),'pid':extract_pid(ent.name)})
                        except OSError: pass
            except OSError: pass
    return rows

def validate(exp, acct, index):
    ref = float(exp.get('delivery_ts') or exp.get('spam_handoff_ts') or exp.get('first_journal_ts') or 0)
    mailbox = exp.get('mailbox') or acct.get('inbox_mailbox') or 'INBOX'
    expected = str(mon.mailbox_path(acct, mailbox))
    mid = dm.norm_msgid(exp.get('message_id'))
    pid = int(exp.get('lmtp_pid') or 0)
    recipient = exp.get('recipient') or ''
    size = int(exp.get('sender_size') or 0)
    window = float(cfg.get('candidate_window_seconds', 600))
    tol = float(cfg.get('date_header_tolerance_seconds', 300))
    raw = []
    for row in index:
        close_time = abs(row['mtime'] - ref) <= window if ref else False
        if close_time or (pid and row['pid'] == pid):
            raw.append(row)
    raw.sort(key=lambda x: ((x['pid'] == pid), -abs(x['mtime']-ref) if ref else 0, x['mtime']), reverse=True)
    parsed = []
    for row in raw[:160]:
        headers = dm.header_block(row['path'], int(cfg.get('header_read_bytes',65536)))
        fmid = dm.norm_msgid(headers.get('message-id'))
        date_ts = dm.parse_date_header(headers.get('date'))
        delta = abs(date_ts-ref) if date_ts and ref else None
        dstatus = 'missing' if not date_ts else ('valid' if delta is not None and delta <= tol else 'outside_tolerance')
        item = dict(row)
        item.update({'message_id':dm.display_msgid(fmid),'message_id_match':bool(mid and fmid==mid),'date_ts':date_ts,'date_delta_seconds':round(delta,3) if delta is not None else None,'date_status':dstatus,'pid_match':bool(pid and row['pid']==pid),'recipient_match':bool(recipient and recipient.lower() in headers.get('delivered-to','').lower()),'size_plausible':bool(size and row['size']>=size and row['size']<=size+8192),'expected_location':row['folder']==expected})
        item['score'] = (100 if item['message_id_match'] else 0)+(30 if item['pid_match'] else 0)+(20 if item['recipient_match'] else 0)+(15 if dstatus=='valid' else 0)+(10 if item['size_plausible'] else 0)
        parsed.append(item)
    exact = [x for x in parsed if x['message_id_match'] and x['sub'] in ('new','cur')]
    exact_valid = [x for x in exact if x['date_status']=='valid']
    exact_invalid = [x for x in exact if x['date_status']!='valid']
    tmp_exact = [x for x in parsed if x['message_id_match'] and x['sub']=='tmp']
    def choose(rows):
        return sorted(rows,key=lambda x:(x['expected_location'],x['score'],x['mtime']),reverse=True)[0] if rows else None
    chosen = choose(exact_valid)
    if chosen:
        status = 'matched_expected' if chosen['expected_location'] else 'matched_moved'
    elif exact_invalid:
        chosen = choose(exact_invalid)
        status = 'date_mismatch_expected' if chosen and chosen['expected_location'] else 'date_mismatch_moved'
    elif tmp_exact:
        chosen = choose(tmp_exact); status = 'tmp_only'
    else:
        strong = [x for x in parsed if x['score']>=65 and x['date_status']=='valid']
        chosen = choose(strong)
        status = 'inferred_match' if chosen else 'missing'
    if chosen:
        chosen = {k:chosen.get(k) for k in ('path','folder','sub','mtime','size','message_id','message_id_match','date_ts','date_delta_seconds','date_status','pid_match','recipient_match','size_plausible','expected_location','score')}
    spam = exp.get('spamassassin') or {}
    return {'status':status,'file':chosen,'candidate_count':len(parsed),'expected_path':expected,'mailbox':mailbox,'recipient':exp.get('recipient'),'user':exp.get('user'),'account':acct.get('email'),'message_id':exp.get('message_id'),'queue_ids':exp.get('queue_ids'),'delivery_ts':exp.get('delivery_ts'),'first_journal_ts':exp.get('first_journal_ts'),'spamassassin':{'scanned':bool(spam.get('scanned') or spam.get('processing_seen')),'classified_spam':bool(spam.get('classified_spam')),'score':spam.get('score')},'dkim_validated':bool(exp.get('dkim_validated')),'evidence':exp.get('evidence')}

byacct = {}
for exp in pending.values():
    acct = exp.get('account_snapshot') or {}
    key = acct.get('email') or exp.get('account_email') or 'unknown'
    byacct.setdefault(key, {'account':acct, 'expectations':[]})['expectations'].append(exp)
report = {'generated_ts':dm.utcnow(),'journal_entries':len(entries),'delivery_records':len(deliveries),'correlated_expectations':len(pending),'unmonitored_delivery_records':len(unmonitored),'accounts':{},'errors':[],'coverage_notes':[]}
for key, item in sorted(byacct.items()):
    acct = item['account']
    rows = sorted(item['expectations'], key=lambda x:float(x.get('delivery_ts') or x.get('spam_handoff_ts') or x.get('first_journal_ts') or 0), reverse=True)[:LIMIT]
    idx = index_maildir(acct.get('maildir'))
    results = [validate(exp,acct,idx) for exp in rows]
    counts = {}
    for r in results: counts[r['status']] = counts.get(r['status'],0)+1
    report['accounts'][key] = {'user':acct.get('user'),'maildir':acct.get('maildir'),'available_correlated_messages':len(item['expectations']),'validated_count':len(results),'indexed_files':len(idx),'status_counts':counts,'results':results}
    for r in results:
        if r['status'] not in ('matched_expected','matched_moved','inferred_match'):
            report['errors'].append(r)
for acct in cfg.get('accounts') or []:
    key = acct.get('email')
    if key not in report['accounts']:
        report['accounts'][key] = {'user':acct.get('user'),'maildir':acct.get('maildir'),'available_correlated_messages':0,'validated_count':0,'status_counts':{},'results':[]}
        report['coverage_notes'].append({'account':key,'note':'no correlated journal deliveries available in retained journal'})
print(json.dumps(report,indent=2,sort_keys=True))
