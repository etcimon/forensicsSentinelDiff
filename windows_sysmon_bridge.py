#!/usr/bin/env python3
# Copyright (c) 2026 Etienne Cimon — MIT License. See LICENSE file.
"""Windows Sysmon-to-SentinelDiff spool bridge.

Sysmon is the kernel-backed telemetry source; this small producer converts its
Windows Event Log records into backend-neutral JSONL spool objects consumed by
SentinelDiff. It uses wevtutil so it has no Python package dependencies.
"""
import argparse
import datetime as dt
import json
import os
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

VERSION = '0.2.0'


def nowiso():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='milliseconds')


def jdump(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), default=str)


def xml_child(parent, name):
    for child in list(parent):
        if child.tag.rsplit('}', 1)[-1] == name:
            return child
    return None


def xml_text(parent, name):
    child = xml_child(parent, name)
    return child.text if child is not None and child.text else ''


def parse_rendered_wevtutil(text):
    text = (text or '').strip()
    if not text:
        return []
    try:
        root = ET.fromstring('<Events>' + text + '</Events>')
    except ET.ParseError:
        return []
    events = []
    for ev in list(root):
        system = xml_child(ev, 'System')
        eventdata = xml_child(ev, 'EventData')
        if system is None or eventdata is None:
            continue
        data = {}
        for d in list(eventdata):
            if d.tag.rsplit('}', 1)[-1] == 'Data' and d.attrib.get('Name'):
                data[d.attrib['Name']] = d.text or ''
        try:
            event_id = int(xml_text(system, 'EventID'))
        except Exception:
            continue
        try:
            record_id = int(xml_text(system, 'EventRecordID'))
        except Exception:
            record_id = 0
        events.append({'event_id': event_id, 'record_id': record_id, 'data': data})
    return sorted(events, key=lambda x: x['record_id'])


def sha256_from_hashes(value):
    for part in re.split(r'[,;]\s*', value or ''):
        if part.upper().startswith('SHA256='):
            return part.split('=', 1)[1].lower()
    return ''


def sysmon_time(value):
    try:
        text = str(value).strip().replace(' ', 'T')
        if len(text) <= 19:
            text += '.000'
        return dt.datetime.fromisoformat(text).replace(tzinfo=dt.timezone.utc).isoformat(timespec='milliseconds')
    except Exception:
        return nowiso()


def basename(path):
    return os.path.basename((path or '').replace('\\', '/'))


def backend_object(ev):
    d = ev['data']
    try:
        pid = int(d.get('ProcessId') or 0)
    except Exception:
        pid = 0
    base = {
        'ts': sysmon_time(d.get('UtcTime')),
        'source': 'windows-sysmon',
        'version': VERSION,
        'backend_event_id': f"sysmon-{ev['record_id']}",
        'record_id': ev['record_id'],
        'pid': pid,
    }
    exe = d.get('Image') or ''
    if ev['event_id'] == 1:
        parent_exe = d.get('ParentImage') or ''
        try:
            parent_pid = int(d.get('ParentProcessId') or 0)
        except Exception:
            parent_pid = 0
        base['event_type'] = 'process_create'
        base['process'] = {
            'pid': pid, 'name': basename(exe), 'exe': exe,
            'cmdline': [d.get('CommandLine') or ''], 'cwd': d.get('CurrentDirectory') or '',
            'username': d.get('User') or '', 'exe_sha256': sha256_from_hashes(d.get('Hashes') or ''),
            'parent': {'pid': parent_pid, 'exe': parent_exe, 'name': basename(parent_exe),
                       'cmdline': [d.get('ParentCommandLine') or '']},
        }
    elif ev['event_id'] == 3:
        def toint(x):
            try:
                return int(x or 0)
            except Exception:
                return 0
        base['event_type'] = 'network_connect'
        base['process'] = {'pid': pid, 'name': basename(exe), 'exe': exe, 'username': d.get('User') or '',
                           'exe_sha256': sha256_from_hashes(d.get('Hashes') or '')}
        base['socket'] = {
            'protocol': (d.get('Protocol') or '').lower(), 'initiated': d.get('Initiated') or '',
            'source_ip': d.get('SourceIp') or '', 'source_port': toint(d.get('SourcePort')),
            'source_hostname': d.get('SourceHostname') or '',
            'destination_ip': d.get('DestinationIp') or '', 'destination_port': toint(d.get('DestinationPort')),
            'destination_hostname': d.get('DestinationHostname') or '',
        }
    elif ev['event_id'] == 6:
        base['event_type'] = 'driver_load'
        base['driver'] = {
            'image': d.get('ImageLoaded') or '', 'sha256': sha256_from_hashes(d.get('Hashes') or ''),
            'signed': d.get('Signed') or '', 'signature': d.get('Signature') or '',
            'signature_status': d.get('SignatureStatus') or '',
        }
    else:
        return None
    return base


def run_bridge(root):
    root = Path(root)
    spooldir = root / 'spool'
    baselinedir = root / 'baseline'
    logdir = root / 'logs'
    for path in (spooldir, baselinedir, logdir):
        path.mkdir(parents=True, exist_ok=True)
    statefile = baselinedir / 'sysmon-bridge-state.json'
    errfile = logdir / 'windows-sysmon-bridge.log'
    state = {}
    if statefile.exists():
        try:
            state = json.loads(statefile.read_text(encoding='utf-8'))
        except Exception:
            state = {}
    last = int(state.get('last_record_id') or 0)

    def spoolfile():
        day = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d')
        return spooldir / ('windows-sysmon-' + day + '.jsonl')

    def append(obj):
        obj.setdefault('ts', nowiso())
        obj.setdefault('source', 'windows-sysmon')
        obj.setdefault('version', VERSION)
        with spoolfile().open('a', encoding='utf-8') as f:
            f.write(jdump(obj) + '\n')

    def err(msg):
        with errfile.open('a', encoding='utf-8') as f:
            f.write(nowiso() + ' ' + msg + '\n')

    append({'event_type': 'heartbeat', 'message': 'bridge starting'})
    logname = 'Microsoft-Windows-Sysmon/Operational'
    last_hb = 0.0
    while True:
        try:
            cmd = ['wevtutil', 'qe', logname, '/f:RenderedXml', '/rd:true', '/c:500']
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=12)
            if proc.returncode != 0:
                message = (proc.stderr or proc.stdout or 'wevtutil failed').strip().replace('\n', ' ')[:500]
                if time.time() - last_hb >= 10:
                    append({'event_type': 'heartbeat', 'error': message, 'last_record_id': last})
                    last_hb = time.time()
                err('wevtutil: ' + message)
                time.sleep(3)
                continue
            events = [x for x in parse_rendered_wevtutil(proc.stdout) if x['event_id'] in (1, 3, 6)]
            if events and not last:
                last = max(x['record_id'] for x in events)
                err(f'initialized at record {last} without backlog')
            count = 0
            mypid = os.getpid()
            for ev in events:
                if ev['record_id'] <= last:
                    continue
                obj = backend_object(ev)
                if obj:
                    # sensor-footprint suppression: process_create rows for our own
                    # wevtutil children are measurement artifacts of the polling
                    # mechanism itself, not system evidence. Dropped at source with
                    # a heartbeat counter so the suppression stays observable.
                    par = ((obj.get('process') or {}).get('parent') or {})
                    if obj.get('event_type') == 'process_create' and int(par.get('pid') or 0) == mypid:
                        state['self_suppressed'] = state.get('self_suppressed', 0) + 1
                    else:
                        append(obj)
                        count += 1
                last = max(last, ev['record_id'])
            statefile.write_text(jdump({'last_record_id': last, 'ts': nowiso()}), encoding='utf-8')
            state['pending_forwarded'] = state.get('pending_forwarded', 0) + count
            if time.time() - last_hb >= 30:
                append({'event_type': 'heartbeat', 'last_record_id': last,
                        'forwarded': state.get('pending_forwarded', 0),
                        'self_suppressed': state.get('self_suppressed', 0)})
                state['pending_forwarded'] = 0
                last_hb = time.time()
            if count:
                err(f'forwarded {count} events through record {last}')
        except KeyboardInterrupt:
            break
        except Exception as e:
            err('bridge error: ' + str(e))
        time.sleep(3)
    append({'event_type': 'heartbeat', 'message': 'bridge stopping'})
    return 0


def main():
    ap = argparse.ArgumentParser(description='SentinelDiff Windows Sysmon spool bridge')
    ap.add_argument('--root', default=r'C:\ProgramData\SentinelDiff')
    args = ap.parse_args()
    return run_bridge(args.root)


if __name__ == '__main__':
    raise SystemExit(main())
