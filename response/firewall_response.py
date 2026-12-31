#!/usr/bin/env python3
"""SentinelDiff firewall response helper.

This tool turns investigated SQLite evidence into explicit, reversible firewall
operations. It is intentionally not an autonomous blocking engine: candidate
output is machine-readable evidence, while block operations are dry-run unless
--apply is supplied.
"""
import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
import platform
import shlex
import shutil
import socket
import sqlite3
import subprocess
import sys
from pathlib import Path

IS_WINDOWS = platform.system().lower() == 'windows'
NFT_TABLE = 'sentineldiff'
RULE_PREFIX = 'SentinelDiff-'


def nowiso():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='milliseconds')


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


def load_json(text, default=None):
    try:
        return json.loads(text or '')
    except Exception:
        return default if default is not None else {}


def parse_target(target):
    try:
        if '/' in target:
            net = ipaddress.ip_network(target, strict=False)
            return str(net), net.version, net
        ip = ipaddress.ip_address(target)
        return str(ip), ip.version, ip
    except ValueError as exc:
        raise ValueError(f'target must be an IP address or CIDR, not a hostname: {target}') from exc


def target_is_sensitive(target):
    try:
        if '/' in target:
            nets = [ipaddress.ip_network(target, strict=False)]
        else:
            nets = [ipaddress.ip_network(target + ('/32' if ':' not in target else '/128'), strict=False)]
    except ValueError:
        return True
    for net in nets:
        probes = [net.network_address]
        if net.num_addresses > 1:
            probes.append(net.broadcast_address)
        for ip in probes:
            if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
                return True
    return False


def ip_is_private_use(ip):
    if ip.version == 4:
        return any(ip in net for net in (
            ipaddress.ip_network('10.0.0.0/8'),
            ipaddress.ip_network('172.16.0.0/12'),
            ipaddress.ip_network('192.168.0.0/16'),
        ))
    return ip in ipaddress.ip_network('fc00::/7')


def target_is_private(target):
    try:
        obj = ipaddress.ip_network(target, strict=False) if '/' in target else ipaddress.ip_address(target)
    except ValueError:
        return True
    if isinstance(obj, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return ip_is_private_use(obj.network_address) and ip_is_private_use(obj.broadcast_address)
    return ip_is_private_use(obj)


def ssh_protected_target(target):
    conn = os.environ.get('SSH_CONNECTION', '')
    parts = conn.split()
    if len(parts) < 4:
        return None
    try:
        net = ipaddress.ip_network(target, strict=False) if '/' in target else ipaddress.ip_network(target + '/32' if ':' not in target else target + '/128', strict=False)
        for endpoint in (parts[0], parts[2]):
            try:
                ip = ipaddress.ip_address(endpoint)
                if ip in net:
                    return endpoint
            except ValueError:
                pass
    except ValueError:
        return None
    return None


def validate_common(args):
    target, version, _ = parse_target(args.target)
    if args.direction not in ('inbound', 'outbound', 'both'):
        raise ValueError('direction must be inbound, outbound, or both')
    if args.protocol not in ('any', 'tcp', 'udp'):
        raise ValueError('protocol must be any, tcp, or udp')
    if args.port is not None and not (1 <= int(args.port) <= 65535):
        raise ValueError('port must be 1..65535')
    if target_is_sensitive(target) and not args.force:
        raise ValueError('refusing loopback/unspecified/multicast/link-local target without --force')
    if target_is_private(target) and not args.allow_private:
        raise ValueError('refusing private-address target without --allow-private')
    ssh_hit = ssh_protected_target(target)
    if ssh_hit and not args.force:
        raise ValueError(f'refusing to block current SSH management endpoint {ssh_hit} without --force')
    return target, version


def run(cmd, apply, capture=False):
    print('+ ' + (cmd if isinstance(cmd, str) else shlex.join(cmd)))
    if not apply:
        return subprocess.CompletedProcess(cmd, 0, '', '')
    return subprocess.run(cmd, text=True, capture_output=capture, check=True, shell=isinstance(cmd, str))


def audit_record(record):
    record = dict(record)
    record['ts'] = nowiso()
    paths = []
    if IS_WINDOWS:
        paths.append(Path(r'C:\ProgramData\SentinelDiff\logs\firewall-response.jsonl'))
    else:
        paths.append(Path('/var/lib/sentineldiff/firewall-response.jsonl'))
    paths.append(Path(__file__).resolve().parent / 'firewall-response.jsonl')
    for path in paths:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('a', encoding='utf-8') as f:
                f.write(json.dumps(record, sort_keys=True) + '\n')
            return str(path)
        except Exception:
            continue
    return None


def linux_nft_available():
    return bool(shutil.which('nft'))


def linux_ensure_table(apply):
    cmds = [
        ['nft', 'add', 'table', 'inet', NFT_TABLE],
        ['nft', 'add', 'chain', 'inet', NFT_TABLE, 'input', '{', 'type', 'filter', 'hook', 'input', 'priority', '0', ';', 'policy', 'accept', ';', '}'],
        ['nft', 'add', 'chain', 'inet', NFT_TABLE, 'output', '{', 'type', 'filter', 'hook', 'output', 'priority', '0', ';', 'policy', 'accept', ';', '}'],
    ]
    for cmd in cmds:
        print('+ ' + shlex.join(cmd))
        if apply:
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def linux_rule_parts(target, version, direction, protocol, port):
    chain = 'output' if direction == 'outbound' else 'input'
    family = 'ip' if version == 4 else 'ip6'
    which = 'daddr' if direction == 'outbound' else 'saddr'
    parts = ['nft', 'add', 'rule', 'inet', NFT_TABLE, chain, family, which, target]
    if protocol in ('tcp', 'udp') and port:
        parts += [protocol, 'dport', str(port)]
    parts.append('drop')
    return chain, parts


def linux_block(args):
    if not linux_nft_available():
        raise RuntimeError('nft command not found; install nftables or use the FireHOL setup script for static policy')
    target, version = validate_common(args)
    linux_ensure_table(args.apply)
    directions = ['inbound', 'outbound'] if args.direction == 'both' else [args.direction]
    commands = []
    for direction in directions:
        _, cmd = linux_rule_parts(target, version, direction, args.protocol, args.port)
        commands.append(cmd)
        run(cmd, args.apply)
    if args.apply:
        audit_record({'action': 'block', 'backend': 'linux-nftables', 'target': target, 'direction': args.direction,
                  'protocol': args.protocol, 'port': args.port, 'reason': args.reason, 'applied': args.apply})


def nft_lines():
    proc = subprocess.run(['nft', '-a', 'list', 'table', 'inet', NFT_TABLE], text=True, capture_output=True)
    return proc.returncode, proc.stdout, proc.stderr


def linux_list():
    if not linux_nft_available():
        print('nft command not found')
        return 1
    rc, out, err = nft_lines()
    if rc:
        print(f'nft table {NFT_TABLE} not present or unreadable')
        return 1
    print(out.rstrip())
    return 0


def linux_unblock(args):
    target, _version = validate_common(args)
    rc, out, err = nft_lines()
    if rc:
        raise RuntimeError(f'cannot list nft table {NFT_TABLE}: {err.strip()}')
    directions = ['inbound', 'outbound'] if args.direction == 'both' else [args.direction]
    current_chain = None
    removed = 0
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.startswith('chain '):
            current_chain = stripped.split()[1]
            continue
        if current_chain not in directions or 'handle ' not in stripped or target not in stripped:
            continue
        if args.port and f'dport {args.port}' not in stripped:
            continue
        if args.protocol != 'any' and args.protocol not in stripped:
            continue
        handle = stripped.rsplit('handle ', 1)[1].split()[0]
        cmd = ['nft', 'delete', 'rule', 'inet', NFT_TABLE, current_chain, 'handle', handle]
        run(cmd, args.apply)
        removed += 1
    if args.apply:
        audit_record({'action': 'unblock', 'backend': 'linux-nftables', 'target': target, 'direction': args.direction,
                  'protocol': args.protocol, 'port': args.port, 'matched_rules': removed, 'applied': args.apply})
    if not removed:
        print('no matching SentinelDiff nft rules found')


def ps_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def rule_name(target, direction, protocol, port):
    digest = hashlib.sha256(f'{target}|{direction}|{protocol}|{port}'.encode()).hexdigest()[:10]
    return f'{RULE_PREFIX}{direction}-{digest}'



def simplewall_script():
    return str((Path(__file__).resolve().parent / 'SentinelSimplewall.ps1'))


def simplewall_installed():
    return Path(r'C:\Program Files\simplewall\simplewall.exe').exists()


def windows_backend(args):
    backend = getattr(args, 'windows_backend', 'auto')
    if backend == 'auto':
        return 'simplewall' if simplewall_installed() else 'defender'
    return backend


def simplewall_command(args, action):
    cmd = ['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', simplewall_script(), action,
           '-Target', args.target, '-Direction', args.direction, '-Protocol', args.protocol, '-Reason', args.reason]
    if args.port:
        cmd += ['-Port', str(args.port)]
    if args.apply:
        cmd.append('-Apply')
    if getattr(args, 'confirm_policy', False):
        cmd.append('-ConfirmPolicy')
    if getattr(args, 'allow_private', False):
        cmd.append('-AllowPrivate')
    return cmd


def windows_simplewall_block(args):
    target, _version = validate_common(args)
    args.target = target
    run(simplewall_command(args, 'block'), args.apply)
    if args.apply:
        audit_record({'action': 'block', 'backend': 'windows-simplewall-wfp', 'target': target, 'direction': args.direction,
                      'protocol': args.protocol, 'port': args.port, 'reason': args.reason, 'applied': args.apply})


def windows_simplewall_unblock(args):
    target, _version = validate_common(args)
    args.target = target
    run(simplewall_command(args, 'unblock'), args.apply)
    if args.apply:
        audit_record({'action': 'unblock', 'backend': 'windows-simplewall-wfp', 'target': target, 'direction': args.direction,
                      'protocol': args.protocol, 'port': args.port, 'applied': args.apply})

def windows_block(args):
    target, _version = validate_common(args)
    directions = ['Inbound', 'Outbound'] if args.direction == 'both' else [args.direction.capitalize()]
    for direction in directions:
        name = rule_name(target, direction.lower(), args.protocol, args.port or 0)
        cmd = f"New-NetFirewallRule -DisplayName {ps_quote(name)} -Direction {direction} -Action Block -RemoteAddress {ps_quote(target)}"
        if args.protocol != 'any':
            cmd += f" -Protocol {args.protocol.upper()}"
            if args.port:
                port_parameter = 'LocalPort' if direction == 'Inbound' else 'RemotePort'
                cmd += f" -{port_parameter} {args.port}"
        if args.reason:
            cmd += f" -Description {ps_quote(args.reason[:240])}"
        run(['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', cmd], args.apply)
    if args.apply:
        audit_record({'action': 'block', 'backend': 'windows-defender-firewall', 'target': target, 'direction': args.direction,
                  'protocol': args.protocol, 'port': args.port, 'reason': args.reason, 'applied': args.apply})


def windows_unblock(args):
    target, _version = validate_common(args)
    directions = ['inbound', 'outbound'] if args.direction == 'both' else [args.direction]
    for direction in directions:
        name = rule_name(target, direction, args.protocol, args.port or 0)
        cmd = f"Remove-NetFirewallRule -DisplayName {ps_quote(name)} -ErrorAction SilentlyContinue"
        run(['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', cmd], args.apply)
    if args.apply:
        audit_record({'action': 'unblock', 'backend': 'windows-defender-firewall', 'target': target, 'direction': args.direction,
                  'protocol': args.protocol, 'port': args.port, 'applied': args.apply})


def windows_list():
    cmd = "Get-NetFirewallRule -DisplayName 'SentinelDiff-*' -ErrorAction SilentlyContinue | Select-Object DisplayName,Direction,Action,Enabled | Format-Table -AutoSize"
    subprocess.run(['powershell.exe', '-NoProfile', '-Command', cmd], check=False)
    return 0


def windows_status():
    cmd = "(Get-Service mpssvc).Status; (Get-NetFirewallProfile | Select-Object Name,Enabled | Format-Table -AutoSize | Out-String)"
    subprocess.run(['powershell.exe', '-NoProfile', '-Command', cmd], check=False)
    return 0


def linux_status():
    print(f'nftables: {shutil.which("nft") or "missing"}')
    print(f'firewalld: {shutil.which("firewall-cmd") or "missing"}')
    print(f'firehol: {shutil.which("firehol") or "missing"}')
    if linux_nft_available():
        subprocess.run(['nft', 'list', 'table', 'inet', NFT_TABLE], check=False)
    return 0



def load_actionable_items(path):
    try:
        payload = json.loads(Path(path).read_text(encoding='utf-8'))
    except Exception as exc:
        raise ValueError(f'cannot read actionable report {path}: {exc}') from exc
    items = payload.get('actionables')
    if not isinstance(items, list):
        raise ValueError('actionable report does not contain an actionables list')
    return payload, items


def print_actionable_summary(path, limit):
    payload, items = load_actionable_items(path)
    print(json.dumps({
        'report': str(path), 'generated_ts': payload.get('generated_ts'), 'count': len(items),
        'items': [{
            'index': i, 'classification': x.get('classification'), 'severity': x.get('severity'),
            'target': x.get('target'), 'direction': x.get('direction'), 'port': x.get('port'),
            'process': (x.get('process') or {}).get('name'), 'recommended_action': x.get('recommended_action'),
            'reason': x.get('reason')
        } for i, x in enumerate(items[:limit])]
    }, indent=2, sort_keys=True))
    return 0


def args_from_actionable(item, args):
    return argparse.Namespace(
        target=item.get('target'), direction=item.get('direction') or 'outbound',
        protocol=item.get('protocol') or 'tcp', port=item.get('port'),
        reason=(item.get('reason') or 'SentinelDiff actionable response')[:240],
        apply=bool(args.apply), allow_private=bool(args.allow_private), force=bool(args.force),
        windows_backend=getattr(args, 'windows_backend', 'auto')
    )


def act_on_actionable(args):
    _payload, items = load_actionable_items(args.file)
    item = None
    if args.finding_key:
        for x in items:
            if x.get('finding_key') == args.finding_key:
                item = x; break
    elif args.index is not None:
        if 0 <= args.index < len(items):
            item = items[args.index]
    if not item:
        raise ValueError('actionable not found; use actionables --file REPORT to list indexes')
    if item.get('recommended_action') == 'do_not_block_management_endpoint' and not args.force:
        raise ValueError('management-sensitive actionable requires explicit --force and an out-of-band recovery plan')
    if not item.get('actionable') and not args.force:
        raise ValueError('finding is not marked actionable; use investigation workflow or explicit --force')
    policy = item.get('policy_confirmation') or {}
    if args.apply:
        if not args.confirm_policy:
            raise ValueError('refusing to apply an actionable without --confirm-policy; review AGENTS-policy-runtime.md evidence workflow first')
        if not policy.get('policy_compliant'):
            raise ValueError('actionable is not policy-compliant or predates policy confirmation; rerun routine_analysis.py and re-review before applying')
    print(json.dumps({
        'selected_actionable': {
            'classification': item.get('classification'), 'confidence': item.get('classification_confidence'),
            'target': item.get('target'), 'direction': item.get('direction'), 'port': item.get('port'),
            'process': (item.get('process') or {}).get('name'), 'reason': item.get('reason'),
            'event_ids': item.get('event_ids'),
        }, 'policy_confirmation': policy, 'confirm_policy': bool(args.confirm_policy),
        'unblock': bool(args.unblock), 'apply': bool(args.apply)
    }, indent=2, sort_keys=True))
    opargs = args_from_actionable(item, args)
    if IS_WINDOWS:
        backend = windows_backend(opargs)
        if args.unblock:
            windows_simplewall_unblock(opargs) if backend == 'simplewall' else windows_unblock(opargs)
        else:
            windows_simplewall_block(opargs) if backend == 'simplewall' else windows_block(opargs)
    else:
        linux_unblock(opargs) if args.unblock else linux_block(opargs)
    return 0

def severity_rank(value):
    return {'trace': 0, 'info': 1, 'notice': 2, 'warning': 3, 'critical': 4}.get(value, 0)


def candidates(args):
    db = sqlite3.connect(args.db)
    db.row_factory = sqlite3.Row
    minrank = severity_rank(args.min_severity)
    rows = db.execute("""select id,ts,event,severity,json from events
        where event in ('novel_remote_activity','novel_inbound_peer_activity','unattributed_remote_activity','outbound_new')
        order by id desc limit ?""", (max(args.limit * 4, args.limit),)).fetchall()

    ssh_client = None
    conn = os.environ.get('SSH_CONNECTION', '').split()
    if conn:
        ssh_client = conn[0]

    grouped = {}
    for row in rows:
        if severity_rank(row['severity']) < minrank:
            continue
        payload = load_json(row['json'])
        sock = payload.get('socket') or {}
        remote = sock.get('remote') or ''
        host, peer_port = split_endpoint(remote)
        if not host:
            continue
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            continue

        direction = sock.get('direction') or ('inbound' if 'inbound' in row['event'] else 'outbound')
        if direction not in ('inbound', 'outbound'):
            direction = 'outbound'
        local = sock.get('local') or ''
        _local_host, local_port = split_endpoint(local)
        protocol = str(sock.get('protocol') or 'tcp').lower()
        # For inbound traffic the remote port is usually an ephemeral client port.
        # A useful firewall rule normally protects the local service port instead.
        block_port = local_port if direction == 'inbound' else peer_port
        proc = sock.get('process') or {}
        proc_key = proc.get('exe_sha256') or proc.get('exe') or proc.get('name') or 'unknown'
        key = (str(ip), direction, protocol, block_port or 0, proc_key)
        reason = f"SentinelDiff event {row['id']} {row['event']} process={proc.get('name') or 'unknown'}"
        command = [sys.executable, str(Path(__file__).resolve()), 'block', '--target', str(ip),
                   '--direction', direction, '--protocol', protocol, '--reason', reason]
        if block_port:
            command += ['--port', str(block_port)]

        management_risk = bool(
            (ssh_client and str(ip) == ssh_client) or
            (proc.get('name') or '').lower().startswith(('sshd', 'sshguard')) or
            (direction == 'inbound' and block_port in (22, 3389, 5985, 5986))
        )
        scope = 'private' if ip_is_private_use(ip) else ('loopback' if ip.is_loopback else ('link_local' if ip.is_link_local else 'public'))
        item = {'event_ids': [row['id']], 'ts': row['ts'], 'event': row['event'], 'severity': row['severity'],
                'target': str(ip), 'target_scope': scope, 'port': block_port or None,
                'observed_peer_port': peer_port or None, 'observed_local_port': local_port or None,
                'protocol': protocol, 'direction': direction, 'process': proc, 'remote': remote, 'local': local,
                'reason': reason, 'dry_run_command': command, 'apply_requires': '--apply',
                'management_risk': management_risk,
                'recommended_action': 'do_not_block_management_endpoint' if management_risk else 'review_required'}
        if key in grouped:
            grouped[key]['event_ids'].append(row['id'])
            if severity_rank(row['severity']) > severity_rank(grouped[key]['severity']):
                grouped[key]['severity'] = row['severity']
        else:
            grouped[key] = item

    out = list(grouped.values())[:args.limit]
    print(json.dumps({'database': args.db, 'candidate_count': len(out), 'candidates': out,
                      'note': 'Inbound candidate ports are local service ports; observed ephemeral peer ports are evidence, not default firewall match criteria.'},
                     indent=2, sort_keys=True))
    return 0


def add_block_args(ap):
    ap.add_argument('--target', required=True, help='remote IP or CIDR to block; hostnames are deliberately not accepted')
    ap.add_argument('--direction', default='outbound', choices=['inbound', 'outbound', 'both'])
    ap.add_argument('--protocol', default='tcp', choices=['any', 'tcp', 'udp'])
    ap.add_argument('--port', type=int)
    ap.add_argument('--reason', default='manual SentinelDiff response')
    ap.add_argument('--apply', action='store_true', help='execute; omitted means dry-run')
    ap.add_argument('--confirm-policy', action='store_true', help='required with --apply: confirms the AGENTS-policy manual evidence review was completed')
    ap.add_argument('--allow-private', action='store_true')
    ap.add_argument('--force', action='store_true')
    ap.add_argument('--windows-backend', default='auto', choices=['auto', 'simplewall', 'defender'],
                    help='Windows enforcement backend; auto prefers simplewall when installed')


def main():
    ap = argparse.ArgumentParser(description='SentinelDiff firewall response helper')
    sub = ap.add_subparsers(dest='action', required=True)
    sp = sub.add_parser('status')
    sp.add_argument('--windows-backend', default='auto', choices=['auto', 'simplewall', 'defender'])
    lp = sub.add_parser('list')
    lp.add_argument('--windows-backend', default='auto', choices=['auto', 'simplewall', 'defender'])
    bp = sub.add_parser('block')
    add_block_args(bp)
    up = sub.add_parser('unblock')
    add_block_args(up)
    al = sub.add_parser('actionables', help='list actionables produced by routine_analysis.py')
    al.add_argument('--file', required=True)
    al.add_argument('--limit', type=int, default=30)
    fa = sub.add_parser('from-actionable', help='dry-run/apply firewall operation selected from a routine_analysis actionable report')
    fa.add_argument('--file', required=True)
    fa.add_argument('--index', type=int, default=0)
    fa.add_argument('--finding-key')
    fa.add_argument('--unblock', action='store_true')
    fa.add_argument('--apply', action='store_true')
    fa.add_argument('--confirm-policy', action='store_true', help='required with --apply: confirms the AGENTS-policy manual evidence review was completed')
    fa.add_argument('--allow-private', action='store_true')
    fa.add_argument('--force', action='store_true')
    fa.add_argument('--windows-backend', default='auto', choices=['auto', 'simplewall', 'defender'])
    cp = sub.add_parser('candidates')
    cp.add_argument('--db', required=True)
    cp.add_argument('--limit', type=int, default=100)
    cp.add_argument('--min-severity', default='notice', choices=['trace', 'info', 'notice', 'warning', 'critical'])
    args = ap.parse_args()

    try:
        if args.action in ('block', 'unblock') and getattr(args, 'apply', False) and not getattr(args, 'confirm_policy', False):
            raise ValueError('refusing to apply firewall changes without --confirm-policy; complete the AGENTS-policy manual evidence review first')
        if args.action == 'actionables':
            return print_actionable_summary(args.file, args.limit)
        if args.action == 'from-actionable':
            return act_on_actionable(args)
        if args.action == 'candidates':
            return candidates(args)
        if IS_WINDOWS:
            backend = windows_backend(args)
            if args.action == 'status':
                if backend == 'simplewall':
                    subprocess.run(['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', simplewall_script(), 'status'], check=False)
                    return 0
                return windows_status()
            if args.action == 'list':
                if backend == 'simplewall':
                    subprocess.run(['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', simplewall_script(), 'list'], check=False)
                    return 0
                return windows_list()
            if args.action == 'block':
                if backend == 'simplewall':
                    windows_simplewall_block(args)
                else:
                    windows_block(args)
            elif args.action == 'unblock':
                if backend == 'simplewall':
                    windows_simplewall_unblock(args)
                else:
                    windows_unblock(args)
        else:
            if args.action == 'status':
                return linux_status()
            if args.action == 'list':
                return linux_list()
            if args.action == 'block':
                linux_block(args)
            elif args.action == 'unblock':
                linux_unblock(args)
        if args.action in ('block', 'unblock') and not args.apply:
            print('dry-run only; repeat with --apply after human/AI review')
        return 0
    except (ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
