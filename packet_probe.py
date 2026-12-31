#!/usr/bin/env python3
"""Single-packet probe for SentinelDiff novelty events.

Linux uses a bounded AF_PACKET capture and parses the first packet matching a
reviewed endpoint. Windows can optionally use the built-in pktmon driver and
returns its decoded tcpdump-like excerpt. The probe captures only one packet,
truncates payload bytes, and is intended for manual/controlled forensic review.
"""
import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

UTC = dt.timezone.utc
ETH_P_ALL = 0x0003
TLS_CONTENT_TYPES = {20: 'change_cipher_spec', 21: 'alert', 22: 'handshake', 23: 'application_data', 24: 'heartbeat'}
TLS_HANDSHAKES = {0: 'hello_request', 1: 'client_hello', 2: 'server_hello', 4: 'new_session_ticket', 8: 'encrypted_extensions', 11: 'certificate', 12: 'server_key_exchange', 13: 'certificate_request', 14: 'server_hello_done', 15: 'certificate_verify', 16: 'client_key_exchange', 20: 'finished'}


def nowiso():
    return dt.datetime.now(UTC).isoformat(timespec='milliseconds')


def ascii_preview(data):
    return ''.join(chr(x) if 32 <= x < 127 else '.' for x in data)


def mac_text(data):
    return ':'.join(f'{x:02x}' for x in data)


def parse_tcp_options(data):
    out = []
    pos = 0
    while pos < len(data):
        kind = data[pos]
        if kind == 0:
            out.append({'kind': 0, 'name': 'eol'})
            break
        if kind == 1:
            out.append({'kind': 1, 'name': 'nop'})
            pos += 1
            continue
        if pos + 1 >= len(data):
            out.append({'kind': kind, 'malformed': 'missing_length'})
            break
        length = data[pos + 1]
        if length < 2 or pos + length > len(data):
            out.append({'kind': kind, 'malformed': 'bad_length', 'length': length})
            break
        value = data[pos + 2:pos + length]
        row = {'kind': kind, 'length': length, 'value_hex': value.hex()}
        if kind == 2 and len(value) == 2:
            row.update(name='mss', mss=struct.unpack('!H', value)[0])
        elif kind == 3 and len(value) == 1:
            row.update(name='window_scale', shift=value[0])
        elif kind == 4:
            row['name'] = 'sack_permitted'
        elif kind == 5:
            row['name'] = 'sack'
        elif kind == 8 and len(value) == 8:
            row.update(name='timestamps', tsval=struct.unpack('!I', value[:4])[0], tsecr=struct.unpack('!I', value[4:])[0])
        else:
            row['name'] = 'unknown'
        out.append(row)
        pos += length
    return out


def parse_tls_client_hello(body, tls):
    try:
        pos = 0
        if len(body) < 34:
            return
        pos += 2 + 32
        sid_len = body[pos]
        pos += 1 + sid_len
        if pos + 2 > len(body):
            tls['client_hello_truncated'] = 'cipher_suites'
            return
        cs_len = struct.unpack('!H', body[pos:pos + 2])[0]
        pos += 2 + cs_len
        if pos >= len(body):
            tls['client_hello_truncated'] = 'compression_methods'
            return
        comp_len = body[pos]
        pos += 1 + comp_len
        if pos + 2 > len(body):
            tls['client_hello_truncated'] = 'extensions_length'
            return
        ext_len = struct.unpack('!H', body[pos:pos + 2])[0]
        pos += 2
        end = min(len(body), pos + ext_len)
        names = []
        while pos + 4 <= end:
            etype, elen = struct.unpack('!HH', body[pos:pos + 4])
            pos += 4
            edata = body[pos:min(pos + elen, end)]
            names.append(etype)
            if etype == 0 and len(edata) >= 5:
                try:
                    lp = 2
                    while lp + 3 <= len(edata):
                        name_type = edata[lp]
                        nlen = struct.unpack('!H', edata[lp + 1:lp + 3])[0]
                        lp += 3
                        name = edata[lp:lp + nlen]
                        lp += nlen
                        if name_type == 0 and name:
                            try:
                                tls['sni'] = name.decode('idna')
                            except Exception:
                                tls['sni'] = name.decode('ascii', 'replace')
                            break
                except Exception:
                    pass
            pos += elen
        tls['extension_types'] = names
    except Exception as e:
        tls['client_hello_parse_error'] = type(e).__name__


def parse_tls(payload):
    if len(payload) < 5:
        return None
    content_type = payload[0]
    if content_type not in TLS_CONTENT_TYPES or payload[1] != 3:
        return None
    record_len = struct.unpack('!H', payload[3:5])[0]
    tls = {
        'content_type': TLS_CONTENT_TYPES[content_type],
        'content_type_id': content_type,
        'record_version_hex': payload[1:3].hex(),
        'record_length': record_len,
        'record_truncated': max(0, len(payload) - 5) < record_len,
    }
    if content_type == 22 and len(payload) >= 9:
        hs_type = payload[5]
        hs_len = int.from_bytes(payload[6:9], 'big')
        tls['handshake_type'] = TLS_HANDSHAKES.get(hs_type, 'unknown')
        tls['handshake_type_id'] = hs_type
        tls['handshake_length'] = hs_len
        tls['handshake_truncated'] = max(0, len(payload) - 9) < hs_len
        if hs_type == 1:
            parse_tls_client_hello(payload[9:9 + hs_len], tls)
    return tls


def parse_quic(payload):
    if not payload:
        return None
    first = payload[0]
    out = {'first_byte_hex': f'{first:02x}'}
    if first & 0x80:
        if len(payload) < 7:
            out['possible'] = True
            out['truncated'] = True
            return out
        packet_types = {0: 'initial', 1: 'zero_rtt', 2: 'handshake', 3: 'retry'}
        out.update({
            'possible': True,
            'header_form': 'long',
            'packet_type': packet_types.get((first & 0x30) >> 4, 'unknown'),
            'version_hex': payload[1:5].hex(),
        })
        pos = 5
        dcid_len = payload[pos]
        pos += 1
        if pos + dcid_len + 1 > len(payload):
            out['truncated'] = True
            return out
        out['dcid_hex'] = payload[pos:pos + dcid_len].hex()
        pos += dcid_len
        scid_len = payload[pos]
        pos += 1
        if pos + scid_len > len(payload):
            out['truncated'] = True
            return out
        out['scid_hex'] = payload[pos:pos + scid_len].hex()
    else:
        out.update({'possible': True, 'header_form': 'short_or_non_quic'})
    return out


def parse_ip_packet(frame):
    original_len = len(frame)
    l2 = {}
    pos = 0
    ethertype = None
    if len(frame) >= 14:
        ethertype = struct.unpack('!H', frame[12:14])[0]
        if ethertype in (0x0800, 0x86DD, 0x8100, 0x88A8):
            l2 = {'destination_mac': mac_text(frame[0:6]), 'source_mac': mac_text(frame[6:12]), 'ethertype_hex': f'{ethertype:04x}'}
            pos = 14
            while ethertype in (0x8100, 0x88A8) and len(frame) >= pos + 4:
                ethertype = struct.unpack('!H', frame[pos + 2:pos + 4])[0]
                pos += 4
            l2['final_ethertype_hex'] = f'{ethertype:04x}'
    if len(frame) > pos and frame[pos] >> 4 in (4, 6) and ethertype not in (0x0800, 0x86DD):
        ethertype = 0x0800 if frame[pos] >> 4 == 4 else 0x86DD
    if ethertype == 0x0800:
        if len(frame) < pos + 20:
            return None
        vihl = frame[pos]
        ihl = (vihl & 0x0F) * 4
        if ihl < 20 or len(frame) < pos + ihl:
            return None
        total_len = struct.unpack('!H', frame[pos + 2:pos + 4])[0]
        ident = struct.unpack('!H', frame[pos + 4:pos + 6])[0]
        flags_frag = struct.unpack('!H', frame[pos + 6:pos + 8])[0]
        proto = frame[pos + 9]
        end = min(len(frame), pos + total_len) if total_len else len(frame)
        ip = {
            'version': 4, 'header_length': ihl, 'dscp': frame[pos + 1] >> 2,
            'ecn': frame[pos + 1] & 3, 'total_length': total_len, 'identification': ident,
            'flags': {'reserved': bool(flags_frag & 0x8000), 'dont_fragment': bool(flags_frag & 0x4000), 'more_fragments': bool(flags_frag & 0x2000)},
            'fragment_offset': flags_frag & 0x1FFF, 'ttl': frame[pos + 8], 'protocol_number': proto,
            'header_checksum_hex': frame[pos + 10:pos + 12].hex(),
            'source': str(ipaddress.IPv4Address(frame[pos + 12:pos + 16])),
            'destination': str(ipaddress.IPv4Address(frame[pos + 16:pos + 20])),
        }
        tpos = pos + ihl
    elif ethertype == 0x86DD:
        if len(frame) < pos + 40:
            return None
        payload_len = struct.unpack('!H', frame[pos + 4:pos + 6])[0]
        proto = frame[pos + 6]
        ip = {
            'version': 6, 'traffic_class': ((frame[pos] & 0x0F) << 4) | (frame[pos + 1] >> 4),
            'flow_label': ((frame[pos + 1] & 0x0F) << 16) | struct.unpack('!H', frame[pos + 2:pos + 4])[0],
            'payload_length': payload_len, 'next_header': proto, 'hop_limit': frame[pos + 7],
            'source': str(ipaddress.IPv6Address(frame[pos + 8:pos + 24])),
            'destination': str(ipaddress.IPv6Address(frame[pos + 24:pos + 40])),
        }
        end = min(len(frame), pos + 40 + payload_len)
        tpos = pos + 40
        # Skip common fixed-length extension headers when present.
        while proto in (0, 43, 60) and len(frame) >= tpos + 2:
            nxt = frame[tpos]
            ext_len = (frame[tpos + 1] + 1) * 8
            tpos += ext_len
            proto = nxt
            ip['final_next_header'] = proto
    else:
        return None

    row = {'l2': l2, 'ip': ip, 'captured_frame_length': original_len}
    payload = b''
    if proto == 6 and len(frame) >= tpos + 20:
        src_port, dst_port, seq, ack, off_flags, window, checksum, urgent = struct.unpack('!HHIIHHHH', frame[tpos:tpos + 20])
        data_offset = ((off_flags >> 12) & 0xF) * 4
        flags_val = off_flags & 0x1FF
        names = []
        for bit, name in ((0x100, 'NS'), (0x080, 'CWR'), (0x040, 'ECE'), (0x020, 'URG'), (0x010, 'ACK'), (0x008, 'PSH'), (0x004, 'RST'), (0x002, 'SYN'), (0x001, 'FIN')):
            if flags_val & bit:
                names.append(name)
        options = frame[tpos + 20:min(tpos + data_offset, end)] if data_offset >= 20 else b''
        pstart = tpos + data_offset
        payload = frame[pstart:end] if pstart <= end else b''
        row['tcp'] = {
            'source_port': src_port, 'destination_port': dst_port, 'sequence': seq, 'acknowledgement': ack,
            'data_offset_bytes': data_offset, 'flags': names, 'flags_hex': f'{flags_val:x}',
            'window': window, 'checksum_hex': f'{checksum:04x}', 'urgent_pointer': urgent,
            'options': parse_tcp_options(options), 'options_hex': options.hex(),
        }
        row['transport_protocol'] = 'tcp'
    elif proto == 17 and len(frame) >= tpos + 8:
        src_port, dst_port, udp_len, checksum = struct.unpack('!HHHH', frame[tpos:tpos + 8])
        payload = frame[tpos + 8:min(end, tpos + udp_len)] if udp_len >= 8 else b''
        row['udp'] = {'source_port': src_port, 'destination_port': dst_port, 'length': udp_len, 'checksum_hex': f'{checksum:04x}'}
        row['transport_protocol'] = 'udp'
    else:
        row['transport_protocol'] = str(proto)
    row['payload'] = {
        'captured_length': len(payload),
        'sha256': hashlib.sha256(payload).hexdigest() if payload else None,
    }
    row['_payload_bytes'] = payload
    if payload:
        tls = parse_tls(payload)
        if tls:
            row['tls'] = tls
        quic = parse_quic(payload) if row.get('transport_protocol') == 'udp' else None
        if quic:
            row['quic'] = quic
    return row


def packet_matches(row, host, port, protocol, direction):
    ip = row.get('ip') or {}
    trans = row.get(row.get('transport_protocol') or '') or {}
    if protocol and protocol != 'any' and row.get('transport_protocol') != protocol:
        return False
    src, dst = ip.get('source'), ip.get('destination')
    sp, dp = trans.get('source_port'), trans.get('destination_port')
    host = str(host or '')
    port = int(port or 0)
    if direction == 'inbound':
        return (not host or src == host) and (not port or sp == port)
    if direction == 'outbound':
        return (not host or dst == host) and (not port or dp == port)
    return (not host or host in (src, dst)) and (not port or port in (sp, dp))


def finish_packet(row, max_payload):
    payload = row.pop('_payload_bytes', b'')
    truncated = len(payload) > max_payload
    sample = payload[:max_payload]
    row['payload'].update({
        'sample_length': len(sample),
        'sample_truncated': truncated,
        'hex': sample.hex(),
        'ascii': ascii_preview(sample),
    })
    return row


def linux_probe(args):
    result = base_result(args, 'linux_af_packet')
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        sock.settimeout(0.5)
    except Exception as e:
        result.update(status='error', error=type(e).__name__ + ': ' + str(e),
                      hint='AF_PACKET requires root/CAP_NET_RAW on Linux')
        return result
    deadline = time.time() + args.timeout
    try:
        while time.time() < deadline:
            try:
                frame, _addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            row = parse_ip_packet(frame)
            if row and packet_matches(row, args.host, args.port, args.protocol, args.direction):
                result['status'] = 'captured'
                result['packet'] = finish_packet(row, args.max_payload_bytes)
                return result
        result['status'] = 'timeout'
        result['hint'] = 'no matching packet arrived before the bounded timeout; the original packet cannot be reconstructed retroactively'
        return result
    finally:
        try:
            sock.close()
        except Exception:
            pass


def base_result(args, method):
    return {
        'ts': nowiso(), 'tool': 'sentineldiff-packet-probe', 'status': 'started',
        'platform': platform.system(), 'capture_method': method,
        'trigger': {'host': args.host, 'port': args.port, 'protocol': args.protocol, 'direction': args.direction},
        'privacy': {'single_packet_only': True, 'max_payload_bytes': args.max_payload_bytes},
    }


def run_cmd(cmd, timeout=10):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)


def pktmon_has_filters():
    proc = run_cmd(['pktmon', 'filter', 'list'], timeout=10)
    text = proc.stdout or ''
    if proc.returncode != 0:
        return None, text
    meaningful = [x for x in text.splitlines() if x.strip() and 'Name' not in x and '-' not in x.strip()[:3]]
    return bool(meaningful), text


def extract_pktmon_excerpt(text, host, port):
    lines = text.splitlines()
    needle_host = str(host or '')
    needle_port = f'.{int(port)}' if port else ''
    for i, line in enumerate(lines):
        if needle_host and needle_host not in line:
            continue
        if needle_port and needle_port not in line and f':{int(port)}' not in line:
            continue
        if 'Flags [' in line or 'UDP,' in line or 'length' in line:
            return '\n'.join(lines[max(0, i - 2):min(len(lines), i + 8)])[:5000]
    return '\n'.join(lines[:80])[:5000]


def windows_probe(args):
    result = base_result(args, 'windows_pktmon')
    if not shutil.which('pktmon'):
        result.update(status='unsupported', error='pktmon_not_found')
        return result
    if not args.allow_windows_pktmon:
        result.update(status='disabled', error='windows_pktmon_requires_explicit_enable',
                      manual_commands=[
                          f'pktmon filter add SentinelDiffProbe -i {args.host} -t {args.protocol.upper()} -p {args.port}',
                          'pktmon start --capture --pkt-size 256 --comp nics --file-name SentinelDiffProbe.etl',
                          'pktmon stop',
                          'pktmon etl2txt SentinelDiffProbe.etl --verbose 3 --hex',
                      ])
        return result
    existing, filter_text = pktmon_has_filters()
    if existing is None:
        result.update(status='error', error='pktmon_filter_list_failed', detail=filter_text[-1000:])
        return result
    if existing:
        result.update(status='refused', error='existing_pktmon_filters_present',
                      hint='not altering pre-existing packet-monitor filters; capture manually after review')
        return result
    temp = Path(tempfile.mkdtemp(prefix='sentineldiff-pktmon-'))
    etl = temp / 'probe.etl'
    txt = temp / 'probe.txt'
    filt = f'SentinelDiffProbe-{os.getpid()}'
    try:
        add = run_cmd(['pktmon', 'filter', 'add', filt, '-i', str(args.host), '-t', args.protocol.upper(), '-p', str(args.port)], timeout=10)
        if add.returncode != 0:
            result.update(status='error', error='pktmon_filter_add_failed', detail=(add.stdout or '')[-1000:])
            return result
        start = run_cmd(['pktmon', 'start', '--capture', '--pkt-size', str(max(128, args.max_payload_bytes + 96)), '--comp', 'nics', '--file-name', str(etl)], timeout=10)
        if start.returncode != 0:
            result.update(status='error', error='pktmon_start_failed', detail=(start.stdout or '')[-1000:])
            return result
        time.sleep(max(1, args.timeout))
        run_cmd(['pktmon', 'stop'], timeout=10)
        conv = run_cmd(['pktmon', 'etl2txt', str(etl), '--out', str(txt), '--verbose', '3', '--hex'], timeout=30)
        if conv.returncode != 0 or not txt.is_file():
            result.update(status='error', error='pktmon_format_failed', detail=(conv.stdout or '')[-1000:])
            return result
        text = txt.read_text(errors='replace')
        excerpt = extract_pktmon_excerpt(text, args.host, args.port)
        if excerpt.strip():
            result['status'] = 'captured_or_decoded'
            result['packet'] = {'decoded_excerpt': excerpt, 'format': 'pktmon_etl2txt_verbose_hex'}
        else:
            result['status'] = 'timeout'
        return result
    except Exception as e:
        result.update(status='error', error=type(e).__name__ + ': ' + str(e))
        return result
    finally:
        try:
            run_cmd(['pktmon', 'stop'], timeout=5)
        except Exception:
            pass
        try:
            # Automated use is allowed only when no filters existed before the probe.
            run_cmd(['pktmon', 'filter', 'remove'], timeout=5)
        except Exception:
            pass
        try:
            if etl.exists():
                etl.unlink()
            if txt.exists():
                txt.unlink()
            temp.rmdir()
        except Exception:
            pass


def probe(args):
    system = platform.system().lower()
    if system == 'linux':
        return linux_probe(args)
    if system == 'windows':
        return windows_probe(args)
    result = base_result(args, 'unsupported')
    result.update(status='unsupported', error='unsupported_platform')
    return result


def main():
    ap = argparse.ArgumentParser(description='Capture and decode one packet for a SentinelDiff endpoint')
    ap.add_argument('--host', required=True)
    ap.add_argument('--port', type=int, required=True)
    ap.add_argument('--protocol', choices=['tcp', 'udp', 'any'], default='tcp')
    ap.add_argument('--direction', choices=['outbound', 'inbound', 'any'], default='outbound')
    ap.add_argument('--timeout', type=float, default=8.0)
    ap.add_argument('--max-payload-bytes', type=int, default=256)
    ap.add_argument('--out')
    ap.add_argument('--allow-windows-pktmon', action='store_true', help='allow temporary machine-wide pktmon capture when no filters are already active')
    args = ap.parse_args()
    result = probe(args)
    line = json.dumps(result, sort_keys=True, separators=(',', ':'))
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open('a', encoding='utf-8') as f:
            f.write(line + '\n')
    print(line)
    return 0 if result.get('status') in ('captured', 'captured_or_decoded') else 2


if __name__ == '__main__':
    raise SystemExit(main())
