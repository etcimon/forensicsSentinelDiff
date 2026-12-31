#!/usr/bin/env python3
"""Passive running-process integrity validation.

Linux uses package-manager provenance where available (RPM exact file digests or
Debian md5sums). Windows uses Authenticode rather than package equivalence.
Memory validation is limited to safe userland-visible execution artifacts and
memory maps; it is not raw kernel-memory introspection.
"""
import datetime as dt
import hashlib
import os
import platform
import re
import stat
import subprocess
import tempfile
import json
import mmap
from pathlib import Path

try:
    import psutil
except Exception:
    psutil = None

UTC = dt.timezone.utc
_PACKAGE_VALIDATION_CACHE = {}
_FILE_DIGEST_CACHE = {}
_FILE_DIGEST_CACHE_MAX = 8192
_WINDOWS_SIGNATURE_CACHE = {}
_WINDOWS_SIGNATURE_CACHE_MAX = 4096


def nowiso():
    return dt.datetime.now(UTC).isoformat(timespec='milliseconds')


def run(argv, timeout=6):
    try:
        r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding='utf-8', errors='replace', timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except Exception as e:
        return -1, '', type(e).__name__ + ':' + str(e)


def file_digest(path, algorithm='sha256'):
    try:
        st = os.stat(path)
        algorithm = algorithm or 'sha256'
        cache_key = (str(path), algorithm, int(st.st_size), int(st.st_mtime_ns), int(getattr(st, 'st_ino', 0) or 0), int(getattr(st, 'st_dev', 0) or 0))
        cached = _FILE_DIGEST_CACHE.get(cache_key)
        if cached:
            return cached
        h = hashlib.new(algorithm)
        with open(path, 'rb') as f:
            if int(st.st_size) >= 1024 * 1024:
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_COPY) as view:
                    h.update(view)
            else:
                for chunk in iter(lambda: f.read(1024 * 1024), b''):
                    h.update(chunk)
        digest = h.hexdigest()
        _FILE_DIGEST_CACHE[cache_key] = digest
        if len(_FILE_DIGEST_CACHE) > _FILE_DIGEST_CACHE_MAX:
            for old_key in list(_FILE_DIGEST_CACHE)[:max(1, _FILE_DIGEST_CACHE_MAX // 4)]:
                _FILE_DIGEST_CACHE.pop(old_key, None)
        return digest
    except Exception:
        return None


def safe_exe(proc):
    try:
        exe = proc.exe()
    except Exception:
        return ''
    return str(exe or '')


def clean_deleted_path(path):
    return re.sub(r'\s+\(deleted\)$', '', str(path or ''))


def rpm_package_file(path):
    rc, out, err = run(['rpm', '-qf', '--dump', path], timeout=8)
    if rc != 0 or not out.strip() or 'not owned' in (out + err).lower():
        return {'owned': False, 'manager': 'rpm'}
    package = ''
    rc2, pkgout, _ = run(['rpm', '-qf', path], timeout=5)
    if rc2 == 0:
        package = pkgout.strip().splitlines()[0] if pkgout.strip() else ''
    wanted = str(Path(path))
    row = None
    for line in out.splitlines():
        parts = line.split()
        if parts and parts[0] == wanted:
            row = parts
            break
    if not row:
        return {'owned': True, 'manager': 'rpm', 'package': package, 'metadata_found': False}
    digest = row[3] if len(row) > 3 else ''
    algorithm = 'sha256' if len(digest) == 64 else ('md5' if len(digest) == 32 else '')
    result = {'owned': True, 'manager': 'rpm', 'package': package, 'metadata_found': True,
              'official_digest': digest, 'digest_algorithm': algorithm,
              'expected_size': int(row[1]) if len(row) > 1 and row[1].isdigit() else None}
    actual = file_digest(path, algorithm or 'sha256') if algorithm else None
    if actual and digest:
        result['actual_digest'] = actual
        result['digest_match'] = actual.lower() == digest.lower()
    try:
        result['actual_size'] = os.path.getsize(path)
        if result.get('expected_size') is not None:
            result['size_match'] = result['actual_size'] == result['expected_size']
    except Exception:
        pass
    vrc, vout, verr = run(['rpm', '-Vf', path], timeout=8)
    verify_lines_all = [x for x in vout.splitlines() if x.strip()]
    verify_lines = []
    for line in verify_lines_all:
        parts = line.split()
        if parts and parts[-1] == wanted:
            verify_lines.append(line)
    result['verify_output'] = verify_lines[:4]
    result['package_other_file_verify_output_count'] = max(0, len(verify_lines_all) - len(verify_lines))
    flags = ''
    for line in verify_lines:
        if line.split() and line.split()[0] and re.match(r'^[SM5DLUGT.]+\s', line):
            flags = line.split()[0]
            break
    result['verify_flags'] = flags
    if flags:
        result['verify_digest_mismatch'] = '5' in flags
        result['verify_size_mismatch'] = 'S' in flags
        result['verify_metadata_mismatch'] = any(c in flags for c in 'MUGD')
    return result


def debian_package_file(path):
    rc, out, err = run(['dpkg', '-S', path], timeout=6)
    if rc != 0 or ':' not in out:
        return {'owned': False, 'manager': 'dpkg'}
    package = out.split(':', 1)[0].strip().split(',')[0].strip()
    result = {'owned': True, 'manager': 'dpkg', 'package': package}
    candidates = [Path('/var/lib/dpkg/info') / (package + '.md5sums')]
    if ':' in package:
        candidates.append(Path('/var/lib/dpkg/info') / (package.split(':', 1)[0] + '.md5sums'))
    rel = str(Path(path)).lstrip('/')
    digest = ''
    for f in candidates:
        try:
            for line in f.read_text(errors='replace').splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[-1] == rel:
                    digest = parts[0]
                    break
        except Exception:
            pass
        if digest:
            break
    result['metadata_found'] = bool(digest)
    if digest:
        actual = file_digest(path, 'md5')
        result.update({'digest_algorithm': 'md5', 'official_digest': digest, 'actual_digest': actual,
                       'digest_match': bool(actual and actual.lower() == digest.lower()),
                       'weakness': 'dpkg md5sums uses legacy MD5 package metadata'})
    return result


def manager_available(name):
    probes = {
        'rpm': ('rpm',), 'dnf': ('rpm',), 'yum': ('rpm',),
        'dpkg': ('dpkg',), 'apt': ('dpkg',), 'apt-get': ('dpkg',),
    }
    return any((Path('/usr/bin') / x).exists() or (Path('/bin') / x).exists() for x in probes.get(str(name or '').lower(), (str(name or '').lower(),)))


def linux_package_validation(path, priority=None):
    priority = [str(x).lower() for x in (priority or []) if x]
    if not priority:
        priority = ['rpm', 'dpkg']
    unsupported = []
    for manager in priority:
        if manager in ('rpm', 'dnf', 'yum'):
            if manager_available('rpm'):
                result = rpm_package_file(path)
                result['requested_manager'] = manager
                result['manager_source'] = 'rpm database' + (' via ' + manager if manager != 'rpm' else '')
                return result
            unsupported.append(manager)
        elif manager in ('dpkg', 'apt', 'apt-get'):
            if manager_available('dpkg'):
                result = debian_package_file(path)
                result['requested_manager'] = manager
                result['manager_source'] = 'dpkg database/md5sums' + (' via ' + manager if manager != 'dpkg' else '')
                return result
            unsupported.append(manager)
        else:
            unsupported.append(manager)
    return {'owned': None, 'manager': 'unavailable', 'requested_manager_priority': priority,
            'unsupported_or_unavailable_managers': unsupported,
            'error': 'no configured supported package manager found'}


def chocolatey_context(path):
    sep = chr(92)
    text = str(path or '').replace('/', sep)
    low = text.lower()
    if sep + 'chocolatey' + sep not in low:
        return {'owned': False, 'manager': 'choco'}
    parts = text.split(sep)
    package = ''
    version = ''
    try:
        lowered = [x.lower() for x in parts]
        if 'lib' in lowered:
            i = lowered.index('lib')
            package = parts[i + 1]
    except Exception:
        pass
    result = {'owned': bool(package), 'manager': 'choco', 'package': package,
              'metadata_found': False, 'verification_method': 'chocolatey package layout metadata only'}
    if package:
        try:
            root = Path('C:' + sep + 'ProgramData' + sep + 'chocolatey' + sep + 'lib') / package
            nuspec = next(root.glob('*.nuspec'), None)
            if nuspec:
                txt = nuspec.read_text(errors='replace')[:20000]
                m = re.search(r'<version>([^<]+)</version>', txt, re.I)
                version = m.group(1).strip() if m else ''
                result.update({'metadata_found': True, 'package_version': version, 'nuspec': str(nuspec),
                               'weakness': 'Chocolatey package metadata does not provide a reliable installed executable digest; use custom checksum tracking'})
        except Exception as e:
            result['error'] = type(e).__name__ + ':' + str(e)
    return result

def windows_signatures(paths):
    unique = sorted({str(x) for x in paths if x})
    if not unique:
        return {}
    cached_out = {}
    missing = []
    for path in unique:
        try:
            st = os.stat(path)
            key = (path, int(st.st_size), int(st.st_mtime_ns), int(getattr(st, 'st_ino', 0) or 0), int(getattr(st, 'st_dev', 0) or 0))
        except Exception:
            key = (path, None, None, None, None)
        cached = _WINDOWS_SIGNATURE_CACHE.get(key)
        if cached is not None:
            row = dict(cached)
            row['cache_hit'] = True
            cached_out[path] = row
        else:
            missing.append((path, key))
    if not missing:
        return cached_out
    unique = sorted(x[0] for x in missing)
    fd, json_path = tempfile.mkstemp(prefix='sigpaths-', suffix='.json')
    os.close(fd)
    try:
        Path(json_path).write_text(json.dumps(unique), encoding='utf-8')
        script = (
            "$paths=Get-Content -Raw -LiteralPath " + json.dumps(json_path) + " | ConvertFrom-Json;"
            "$out=@();foreach($p in $paths){try{$s=Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop;"
            "$out += [pscustomobject]@{Path=$p;Status=[int]$s.Status;StatusText=$s.Status.ToString();StatusMessage=$s.StatusMessage;"
            "SignerSubject=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{$null};"
            "SignerIssuer=if($s.SignerCertificate){$s.SignerCertificate.Issuer}else{$null};"
            "SignerThumbprint=if($s.SignerCertificate){$s.SignerCertificate.Thumbprint}else{$null}}}"
            "catch{$out += [pscustomobject]@{Path=$p;Status=-1;StatusText='Error';StatusMessage=$_.Exception.Message}}};"
            "$out | ConvertTo-Json -Compress -Depth 3"
        )
        rc, out, err = run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', script], timeout=max(10, min(60, len(unique) * 2)))
        if rc != 0 or not out.strip():
            return {p: {'status': 'error', 'error': (err or out)[-500:]} for p in unique}
        data = json.loads(out)
        if isinstance(data, dict):
            data = [data]
        fresh = {str(x.get('Path')): x for x in data if isinstance(x, dict) and x.get('Path')}
        key_by_path = dict(missing)
        for path, row in fresh.items():
            _WINDOWS_SIGNATURE_CACHE[key_by_path.get(path) or (path, None, None, None, None)] = dict(row)
        if len(_WINDOWS_SIGNATURE_CACHE) > _WINDOWS_SIGNATURE_CACHE_MAX:
            for old_key in list(_WINDOWS_SIGNATURE_CACHE)[:max(1, _WINDOWS_SIGNATURE_CACHE_MAX // 4)]:
                _WINDOWS_SIGNATURE_CACHE.pop(old_key, None)
        out_rows = dict(cached_out)
        out_rows.update(fresh)
        return out_rows
    except Exception as e:
        return {p: {'status': 'error', 'error': type(e).__name__ + ':' + str(e)} for p in unique}
    finally:
        try:
            os.unlink(json_path)
        except Exception:
            pass


def linux_memory_maps(pid, exe):
    findings = []
    try:
        lines = Path('/proc/%d/maps' % int(pid)).read_text(errors='replace').splitlines()
    except Exception as e:
        return [], {'error': type(e).__name__ + ':' + str(e)}
    anonymous_exec = []
    memfd_exec = []
    deleted_exec = []
    volatile_exec = []
    for line in lines:
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        perms = parts[1]
        path = parts[5] if len(parts) > 5 else ''
        executable = 'x' in perms
        if not executable:
            continue
        if not path:
            anonymous_exec.append({'range': parts[0], 'perms': perms})
        elif path.startswith('/memfd:'):
            memfd_exec.append({'range': parts[0], 'perms': perms, 'path': path})
        elif path.endswith(' (deleted)'):
            deleted_exec.append({'range': parts[0], 'perms': perms, 'path': path})
        elif path.startswith(('/tmp/', '/var/tmp/', '/dev/shm/')):
            volatile_exec.append({'range': parts[0], 'perms': perms, 'path': path})
    if memfd_exec:
        findings.append({'kind': 'executable_memfd_mapping', 'severity': 'critical', 'count': len(memfd_exec), 'samples': memfd_exec[:4],
                         'meaning': 'code can execute from memory-backed file descriptors without a stable on-disk path'})
    if volatile_exec:
        findings.append({'kind': 'executable_volatile_mapping', 'severity': 'critical', 'count': len(volatile_exec), 'samples': volatile_exec[:4],
                         'meaning': 'code is executable from a user-writable volatile location'})
    if deleted_exec:
        findings.append({'kind': 'deleted_executable_mapping', 'severity': 'warning', 'count': len(deleted_exec), 'samples': deleted_exec[:4],
                         'meaning': 'an executable or library mapping refers to deleted content; it may be normal after an update but requires review'})
    if len(anonymous_exec) >= 4:
        findings.append({'kind': 'anonymous_executable_mappings', 'severity': 'warning', 'count': len(anonymous_exec), 'samples': anonymous_exec[:4],
                         'meaning': 'multiple anonymous executable mappings can be JIT-generated code but are also consistent with injected or unpacked code'})
    return findings, {'anonymous_exec_count': len(anonymous_exec), 'memfd_exec_count': len(memfd_exec),
                      'deleted_exec_count': len(deleted_exec), 'volatile_exec_count': len(volatile_exec)}


def process_list(max_processes, scan_all=True):
    if psutil is None:
        return []
    network_pids = set()
    if not scan_all:
        try:
            network_pids = {int(c.pid) for c in psutil.net_connections(kind='all') if c.pid}
        except Exception:
            network_pids = set()
    rows = []
    for proc in psutil.process_iter(['pid', 'name', 'username']):
        try:
            info = proc.info if isinstance(proc.info, dict) else {}
            rows.append({'pid': proc.pid, 'name': proc.name() or info.get('name'), 'username': info.get('username'),
                         'exe': safe_exe(proc)})
        except Exception:
            pass
    if not scan_all and network_pids:
        rows = [x for x in rows if int(x.get('pid') or 0) in network_pids]
    rows.sort(key=lambda x: (not bool(x.get('exe')), int(x.get('pid') or 0)))
    return rows[:max(1, int(max_processes or 256))]


def scan(settings=None):
    cfg = {
        'enabled': True, 'interval_seconds': 900, 'max_processes': 512,
        'linux_package_validation_enabled': True, 'windows_signature_validation_enabled': True,
        'memory_map_validation_enabled': True, 'scan_all_processes': True,
        'linux_package_manager_priority': ['rpm', 'dpkg'],
        'windows_package_manager_priority': ['choco'],
        'custom_checksum_tracking_enabled': True,
        'custom_checksum_max_file_bytes': 268435456,
        'custom_checksum_roots': ['/opt/', '/home/', '/usr/local/', 'c:/programdata/chocolatey/', 'c:/users/'],
        'custom_checksum_process_names': ['node', 'nodejs', 'bun', 'deno', 'pm2'],
        'memory_map_jit_process_patterns': ['node', 'next-server', 'pm2', 'bun', 'deno', 'java'],
        'max_findings_per_scan': 60,
    }
    if isinstance(settings, dict):
        cfg.update(settings)
    started = nowiso()
    system = platform.system().lower()
    procs = process_list(cfg.get('max_processes'), scan_all=bool(cfg.get('scan_all_processes', True)))
    result = {'ts': started, 'platform': system, 'processes_seen': len(procs), 'processes_scanned': 0,
              'package_verified': 0, 'package_unowned': 0, 'signature_valid': 0, 'signature_not_signed': 0,
              'skipped': 0, 'errors': [], 'findings': [], 'mechanism': {}}
    paths = sorted({clean_deleted_path(p['exe']) for p in procs if p.get('exe') and not p.get('exe').endswith(' (deleted)')})
    sigmap = {}
    if system == 'windows' and cfg.get('windows_signature_validation_enabled', True):
        sigmap = windows_signatures(paths)
        result['mechanism']['windows'] = 'Authenticode signature validation; package checksum equivalence is not applicable'
    elif system == 'linux':
        result['mechanism']['linux'] = 'package-manager file digest comparison plus /proc memory-map validation'
    for p in procs:
        if len(result['findings']) >= int(cfg.get('max_findings_per_scan') or 60):
            result['findings_truncated'] = True
            break
        pid = p.get('pid')
        raw_exe = str(p.get('exe') or '')
        if not raw_exe:
            result['skipped'] += 1
            continue
        if system == 'windows' and not (len(raw_exe) > 2 and raw_exe[1] == ':' or raw_exe.startswith('\\')):
            result['skipped'] += 1
            continue
        if system != 'windows' and not raw_exe.startswith('/'):
            result['skipped'] += 1
            continue
        result['processes_scanned'] += 1
        exe = clean_deleted_path(raw_exe)
        base = {'pid': pid, 'process_name': p.get('name'), 'username': p.get('username'), 'exe': raw_exe, 'exe_path': exe}
        validation_exe = os.path.realpath(exe) if system != 'windows' else exe
        exists = Path(validation_exe).is_file()
        if raw_exe.endswith(' (deleted)') or not exists:
            result['findings'].append({**base, 'kind': 'deleted_or_missing_executable', 'severity': 'warning',
                'meaning': 'the running executable no longer exists at its original on-disk path; this can occur during package updates but is also a common tampering pattern'})
        actual_sha256 = None
        validation = {}
        if system == 'linux' and cfg.get('linux_package_validation_enabled', True) and exists:
            try:
                st = os.stat(validation_exe)
                cache_key = (validation_exe, st.st_ino, st.st_mtime_ns, st.st_size)
            except Exception:
                cache_key = (validation_exe, None, None, None)
            validation = _PACKAGE_VALIDATION_CACHE.get(cache_key)
            if validation is None:
                validation = linux_package_validation(validation_exe, cfg.get('linux_package_manager_priority'))
                _PACKAGE_VALIDATION_CACHE[cache_key] = dict(validation)
            else:
                validation = dict(validation)
                validation['cache_hit'] = True
            validation['original_exe_path'] = exe
            validation['canonical_exe_path'] = validation_exe
            if validation.get('digest_match') is True and validation.get('size_match', True):
                result['package_verified'] += 1
            elif validation.get('owned') is False:
                result['package_unowned'] += 1
            mismatch = validation.get('digest_match') is False or validation.get('size_match') is False or validation.get('verify_digest_mismatch') or validation.get('verify_size_mismatch')
            metadata = bool(validation.get('verify_metadata_mismatch'))
            if mismatch:
                result['findings'].append({**base, 'kind': 'package_executable_digest_mismatch', 'severity': 'critical',
                    'meaning': 'the on-disk executable does not match the package-manager recorded file digest or size', 'validation': validation, 'actual_sha256': actual_sha256 or (file_digest(validation_exe, 'sha256') if exists else None)})
            elif metadata:
                result['findings'].append({**base, 'kind': 'package_executable_metadata_mismatch', 'severity': 'warning',
                    'meaning': 'the executable content matches or is unmodified but mode/ownership/device metadata differs from package expectations', 'validation': validation, 'actual_sha256': actual_sha256 or (file_digest(validation_exe, 'sha256') if exists else None)})
            if validation.get('digest_algorithm') == 'sha256' and validation.get('actual_digest'):
                actual_sha256 = validation.get('actual_digest')
            if validation.get('error'):
                result['errors'].append(validation.get('error'))
        elif system == 'windows' and cfg.get('windows_signature_validation_enabled', True) and exists:
            validation = sigmap.get(exe) or sigmap.get(str(Path(exe))) or {}
            if 'choco' in [str(x).lower() for x in (cfg.get('windows_package_manager_priority') or [])]:
                validation['chocolatey'] = chocolatey_context(exe)
            status = validation.get('StatusText', validation.get('status'))
            if validation.get('Status') == 0 or status == 'Valid':
                result['signature_valid'] += 1
            elif status in ('NotSigned', 'UnknownError') or validation.get('Status') in (1, 2):
                result['signature_not_signed'] += 1
            elif validation.get('Status') not in (None, 0):
                result['findings'].append({**base, 'kind': 'windows_executable_signature_invalid', 'severity': 'critical',
                    'meaning': 'Authenticode signature validation failed for the running executable', 'validation': validation, 'actual_sha256': actual_sha256 or (file_digest(validation_exe, 'sha256') if exists else None)})
        if cfg.get('custom_checksum_tracking_enabled', True) and exists:
            roots = [str(x).replace(chr(92), '/').lower() for x in (cfg.get('custom_checksum_roots') or [])]
            names = {str(x).lower() for x in (cfg.get('custom_checksum_process_names') or [])}
            normalized = str(exe).replace(chr(92), '/').lower()
            procname = str(p.get('name') or '').lower()
            try:
                size_ok = os.path.getsize(validation_exe) <= int(cfg.get('custom_checksum_max_file_bytes') or 268435456)
            except Exception:
                size_ok = False
            custom_location = any(normalized.startswith(r.rstrip('/') + '/') or r in normalized for r in roots)
            custom_process = procname in names or any(x in procname for x in ('pm2', 'node', 'bun', 'deno'))
            unowned = validation.get('owned') is False or validation.get('owned') is None
            if size_ok and (custom_location or custom_process or unowned):
                digest = actual_sha256 or file_digest(validation_exe, 'sha256')
                if digest:
                    actual_sha256 = digest
                    result.setdefault('checksum_instances', []).append({
                        'key': (str(p.get('name') or '') + '|' + validation_exe).lower(), 'pid': pid,
                        'process_name': p.get('name'), 'exe_path': validation_exe, 'sha256': digest,
                        'package_manager': validation.get('manager'), 'package_owned': validation.get('owned'),
                        'custom_process': bool(custom_process), 'custom_location': bool(custom_location), 'unowned': bool(unowned)})
        if cfg.get('memory_map_validation_enabled', True) and system == 'linux':
            map_findings, map_stats = linux_memory_maps(pid, exe)
            jit_patterns = [str(x).lower() for x in (cfg.get('memory_map_jit_process_patterns') or [])]
            proc_text = (str(p.get('name') or '') + ' ' + str(exe or '')).lower()
            known_jit = bool(proc_text and any(x in proc_text for x in jit_patterns))
            for mf in map_findings:
                if known_jit and mf.get('kind') == 'anonymous_executable_mappings':
                    result.setdefault('jit_memory_map_suppressed', 0)
                    result['jit_memory_map_suppressed'] += 1
                    continue
                result['findings'].append({**base, **mf, 'actual_sha256': actual_sha256 or (file_digest(validation_exe, 'sha256') if exists else None)})
    deduped = []
    seen_scan_keys = set()
    for finding in result['findings']:
        key = (finding.get('kind'), str(finding.get('process_name') or '').lower(), str(finding.get('exe_path') or finding.get('exe') or '').lower())
        if key in seen_scan_keys:
            result['duplicate_findings_suppressed'] = int(result.get('duplicate_findings_suppressed') or 0) + 1
            continue
        seen_scan_keys.add(key)
        deduped.append(finding)
    result['findings'] = deduped
    result['finished_ts'] = nowiso()
    result['finding_count'] = len(result['findings'])
    return result
