#!/usr/bin/env python3
"""Targeted process walker and HijackThis-style persistence review helper.

Scanning is read-only: it walks process provenance, extracts executable indicators
with file/virtual addresses, locates startup-trigger mechanisms, and creates a
manually selectable deinitialization/cleaning plan. Cleaning is a dry-run unless
both --apply and --confirm-policy are supplied, and only acts on explicit entry IDs.
"""
import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import platform
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
from pathlib import Path

try:
    import psutil
except Exception:
    psutil = None

IS_WINDOWS = platform.system().lower() == 'windows'
winreg = None
if IS_WINDOWS:
    try:
        import winreg
    except Exception:
        winreg = None

URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,}")
IPV4_RE = re.compile(rb"(?<![0-9.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![0-9.])")
DOMAIN_RE = re.compile(rb"(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9-]{2,}\.)+(?:com|net|org|io|dev|ai|cloud|info|biz|ru|cn|uk|de|fr|ca|us)(?![A-Za-z0-9_.-])", re.IGNORECASE)
REGISTRY_RE = re.compile(rb"(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[^\x00\r\n\"<>|]{5,180}", re.IGNORECASE)
WINPATH_RE = re.compile(rb"[A-Za-z]:\\[^\x00\r\n\"<>|]{3,180}")
LINUXPATH_RE = re.compile(rb"/(?:etc|usr|opt|var|home|tmp|run)/[^\x00\r\n\"<>|]{2,160}")
CMD_RE = re.compile(rb"(?:powershell(?:\.exe)?|cmd(?:\.exe)?|curl(?:\.exe)?|wget(?:\.exe)?|certutil(?:\.exe)?|bash|sh)\s+[^\x00\r\n\"]{4,160}", re.IGNORECASE)
ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
PERSISTENCE_TERMS = ("currentversion\\run", "runonce", "winlogon", "userinit", "appinit_dlls", "image file execution options", "schedule", "startup", "systemd", "cron", "init.d", "autostart", "ld.so.preload", ".bashrc", ".profile")
SUSPICIOUS_TERMS = ("invoke-webrequest", "downloadstring", "encodedcommand", "frombase64string", "certutil", "bitsadmin", "mshta", "rundll32", "regsvr32", "wscript", "cscript", "curl ", "wget ", "/etc/passwd", "ld.so.preload", "currentversion\\run", "winlogon", "virtualalloc", "createremotethread", "writeprocessmemory", "mimikatz", "psexec")
CURRENT_BINARY_PATH = None


def nowiso():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


def jload(text, default=None):
    try:
        return json.loads(text or "")
    except Exception:
        return default if default is not None else {}


def basename(value):
    return str(value or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def strip_quotes(value):
    return str(value or "").strip().strip('"')


def norm(value):
    return strip_quotes(value).replace("/", "\\").lower() if IS_WINDOWS else strip_quotes(value).lower()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def process_info(pid=None, exe=None, name=None):
    info = {"pid": pid, "name": name or "", "exe": exe or "", "cmdline": "", "cwd": "", "username": "", "create_time": None, "ppid": None, "parent_chain": [], "running": False, "warnings": []}
    if pid and psutil:
        try:
            proc = psutil.Process(int(pid))
            with proc.oneshot():
                info.update({"name": proc.name(), "exe": proc.exe() or info["exe"], "cmdline": " ".join(proc.cmdline()), "ppid": proc.ppid(), "running": True})
                try: info["cwd"] = proc.cwd()
                except Exception: pass
                try: info["username"] = proc.username()
                except Exception: pass
                try: info["create_time"] = proc.create_time()
                except Exception: pass
            cur = proc
            for _ in range(8):
                try:
                    parent = cur.parent()
                    if not parent: break
                    info["parent_chain"].append({"pid": parent.pid, "name": parent.name(), "exe": parent.exe(), "cmdline": " ".join(parent.cmdline()), "create_time": parent.create_time()})
                    cur = parent
                except Exception:
                    break
        except Exception as exc:
            info["warnings"].append("live process metadata unavailable: " + str(exc))
    if not info["exe"] and info["cmdline"]:
        first = strip_quotes(info["cmdline"].split()[0])
        if os.path.exists(first): info["exe"] = first
    if not info["name"] and info["exe"]: info["name"] = basename(info["exe"])
    return info


def parse_pe(data):
    if len(data) < 0x400 or data[:2] != b"MZ": return None
    try:
        peoff = struct.unpack_from("<I", data, 0x3C)[0]
        if peoff + 24 >= len(data) or data[peoff:peoff + 4] != b"PE\0\0": return None
        machine = struct.unpack_from("<H", data, peoff + 4)[0]
        nsects = struct.unpack_from("<H", data, peoff + 6)[0]
        optsize = struct.unpack_from("<H", data, peoff + 20)[0]
        opt = peoff + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        imagebase = struct.unpack_from("<Q" if magic == 0x20B else "<I", data, opt + (24 if magic == 0x20B else 28))[0]
        secbase = opt + optsize
        sections = []
        for i in range(min(nsects, 96)):
            off = secbase + i * 40
            if off + 40 > len(data): break
            name = data[off:off + 8].split(b"\0", 1)[0].decode("ascii", "replace")
            vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, off + 8)
            characteristics = struct.unpack_from("<I", data, off + 36)[0]
            sections.append({"name": name, "virtual_address": va, "virtual_size": vsize, "raw_offset": rawptr, "raw_size": rawsize, "executable": bool(characteristics & 0x20000000)})
        return {"format": "PE", "machine": hex(machine), "pe32plus": magic == 0x20B, "imagebase": imagebase, "sections": sections}
    except Exception:
        return None


def parse_elf(data):
    if len(data) < 64 or data[:4] != b"\x7fELF": return None
    try:
        cls = data[4]
        endian = "<" if data[5] == 1 else ">"
        if cls == 2:
            phoff = struct.unpack_from(endian + "Q", data, 0x20)[0]
            phentsize = struct.unpack_from(endian + "H", data, 0x36)[0]
            phnum = struct.unpack_from(endian + "H", data, 0x38)[0]
            fmt = endian + "IIQQQQQQ"
        else:
            phoff = struct.unpack_from(endian + "I", data, 0x1C)[0]
            phentsize = struct.unpack_from(endian + "H", data, 0x2A)[0]
            phnum = struct.unpack_from(endian + "H", data, 0x2C)[0]
            fmt = endian + "IIIIIIII"
        size = struct.calcsize(fmt)
        segments = []
        for i in range(min(phnum, 128)):
            off = phoff + i * max(phentsize, size)
            if off + size > len(data): break
            vals = struct.unpack_from(fmt, data, off)
            if cls == 2:
                typ, flags, foff, vaddr, _paddr, filesz, _memsz, _align = vals
            else:
                typ, foff, vaddr, _paddr, filesz, _memsz, flags, _align = vals
            if typ == 1:
                segments.append({"type": "PT_LOAD", "file_offset": foff, "virtual_address": vaddr, "file_size": filesz, "memory_size": filesz, "executable": bool(flags & 1)})
        return {"format": "ELF", "bits": 64 if cls == 2 else 32, "endian": "little" if endian == "<" else "big", "imagebase": 0, "sections": segments}
    except Exception:
        return None


def map_binary_offset(meta, offset):
    if not meta: return None, None, False
    for sec in meta.get("sections") or []:
        if meta["format"] == "PE":
            start, size = int(sec.get("raw_offset") or 0), int(sec.get("raw_size") or 0)
            if start <= offset < start + max(size, 1):
                va = int(meta.get("imagebase") or 0) + int(sec.get("virtual_address") or 0) + (offset - start)
                return va, sec.get("name"), bool(sec.get("executable"))
        else:
            start, size = int(sec.get("file_offset") or 0), int(sec.get("file_size") or 0)
            if start <= offset < start + max(size, 1):
                va = int(sec.get("virtual_address") or 0) + (offset - start)
                return va, sec.get("type"), bool(sec.get("executable"))
    return None, None, False


def reference_offsets(data, values, limit=2):
    refs = []
    for label, value in values:
        if not value or value <= 0: continue
        width = 8 if value > 0xFFFFFFFF else 4
        try: needle = int(value).to_bytes(width, "little")
        except Exception: continue
        pos = data.find(needle)
        while pos >= 0 and len(refs) < limit:
            refs.append({"kind": label, "value_hex": hex(value), "file_offset": pos, "width": width})
            pos = data.find(needle, pos + 1)
    return refs


def capstone_context(data, meta, file_offset):
    """Best-effort local disassembly around an executable reference using optional capstone."""
    try:
        import capstone
    except Exception:
        return None
    if not meta:
        return None
    machine = str(meta.get('machine') or '')
    is64 = bool(meta.get('pe32plus') or meta.get('bits') == 64)
    if meta.get('format') == 'ELF':
        # The common deployment target is x86/x64; other architectures are
        # reported as unsupported rather than mis-disassembled.
        if not is64:
            return {'tool': 'capstone', 'error': 'non-x64 ELF disassembly not enabled in portable fallback'}
    elif machine not in ('0x8664', '0x14c'):
        return {'tool': 'capstone', 'error': 'unsupported PE machine ' + machine}
    sec = None
    for candidate in meta.get('sections') or []:
        if meta['format'] == 'PE':
            start, size = int(candidate.get('raw_offset') or 0), int(candidate.get('raw_size') or 0)
        else:
            start, size = int(candidate.get('file_offset') or 0), int(candidate.get('file_size') or 0)
        if candidate.get('executable') and start <= file_offset < start + max(size, 1):
            sec = (candidate, start, size)
            break
    if not sec:
        return None
    candidate, sec_start, sec_size = sec
    start_off = max(sec_start, file_offset - 128)
    end_off = min(sec_start + sec_size, file_offset + 128, len(data))
    start_va, _name, _exec = map_binary_offset(meta, start_off)
    if start_va is None:
        return None
    try:
        mode = capstone.CS_MODE_64 if is64 else capstone.CS_MODE_32
        cs = capstone.Cs(capstone.CS_ARCH_X86, mode)
        cs.detail = False
        instructions = []
        for insn in cs.disasm(data[start_off:end_off], start_va):
            instructions.append({'address': hex(insn.address), 'mnemonic': insn.mnemonic, 'op_str': insn.op_str, 'bytes': insn.bytes.hex()})
            if len(instructions) >= 28:
                break
        return {'tool': 'capstone', 'version': getattr(capstone, '__version__', 'unknown'), 'instructions': instructions,
                'note': 'linear-sweep disassembly around the reference-bearing file offset; not a full decompilation'}
    except Exception as exc:
        return {'tool': 'capstone', 'error': str(exc)}


def objdump_snippet(path, va, radius=96):
    tool = shutil.which("objdump") or shutil.which("llvm-objdump")
    if not tool or not va or not path: return None
    start, stop = max(0, int(va) - radius), int(va) + radius
    cmd = [tool, "-d", "--no-show-raw-insn", f"--start-address={start}", f"--stop-address={stop}", str(path)]
    try:
        proc = subprocess.run(cmd, text=True, capture_output=True, timeout=8)
        lines = [x for x in proc.stdout.splitlines() if x.strip()]
        return {"tool": tool, "command": cmd, "lines": lines[:28], "error": proc.stderr.strip()[:250] if proc.returncode not in (0, 1) else None}
    except Exception as exc:
        return {"tool": tool, "command": cmd, "error": str(exc)}


def extract_iocs(data, meta, path, max_strings=20000):
    found = {}
    patterns = [("url", URL_RE), ("ipv4", IPV4_RE), ("domain", DOMAIN_RE), ("registry_key", REGISTRY_RE), ("windows_path", WINPATH_RE), ("linux_path", LINUXPATH_RE), ("command_fragment", CMD_RE)]
    count = 0
    for regex, encoding in ((ASCII_RE, "ascii"), (UTF16_RE, "utf16le")):
        for m in regex.finditer(data):
            count += 1
            if count > max_strings or len(found) >= 500: break
            raw = m.group(0)
            scan_raw = raw if encoding == "ascii" else raw.replace(b"\x00", b"")
            for typ, pat in patterns:
                for mm in pat.finditer(scan_raw):
                    val = mm.group(0).decode("ascii", "replace")
                    key = (typ, val)
                    if key in found: continue
                    offset = m.start() + mm.start() * (2 if encoding == "utf16le" else 1)
                    va, section, executable_section = map_binary_offset(meta, offset)
                    refs = []
                    if va:
                        refs = reference_offsets(data, [("va32", va & 0xFFFFFFFF), ("va64", va), ("file_offset32", offset)])
                        for ref in refs:
                            rva, rsec, rexec = map_binary_offset(meta, ref["file_offset"])
                            ref.update({"mapped_va": rva, "mapped_va_hex": hex(rva) if rva else None, "section": rsec, "executable_section": rexec})
                            if rexec: ref["disassembly"] = objdump_snippet(path, rva) or capstone_context(data, meta, ref["file_offset"])
                    low = val.lower()
                    found[key] = {"type": typ, "value": val, "encoding": encoding, "file_offset": offset, "virtual_address": va, "virtual_address_hex": hex(va) if va else None, "section": section, "reference_evidence": refs, "persistence_related": any(t in low for t in PERSISTENCE_TERMS), "suspicious_term": next((t for t in SUSPICIOUS_TERMS if t in low), None)}
        if count > max_strings or len(found) >= 500: break
    values = sorted(found.values(), key=lambda x: (not x["persistence_related"], not bool(x["suspicious_term"]), x["type"], x["value"]))
    summary = {"urls": sorted({x["value"] for x in values if x["type"] == "url"})[:50], "ipv4": sorted({x["value"] for x in values if x["type"] == "ipv4"})[:50], "domains": sorted({x["value"] for x in values if x["type"] == "domain"})[:80], "persistence_strings": [x["value"] for x in values if x["persistence_related"]][:80], "suspicious_terms": sorted({x["suspicious_term"] for x in values if x["suspicious_term"]})}
    return values[:300], summary


def scan_binary(path, deep=False):
    result = {"path": str(path or ""), "exists": False, "error": None, "sha256": None, "size": 0, "format": None, "sections": [], "address_evidence": [], "ioc_summary": {}, "disassembler": {"objdump": shutil.which("objdump"), "llvm_objdump": shutil.which("llvm-objdump"), "capstone_module": bool(importlib.util.find_spec('capstone')), "rizin": shutil.which("rizin"), "radare2": shutil.which("radare2"), "ghidra": shutil.which("analyzeHeadless")}, "decompile_note": "Static string/address extraction is always performed. Full decompilation requires an external decompiler; objdump snippets are included around executable reference addresses when available."}
    try:
        p = Path(path)
        if not p.exists() or not p.is_file():
            result["error"] = "executable path does not exist or is not a regular file"
            return result
        result.update({"exists": True, "size": p.stat().st_size, "sha256": sha256_file(p)})
        if result["size"] > 256 * 1024 * 1024:
            result["error"] = "file too large for safe opportunistic static scan"
            return result
        data = p.read_bytes()
        meta = parse_pe(data) or parse_elf(data)
        if meta:
            result["format"] = meta["format"]
            result["format_details"] = {k: v for k, v in meta.items() if k != "sections"}
            result["sections"] = meta.get("sections") or []
        else:
            result["format"] = "unknown/data"
        evidence, summary = extract_iocs(data, meta, p)
        result["address_evidence"] = evidence
        result["ioc_summary"] = summary
        if deep and not (result["disassembler"]["objdump"] or result["disassembler"]["llvm_objdump"]):
            result["decompile_note"] += " No objdump-compatible disassembler was found on PATH."
    except Exception as exc:
        result["error"] = str(exc)
    return result


def stable_id(*parts):
    return hashlib.sha256("|".join(str(x) for x in parts).encode("utf-8", "replace")).hexdigest()[:16]


def entry_match_score(text, process):
    low = norm(text)
    exe, name, base = norm(process.get("exe")), norm(process.get("name")), norm(basename(process.get("exe")))
    if exe and exe in low: return 100
    if base and len(base) >= 6 and base in low: return 75
    if name and len(name) >= 6 and name in low: return 60
    return 0


def add_entry(entries, scanned, platform_name, mechanism, location, name, value, process, extra=None):
    scanned["count"] += 1
    score = entry_match_score(str(value or "") + " " + str(name or ""), process)
    if not score: return None
    item = {"id": stable_id(platform_name, mechanism, location, name, value), "platform": platform_name, "mechanism": mechanism, "location": location, "name": name, "value": value, "match_score": score, "evidence": extra or {}, "selected_by_default": False}
    if item["id"] not in {x["id"] for x in entries}: entries.append(item)
    return item


def scan_windows_registry(process, entries, scanned):
    if not winreg: return
    roots = [(winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")]
    subkeys = [r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx", r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", r"Software\Microsoft\Windows NT\CurrentVersion\Windows", r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"]
    flags = [0]
    for attr in ("KEY_WOW64_64KEY", "KEY_WOW64_32KEY"):
        if hasattr(winreg, attr): flags.append(getattr(winreg, attr))
    for hive, hname in roots:
        for sub in subkeys:
            for extra_flag in flags:
                try: key = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | extra_flag)
                except Exception: continue
                try:
                    if "Image File Execution Options" in sub:
                        i = 0
                        while True:
                            try: child = winreg.EnumKey(key, i); i += 1
                            except OSError: break
                            try:
                                ck = winreg.OpenKey(key, child, 0, winreg.KEY_READ)
                                try: val, _typ = winreg.QueryValueEx(ck, "Debugger")
                                except OSError: continue
                                add_entry(entries, scanned, "windows", "ifeo_debugger", hname + "\\" + sub + "\\" + child, "Debugger", val, process, {"hive": hname, "key": sub + "\\" + child, "value_name": "Debugger"})
                            except Exception: pass
                        continue
                    i = 0
                    while True:
                        try: name, value, typ = winreg.EnumValue(key, i); i += 1
                        except OSError: break
                        mechanism = "registry_run"
                        if "Winlogon" in sub and name.lower() in ("shell", "userinit"): mechanism = "winlogon_shell"
                        elif "Windows" in sub and name.lower() == "appinit_dlls": mechanism = "appinit_dll"
                        add_entry(entries, scanned, "windows", mechanism, hname + "\\" + sub, name, value, process, {"hive": hname, "key": sub, "value_name": name, "registry_type": typ})
                finally:
                    try: winreg.CloseKey(key)
                    except Exception: pass


def scan_windows_services(process, entries, scanned):
    if not winreg: return
    base = r"SYSTEM\CurrentControlSet\Services"
    try: root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base, 0, winreg.KEY_READ)
    except Exception: return
    i = 0
    while True:
        try: service = winreg.EnumKey(root, i); i += 1
        except OSError: break
        try:
            key = winreg.OpenKey(root, service, 0, winreg.KEY_READ)
            try: image, _typ = winreg.QueryValueEx(key, "ImagePath")
            except OSError: image = ""
            if not image: continue
            try: start_type = winreg.QueryValueEx(key, "Start")[0]
            except Exception: start_type = None
            item = add_entry(entries, scanned, "windows", "service", service, service, image, process, {"service_name": service, "start_type": start_type})
            if item: item["service_name"] = service
        except Exception: continue


def scan_windows_tasks(process, entries, scanned):
    ps = "$out=@(); Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { $t=$_; foreach($a in $t.Actions){ $out += [pscustomobject]@{TaskPath=$t.TaskPath;TaskName=$t.TaskName;Execute=$a.Execute;Arguments=$a.Arguments;Enabled=$t.Settings.Enabled} } }; $out | ConvertTo-Json -Compress"
    try:
        proc = subprocess.run(["powershell.exe", "-NoProfile", "-Command", ps], text=True, capture_output=True, timeout=25)
        data = jload(proc.stdout, [])
        if isinstance(data, dict): data = [data]
        scanned["scheduled_tasks_count"] = len(data or [])
        for row in data or []:
            value = " ".join(str(x or "") for x in (row.get("Execute"), row.get("Arguments")))
            name = str(row.get("TaskPath") or "") + str(row.get("TaskName") or "")
            item = add_entry(entries, scanned, "windows", "scheduled_task", name, row.get("TaskName"), value, process, {"task_path": row.get("TaskPath"), "task_name": row.get("TaskName"), "enabled": row.get("Enabled")})
            if item: item.update({"task_name": row.get("TaskName"), "task_path": row.get("TaskPath")})
    except Exception as exc:
        scanned["scheduled_tasks_error"] = str(exc)


def scan_windows_wmi(process, entries, scanned):
    """Locate command-line WMI event consumers, a common fileless persistence trigger."""
    ps = "Get-CimInstance -Namespace root/subscription -Class __EventConsumer -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{Name=$_.Name;Class=$_.CimClass.CimClassName;CommandLineTemplate=$_.CommandLineTemplate;ExecutablePath=$_.ExecutablePath;ScriptingEngine=$_.ScriptingEngine;ScriptText=$_.ScriptText} } | ConvertTo-Json -Compress"
    try:
        proc = subprocess.run(["powershell.exe", "-NoProfile", "-Command", ps], text=True, capture_output=True, timeout=20)
        data = jload(proc.stdout, [])
        if isinstance(data, dict): data = [data]
        scanned["wmi_event_consumers_count"] = len(data or [])
        for row in data or []:
            value = " ".join(str(row.get(k) or "") for k in ("CommandLineTemplate", "ExecutablePath", "ScriptText", "ScriptingEngine"))
            item = add_entry(entries, scanned, "windows", "wmi_event_consumer", "root/subscription:" + str(row.get("Name") or ""), row.get("Name"), value, process, {"consumer_class": row.get("Class"), "consumer_name": row.get("Name")})
            if item: item["consumer_name"] = row.get("Name")
    except Exception as exc:
        scanned["wmi_event_consumers_error"] = str(exc)


def scan_windows_active_setup(process, entries, scanned):
    if not winreg: return
    roots = [(winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")]
    sub = r"Software\Microsoft\Active Setup\Installed Components"
    for hive, hname in roots:
        try: root = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ)
        except Exception: continue
        i = 0
        while True:
            try: child = winreg.EnumKey(root, i); i += 1
            except OSError: break
            try:
                key = winreg.OpenKey(root, child, 0, winreg.KEY_READ)
                try: value, _typ = winreg.QueryValueEx(key, "StubPath")
                except OSError: value = ""
                if value:
                    add_entry(entries, scanned, "windows", "active_setup_stub", hname + "\\" + sub + "\\" + child, child, value, process, {"hive": hname, "key": sub + "\\" + child, "value_name": "StubPath"})
            except Exception: pass


def scan_startup_files(process, entries, scanned):
    if IS_WINDOWS:
        dirs = [Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup", Path(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")]
        mechanism = "startup_folder"
    else:
        dirs = [Path.home() / ".config" / "autostart", Path("/etc/xdg/autostart")]
        mechanism = "xdg_autostart"
    for directory in dirs:
        try:
            if not directory.exists(): continue
            for p in directory.iterdir():
                try:
                    if not p.is_file(): continue
                    data = p.read_bytes()[:65536]
                    strings = [m.group(0).decode("ascii", "replace") for m in ASCII_RE.finditer(data)]
                    strings += [m.group(0).decode("utf-16le", "replace") for m in UTF16_RE.finditer(data)]
                    evidence = " ".join(strings[:80])
                    item = add_entry(entries, scanned, platform.system().lower(), mechanism, str(p), p.name, (p.name + " " + evidence)[:2000], process, {"file": str(p), "extracted_strings": strings[:30]})
                    if item: item["file"] = str(p)
                except Exception: continue
        except Exception: continue


def scan_linux_files(process, entries, scanned):
    if IS_WINDOWS: return
    locations = []
    for directory in (Path("/etc/systemd/system"), Path("/etc/systemd/user"), Path("/usr/lib/systemd/system"), Path("/lib/systemd/system"), Path.home() / ".config" / "systemd" / "user"):
        try:
            if directory.exists():
                for p in directory.rglob("*"):
                    if p.is_file() and p.suffix in (".service", ".timer", ".path", ".socket", ".target"): locations.append((p, "systemd_unit"))
        except Exception: pass
    for directory, mechanism in ((Path("/etc/init.d"), "init_d"), (Path("/etc/cron.d"), "cron"), (Path("/var/spool/cron"), "cron")):
        try:
            if directory.exists():
                for p in directory.iterdir():
                    if p.is_file(): locations.append((p, mechanism))
        except Exception: pass
    for p in (Path("/etc/crontab"), Path("/etc/ld.so.preload"), Path("/etc/rc.local"), Path("/etc/profile"), Path("/etc/bash.bashrc"), Path.home() / ".bashrc", Path.home() / ".profile"):
        if p.exists() and p.is_file():
            mechanism = "ld_preload" if p.name == "ld.so.preload" else ("rc_local" if p.name == "rc.local" else ("shell_startup" if "profile" in p.name or "bash" in p.name else "cron"))
            locations.append((p, mechanism))
    for p, mechanism in locations:
        try:
            if p.stat().st_size > 1024 * 1024: continue
            text = p.read_text(errors="replace")
            item = add_entry(entries, scanned, "linux", mechanism, str(p), p.name, text[:4000], process, {"file": str(p)})
            if item: item["file"] = str(p)
        except Exception: continue


def enumerate_persistence(process):
    entries, scanned = [], {"count": 0}
    if IS_WINDOWS:
        scan_windows_registry(process, entries, scanned)
        scan_windows_services(process, entries, scanned)
        scan_windows_tasks(process, entries, scanned)
        scan_windows_wmi(process, entries, scanned)
        scan_windows_active_setup(process, entries, scanned)
        scan_startup_files(process, entries, scanned)
    else:
        scan_linux_files(process, entries, scanned)
        scan_startup_files(process, entries, scanned)
    # De-duplicate semantically identical triggers. Packages often install the
    # same systemd unit under multiple symlinked unit directories; presenting
    # every path as a separate cleaning item would be noisy and risky.
    unique = {}
    for entry in entries:
        if entry["mechanism"] in ("systemd_unit", "service", "scheduled_task", "wmi_event_consumer"):
            key = (entry["mechanism"], str(entry.get("name") or "").lower())
        else:
            key = (entry["mechanism"], str(entry.get("file") or entry.get("location") or "").lower(), str(entry.get("name") or "").lower())
        if key not in unique or entry["match_score"] > unique[key]["match_score"]:
            unique[key] = entry
        elif unique[key].get("location") != entry.get("location"):
            locations = unique[key].setdefault("additional_locations", [])
            if entry.get("location") not in locations:
                locations.append(entry.get("location"))
    entries = list(unique.values())
    entries.sort(key=lambda x: (-x["match_score"], x["mechanism"], x["location"]))
    return {"entries_scanned_or_considered": scanned, "matches": entries, "match_count": len(entries)}


def sh_quote(value):
    return "'" + str(value).replace("'", "'\\''") + "'"


def cleaning_action_for(entry):
    mech = entry["mechanism"]
    if IS_WINDOWS:
        if mech in ("registry_run", "winlogon_shell", "appinit_dll", "ifeo_debugger", "active_setup_stub"):
            ev = entry.get("evidence") or {}
            key, hive = ev.get("key") or entry["location"].split("\\", 1)[-1], ev.get("hive") or entry["location"].split("\\", 1)[0]
            value_name = ev.get("value_name") or entry["name"]
            pskey = ("HKCU:" if hive == "HKCU" else "HKLM:") + "\\" + key
            return {"type": "disable_registry_value", "risk": "medium", "rollback": "restore the backed-up registry value", "command": ["powershell.exe", "-NoProfile", "-Command", "Remove-ItemProperty -Path " + json.dumps(pskey) + " -Name " + json.dumps(value_name) + " -ErrorAction Stop"]}
        if mech == "wmi_event_consumer":
            consumer = entry.get("consumer_name") or entry["name"]
            ps = "Get-CimInstance -Namespace root/subscription -Class __EventConsumer | Where-Object {$_.Name -eq " + json.dumps(str(consumer)) + "} | Remove-CimInstance"
            return {"type": "remove_wmi_event_consumer", "risk": "critical", "rollback": "recreate the backed-up WMI event consumer manually from the JSON report", "command": ["powershell.exe", "-NoProfile", "-Command", ps]}
        if mech == "service":
            service = entry.get("service_name") or entry["name"]
            return {"type": "disable_service", "risk": "high", "rollback": "sc.exe config " + service + " start= demand (or original start type)", "command": ["cmd.exe", "/c", "sc.exe stop \"" + service + "\" & sc.exe config \"" + service + "\" start= disabled"]}
        if mech == "scheduled_task":
            task_name, task_path = entry.get("task_name") or entry["name"], entry.get("task_path") or "\\"
            return {"type": "disable_scheduled_task", "risk": "medium", "rollback": "Enable-ScheduledTask -TaskName " + str(task_name), "command": ["powershell.exe", "-NoProfile", "-Command", "Disable-ScheduledTask -TaskName " + json.dumps(task_name) + " -TaskPath " + json.dumps(task_path)]}
        if mech == "startup_folder":
            return {"type": "quarantine_file", "risk": "low", "rollback": "move the file back from quarantine", "command": ["powershell.exe", "-NoProfile", "-Command", "Move-Item -LiteralPath " + json.dumps(entry.get("file") or entry["location"]) + " -Destination <QUARANTINE>"]}
    else:
        if mech == "systemd_unit":
            unit = entry["name"]
            return {"type": "disable_systemd_unit", "risk": "high", "rollback": "systemctl enable --now " + unit, "command": ["sh", "-c", "systemctl stop " + sh_quote(unit) + " && systemctl disable " + sh_quote(unit)]}
        if mech in ("xdg_autostart", "startup_folder"):
            return {"type": "quarantine_file", "risk": "low", "rollback": "move the file back from quarantine", "command": ["sh", "-c", "mv " + sh_quote(entry.get("file") or entry["location"]) + " <QUARANTINE>/"]}
        if mech in ("cron", "shell_startup", "init_d", "ld_preload", "rc_local"):
            return {"type": "manual_file_edit_review", "risk": "high", "rollback": "restore backed-up file content", "command": ["sh", "-c", "# manually edit/rename only after review: " + sh_quote(entry.get("file") or entry["location"])]}
    return {"type": "manual_review", "risk": "medium", "rollback": "manual", "command": []}


def build_cleaning_plan(process, persistence):
    entries = []
    for entry in persistence["matches"]:
        entries.append({"entry_id": entry["id"], "mechanism": entry["mechanism"], "location": entry["location"], "name": entry["name"], "value": str(entry["value"])[:1200], "match_score": entry["match_score"], "action": cleaning_action_for(entry), "requires_manual_selection": True, "backup_material": entry})
    deinit = [
        {"type": "stop_process", "available": bool(process.get("pid") and process.get("running")), "pid": process.get("pid"),
         "risk": "high", "manual_command_flag": "--stop-process",
         "description": "Terminate the currently running process only as a separate explicit decision; this does not remove persistence."},
        {"type": "disable_startup_triggers", "available": bool(entries), "entry_count": len(entries),
         "risk": "varies", "manual_command_flag": "--entry-id <id>",
         "description": "Disable or quarantine only explicitly selected startup-trigger entries after dry-run review."},
        {"type": "network_containment", "available": True, "risk": "varies",
         "description": "Use routine-analysis/firewall response dry-runs separately; process walking never applies firewall rules."},
    ]
    return {"created_ts": nowiso(), "manual_only": True, "auto_clean": False, "process": process, "entry_count": len(entries), "entries": entries, "deinit_possibilities": deinit, "workflow": ["Review each startup-trigger entry and confirm it belongs to the suspicious process.", "Run process_walker.py clean without --apply to inspect exact operations.", "Repeat with --apply --confirm-policy and explicit --entry-id values.", "Use --stop-process only after preserving evidence and confirming service impact.", "Keep the JSON report; it contains original values needed for rollback."]}


def root_cause_hypotheses(process, binary, persistence):
    out = []
    low = (process.get("exe") or "").replace("\\", "/").lower()
    if any(x in low for x in ("/temp/", "/tmp/", "/var/tmp/", "appdata/local/temp")): out.append("Executable is launched from a temporary/volatile path; root cause may be a downloader, installer stub, archive extraction, or script-generated payload.")
    if process.get("parent_chain"):
        parent = process["parent_chain"][0]
        pname = (parent.get("name") or "").lower()
        if any(x in pname for x in ("powershell", "cmd.exe", "wscript", "mshta", "python", "bash", "sh")): out.append("Immediate parent is script/shell interpreter `%s`; inspect its command line as the likely launch vector." % parent.get("name"))
        elif parent.get("name"): out.append("Immediate parent is `%s`; inspect whether it is a legitimate installer, browser, updater, shell, or service control manager." % parent.get("name"))
    if persistence["match_count"]: out.append("Startup-trigger evidence exists in: " + ", ".join(sorted({x["mechanism"] for x in persistence["matches"]})) + ". Cleaning should target these entries rather than only terminating the current process.")
    else: out.append("No startup-trigger match was found in the scanned locations; the process may be manually launched, launched by a parent, triggered by an unscanned mechanism, or non-persistent.")
    suspicious = (binary.get("ioc_summary") or {}).get("suspicious_terms") or []
    if suspicious: out.append("Static executable strings contain suspicious capability/persistence terms: " + ", ".join(suspicious[:8]) + ".")
    return out or ["No strong root-cause hypothesis yet; inspect lineage, backend telemetry, signer/package ownership, and surrounding timeline."]


def event_process_from_db(db_path, event_id):
    db = sqlite3.connect(db_path)
    row = db.execute("select json from events where id=?", (event_id,)).fetchone()
    if not row: raise ValueError("event id not found: " + str(event_id))
    payload = jload(row[0])
    sock = payload.get("socket") or {}
    proc = sock.get("process") or payload.get("process") or {}
    cmd = proc.get("cmdline") or []
    return {"pid": sock.get("pid") or proc.get("pid"), "name": proc.get("name") or payload.get("process_name"), "exe": proc.get("exe"), "cmdline": " ".join(cmd) if isinstance(cmd, list) else cmd}


def process_from_actionable(path, index=0, finding_key=None):
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    items = payload.get("actionables") or payload.get("findings") or []
    item = next((x for x in items if finding_key and x.get("finding_key") == finding_key), None)
    if item is None and 0 <= index < len(items): item = items[index]
    if not item: raise ValueError("finding/actionable not found")
    proc = item.get("process") or {}
    return {"pid": proc.get("pid"), "name": proc.get("name"), "exe": proc.get("exe"), "cmdline": proc.get("cmdline")}, item


def scan_command(args):
    seed = {"pid": args.pid, "exe": args.exe, "name": args.process_name, "cmdline": ""}
    source_finding = None
    if args.event is not None: seed.update({k: v for k, v in event_process_from_db(args.db, args.event).items() if v})
    if args.from_actionable:
        more, source_finding = process_from_actionable(args.from_actionable, args.index, args.finding_key)
        seed.update({k: v for k, v in more.items() if v})
    proc = process_info(seed.get("pid"), seed.get("exe"), seed.get("name"))
    if seed.get("cmdline") and not proc.get("cmdline"): proc["cmdline"] = seed.get("cmdline")
    exe = proc.get("exe") or seed.get("exe")
    binary = scan_binary(exe, deep=args.deep) if exe else {"error": "no executable path available", "address_evidence": [], "ioc_summary": {}}
    persistence = enumerate_persistence(proc)
    outdir = Path(args.out_dir) if args.out_dir else (Path(args.db).parent / "analysis" if args.db else Path.cwd() / "process-walks")
    outdir.mkdir(parents=True, exist_ok=True)
    plan = build_cleaning_plan(proc, persistence)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    subject = basename(exe) or proc.get("name") or "process"
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", subject)[:80]
    path = outdir / ("process-walk-" + safe + "-" + stamp + ".json")
    report = {"generated_ts": nowiso(), "platform": platform.platform(), "manual_only": True, "process": proc, "binary": binary, "persistence": persistence, "root_cause_hypotheses": root_cause_hypotheses(proc, binary, persistence), "cleaning_plan": plan, "source_finding": source_finding, "limitations": ["Static scanning is not a malware verdict and does not execute the sample.", "objdump snippets are best-effort disassembly around executable reference addresses, not full decompilation.", "Persistence enumeration is broad but not exhaustive; drivers, WMI subscriptions, browser extensions, and hidden/rootkit-only entries may need specialized tools.", "Cleaning requires explicit entry IDs plus --apply --confirm-policy."]}
    path.write_text(json.dumps(report, indent=2, sort_keys=True, default=str), encoding="utf-8")
    latest = outdir / "latest-process-walk.json"
    latest.write_text(json.dumps(report, indent=2, sort_keys=True, default=str), encoding="utf-8")
    summary = {"report": str(path), "latest_report": str(latest), "process": {"pid": proc.get("pid"), "name": proc.get("name"), "exe": proc.get("exe")}, "binary_format": binary.get("format"), "binary_error": binary.get("error"), "address_evidence_count": len(binary.get("address_evidence") or []), "persistence_match_count": persistence["match_count"], "persistence_mechanisms": sorted({x["mechanism"] for x in persistence["matches"]}), "cleaning_entry_count": plan["entry_count"], "manual_only": True}
    print(json.dumps(report if args.full_json else summary, indent=2, sort_keys=True, default=str))
    return 0


def move_to_quarantine(file_path, quarantine, apply):
    src, q = Path(file_path), Path(quarantine)
    q.mkdir(parents=True, exist_ok=True)
    dst = q / (src.name + ".quarantined")
    print("+ move " + str(src) + " -> " + str(dst))
    if apply: shutil.move(str(src), str(dst))
    return str(dst)


def apply_registry_delete(entry, apply):
    ev = (entry.get("backup_material") or {}).get("evidence") or {}
    hive_name, keypath = ev.get("hive") or "HKCU", ev.get("key")
    value_name = ev.get("value_name") or entry.get("name")
    if not keypath or not winreg: raise RuntimeError("registry cleanup metadata unavailable")
    hive = winreg.HKEY_CURRENT_USER if hive_name == "HKCU" else winreg.HKEY_LOCAL_MACHINE
    print("+ delete registry value " + hive_name + "\\" + keypath + "!" + str(value_name))
    if apply:
        key = winreg.OpenKey(hive, keypath, 0, winreg.KEY_SET_VALUE)
        try: winreg.DeleteValue(key, value_name)
        finally: winreg.CloseKey(key)


def clean_command(args):
    report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    plan = report.get("cleaning_plan") or {}
    entries = {x["entry_id"]: x for x in plan.get("entries") or []}
    selected = []
    for eid in args.entry_id or []:
        if eid not in entries: raise ValueError("entry id not in cleaning plan: " + eid)
        selected.append(entries[eid])
    if not selected and not args.stop_process: raise ValueError("select at least one --entry-id or --stop-process; cleaning never selects everything automatically")
    if args.apply and not args.confirm_policy: raise ValueError("refusing to apply cleaning without --confirm-policy after manual evidence review")
    operations = []
    proc = report.get("process") or {}
    if args.stop_process and proc.get("pid"): operations.append({"type": "stop_process", "pid": proc.get("pid"), "name": proc.get("name"), "risk": "high", "command": "terminate pid " + str(proc.get("pid"))})
    for entry in selected: operations.append({"entry_id": entry["entry_id"], "mechanism": entry["mechanism"], "location": entry["location"], "action": entry["action"], "value_backup": entry.get("value"), "name": entry.get("name")})
    print(json.dumps({"apply": bool(args.apply), "confirm_policy": bool(args.confirm_policy), "operation_count": len(operations), "operations": operations, "note": "dry-run only; add --apply --confirm-policy to execute"}, indent=2, sort_keys=True, default=str))
    if not args.apply: return 0
    completed, errors = [], []
    if args.stop_process and proc.get("pid"):
        try:
            if psutil:
                p = psutil.Process(int(proc["pid"])); p.terminate()
                try: p.wait(timeout=5)
                except Exception: p.kill()
            elif IS_WINDOWS: subprocess.run(["taskkill", "/PID", str(proc["pid"]), "/T", "/F"], check=True)
            else: os.kill(int(proc["pid"]), 15)
            completed.append({"type": "stop_process", "pid": proc.get("pid")})
        except Exception as exc: errors.append({"type": "stop_process", "error": str(exc)})
    for entry in selected:
        action = entry.get("action") or {}
        try:
            if action.get("type") == "disable_registry_value" and IS_WINDOWS: apply_registry_delete(entry, True)
            elif action.get("type") == "quarantine_file": move_to_quarantine(entry.get("location"), args.quarantine, True)
            elif action.get("type") in ("disable_service", "disable_scheduled_task", "disable_systemd_unit", "remove_wmi_event_consumer"):
                cmd = action.get("command") or []
                print("+ " + " ".join(str(x) for x in cmd))
                if cmd: subprocess.run(cmd, check=False)
            else: print("+ manual review only; no automatic mutation for " + entry.get("mechanism", "unknown"))
            completed.append({"entry_id": entry["entry_id"], "mechanism": entry["mechanism"]})
        except Exception as exc: errors.append({"entry_id": entry["entry_id"], "error": str(exc)})
    audit = {"ts": nowiso(), "report": str(args.report), "completed": completed, "errors": errors, "confirm_policy": True, "manual_only": True}
    audit_path = Path(args.quarantine) / "cleaning-audit.jsonl"
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with audit_path.open("a", encoding="utf-8") as f: f.write(json.dumps(audit, sort_keys=True, default=str) + "\n")
    print(json.dumps({"completed": completed, "errors": errors, "audit": str(audit_path)}, indent=2, sort_keys=True))
    return 1 if errors else 0


def main():
    ap = argparse.ArgumentParser(description="SentinelDiff process walker and manual persistence cleaner")
    sub = ap.add_subparsers(dest="command", required=True)
    sc = sub.add_parser("scan")
    sc.add_argument("--pid", type=int)
    sc.add_argument("--exe")
    sc.add_argument("--process-name")
    sc.add_argument("--db", default=str(Path(__file__).resolve().parent / "logs" / "sentineldiff.sqlite"))
    sc.add_argument("--event", type=int)
    sc.add_argument("--from-actionable")
    sc.add_argument("--index", type=int, default=0)
    sc.add_argument("--finding-key")
    sc.add_argument("--out-dir")
    sc.add_argument("--deep", action="store_true")
    sc.add_argument("--full-json", action="store_true")
    cl = sub.add_parser("clean")
    cl.add_argument("--report", required=True)
    cl.add_argument("--entry-id", action="append")
    cl.add_argument("--stop-process", action="store_true")
    cl.add_argument("--apply", action="store_true")
    cl.add_argument("--confirm-policy", action="store_true")
    cl.add_argument("--quarantine", default=str(Path.cwd() / "sentineldiff-quarantine"))
    args = ap.parse_args()
    try:
        return scan_command(args) if args.command == "scan" else clean_command(args)
    except Exception as exc:
        print("error: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
