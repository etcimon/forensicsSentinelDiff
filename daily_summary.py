#!/usr/bin/env python3
"""Daily activity summary — post-routine significance-sorted review.

Runs after (or instead of) ``routine_analysis.py`` as the daily operator
review. Combines live-system interrogation with database evidence and
snapshot diffing, in the spirit of a HijackThis-style audit but evidence-
first and read-only:

* firewall entries — full snapshot of the Windows firewall rule store
  (registry, no PowerShell), diffed against the previous snapshot: newly
  added, changed, and removed rules, weighted by direction/action and the
  trustworthiness of the target program;
* persistence surface — Run/RunOnce keys, services, scheduled tasks,
  diffed day over day (the HijackThis-like view), with binaries flagged by
  path trust and Authenticode status;
* signature audit — batch Authenticode verification of executables seen
  network-active or in backend telemetry inside the window, cached so
  repeat runs are cheap;
* malware-pattern inference — unsigned network-active binaries, novel
  process images in volatile paths with network activity, unsigned driver
  loads, beaconing-shaped periodic contact, upload-asymmetric exfil shapes,
  and the composite `new listener + new inbound firewall allow` correlation;
* tracking-pattern inference — sustained/repeated contact with
  telemetry-aligned infrastructure by volume and persistence across days;
* system-permission activity — SYSTEM/root network principals, driver
  loads, service installs surfaced through the services diff, collector
  self-integrity state.

Everything is opportunistically sorted by a transparent significance score
that combines evidence weight, novelty, and volume; the master table at the
top merges all sections. Snapshots live in a sidecar SQLite database so
diffs survive across runs. Read-only against every inspected system surface
and against the collector database.
"""

import argparse
import datetime as dt
import json
import os
import platform
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

UTC = dt.timezone.utc
IS_WINDOWS = platform.system().lower() == "windows"
if IS_WINDOWS:
    import winreg


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------

def qbytes(n):
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:.1f}{unit}" if unit != "B" else f"{int(n)}B"
        n /= 1024
    return f"{n:.1f}TiB"


def jdump(obj):
    return json.dumps(obj, separators=(",", ":"), default=str)


def today_utc():
    return dt.datetime.now(UTC).strftime("%Y-%m-%d")


def now_iso():
    return dt.datetime.now(UTC).isoformat()


def path_trust(path):
    """Heuristic path-trust classification for executables."""
    p = str(path or "").lower().replace("/", "\\")
    if not p:
        return "unknown"
    if "%localappdata%" in p or "\\appdata\\local\\temp" in p or "\\temp\\" in p \
            or p.startswith("%temp%") or "\\tmp\\" in p:
        return "volatile_temp"
    if "\\appdata\\" in p or "\\users\\" in p and "\\program files" not in p:
        return "user_writable"
    if "\\program files" in p or "\\windows\\" in p or "%systemroot%" in p \
            or "c:/windows" in p or p.startswith("/usr/") or p.startswith("/opt/"):
        return "system_protected"
    return "other"


# ---------------------------------------------------------------------------
# State database (snapshots + caches)
# ---------------------------------------------------------------------------

class SummaryState:
    def __init__(self, path):
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.execute("""CREATE TABLE IF NOT EXISTS snapshots(
            kind TEXT NOT NULL, day TEXT NOT NULL, item_key TEXT NOT NULL,
            json TEXT NOT NULL, PRIMARY KEY(kind,day,item_key))""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS snapshot_meta(
            kind TEXT NOT NULL, day TEXT NOT NULL, ts TEXT NOT NULL,
            count INTEGER NOT NULL, PRIMARY KEY(kind,day))""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS sig_cache(
            path TEXT NOT NULL, sha256 TEXT NOT NULL, status TEXT, signer TEXT,
            checked_ts TEXT NOT NULL, PRIMARY KEY(path,sha256))""")
        self.db.commit()

    def store_snapshot(self, kind, day, items):
        with self.db:
            self.db.execute("delete from snapshots where kind=? and day=?", (kind, day))
            self.db.execute("delete from snapshot_meta where kind=? and day=?", (kind, day))
            self.db.executemany(
                "insert or replace into snapshots(kind,day,item_key,json) values(?,?,?,?)",
                [(kind, day, k, jdump(v)) for k, v in items.items()])
            self.db.execute(
                "insert into snapshot_meta(kind,day,ts,count) values(?,?,?,?)",
                (kind, day, now_iso(), len(items)))

    def load_snapshot(self, kind, day):
        rows = self.db.execute(
            "select item_key,json from snapshots where kind=? and day=?", (kind, day)).fetchall()
        return {k: json.loads(v) for k, v in rows}

    def snapshot_days(self, kind):
        return [r[0] for r in self.db.execute(
            "select distinct day from snapshots where kind=? order by day desc", (kind,)).fetchall()]

    def sig_get(self, path, sha256):
        row = self.db.execute(
            "select status,signer from sig_cache where path=? and sha256=?",
            (path, sha256 or "")).fetchone()
        return {"status": row[0], "signer": row[1]} if row else None

    def sig_put(self, path, sha256, status, signer):
        with self.db:
            self.db.execute(
                "insert or replace into sig_cache(path,sha256,status,signer,checked_ts) values(?,?,?,?,?)",
                (path, sha256 or "", status or "", signer or "", now_iso()))


# ---------------------------------------------------------------------------
# Live-system collectors (Windows-first, graceful elsewhere)
# ---------------------------------------------------------------------------

def parse_firewall_rule(text):
    parts = str(text).split("|")
    out = {}
    for part in parts:
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.lower()] = v
        elif part.startswith("v"):
            out["schema"] = part
    return out


def collect_firewall_rules():
    """Read the firewall rule store directly from the registry — full detail,
    no PowerShell, sub-second. Returns {rule_id: parsed_rule}."""
    rules = {}
    if not IS_WINDOWS:
        return rules
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules")
        i = 0
        while True:
            try:
                name, data, _ = winreg.EnumValue(key, i)
                parsed = parse_firewall_rule(data)
                parsed["rule_id"] = name
                rules[name] = parsed
                i += 1
            except OSError:
                break
        winreg.CloseKey(key)
    except OSError:
        pass
    return rules


RUNKEY_PATHS = [
    (winreg.HKEY_LOCAL_MACHINE if IS_WINDOWS else 0, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run"),
    (winreg.HKEY_LOCAL_MACHINE if IS_WINDOWS else 0, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE if IS_WINDOWS else 0, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM32\\Run"),
    (winreg.HKEY_CURRENT_USER if IS_WINDOWS else 0, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run"),
    (winreg.HKEY_CURRENT_USER if IS_WINDOWS else 0, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\RunOnce"),
]


def collect_run_keys():
    entries = {}
    if not IS_WINDOWS:
        return entries
    for hive, path, label in RUNKEY_PATHS:
        try:
            key = winreg.OpenKey(hive, path)
            i = 0
            while True:
                try:
                    name, data, _ = winreg.EnumValue(key, i)
                    entries[f"{label}:{name}"] = {
                        "hive": label, "name": name, "command": str(data)}
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(key)
        except OSError:
            continue
    return entries


def collect_services():
    services = {}
    if not IS_WINDOWS:
        return services
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services")
        i = 0
        while True:
            try:
                name = winreg.EnumKey(key, i)
            except OSError:
                break
            i += 1
            try:
                sub = winreg.OpenKey(key, name)
            except OSError:
                continue
            def val(n, default=None):
                try:
                    return winreg.QueryValueEx(sub, n)[0]
                except OSError:
                    return default
            image = val("ImagePath", "")
            services[name] = {
                "name": name, "image_path": str(image or ""),
                "start": val("Start", None), "type": val("Type", None),
                "display_name": str(val("DisplayName", "") or ""),
            }
            winreg.CloseKey(sub)
        winreg.CloseKey(key)
    except OSError:
        pass
    return services


def collect_scheduled_tasks():
    """PowerShell export of task name + executable actions. Empty off Windows."""
    if not IS_WINDOWS:
        return {}
    script = (
        "$tasks = Get-ScheduledTask -ErrorAction SilentlyContinue; "
        "$out = foreach ($t in $tasks) { "
        "  $acts = @(); foreach ($a in $t.Actions) { if ($a.Execute) { $acts += ($a.Execute + ' ' + $a.Arguments).Trim() } }; "
        "  [pscustomobject]@{ key = ($t.TaskPath + $t.TaskName); exec = ($acts -join ' ;; '); state = [string]$t.State } "
        "}; $out | ConvertTo-Json -Compress")
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True, text=True, timeout=120)
        data = json.loads(proc.stdout.strip() or "[]")
        if isinstance(data, dict):
            data = [data]
        return {row["key"]: {"task": row["key"], "exec": row.get("exec") or "",
                             "state": row.get("state") or ""} for row in data if row.get("key")}
    except Exception:
        return {}


def expand_env_path(path):
    if not IS_WINDOWS:
        return path
    out = str(path or "")
    for var, target in (("%systemroot%", os.environ.get("SystemRoot", r"C:\Windows")),
                        ("%localappdata%", os.environ.get("LOCALAPPDATA", "")),
                        ("%programfiles%", os.environ.get("ProgramFiles", r"C:\Program Files")),
                        ("%programfiles(x86)%", os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))):
        out = re.sub(re.escape(var), lambda _m, t=target: t, out, flags=re.IGNORECASE)
    return out


def extract_binary(command):
    """Pull the executable path out of a run-key/service/task command line."""
    text = expand_env_path(str(command or "").strip())
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 1:
            return text[1:end]
    m = re.match(r"([A-Za-z]:\\[^\s]+?\.(?:exe|dll|sys|bat|cmd|ps1|com))", text, re.IGNORECASE)
    if m:
        return m.group(1)
    first = text.split()[0] if text.split() else ""
    if re.search(r"\.(exe|dll|sys|bat|cmd|ps1|com)$", first, re.IGNORECASE):
        return first
    m = re.search(r"([A-Za-z]:\\[^\s]+)", text)
    return m.group(1) if m else first


def check_signatures(paths, state):
    """Batch Authenticode verification with caching. Returns {path: {status,signer}}."""
    results = {}
    pending = []
    for path in sorted({p for p in paths if p and (p.endswith(".exe") or p.endswith(".dll") or p.endswith(".sys"))}):
        cached = None
        if os.path.exists(path):
            import hashlib
            try:
                h = hashlib.sha256()
                with open(path, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                digest = h.hexdigest()
            except OSError:
                digest = ""
            cached = state.sig_get(path, digest) if digest else None
            if cached:
                results[path] = cached
            else:
                pending.append((path, digest))
        else:
            results[path] = {"status": "FileMissing", "signer": ""}
    if pending and IS_WINDOWS:
        flist = ";".join(p for p, _ in pending[:160]).replace("'", "''")
        script = (
            "$files = '" + flist + "' -split ';' | Where-Object { $_ }; "
            "$out = foreach ($f in $files) { "
            "  $s = Get-AuthenticodeSignature -FilePath $f -ErrorAction SilentlyContinue; "
            "  [pscustomobject]@{ path = $f; status = [string]$s.Status; signer = ($s.SignerCertificate.Subject -split ',')[0] } "
            "}; $out | ConvertTo-Json -Compress")
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
                capture_output=True, text=True, timeout=300)
            data = json.loads(proc.stdout.strip() or "[]")
            if isinstance(data, dict):
                data = [data]
            by_path = {p: d for p, d in pending}
            for row in data:
                path = row.get("path") or ""
                entry = {"status": row.get("status") or "", "signer": row.get("signer") or ""}
                results[path] = entry
                state.sig_put(path, by_path.get(path, ""), entry["status"], entry["signer"])
        except Exception:
            for path, _ in pending:
                results.setdefault(path, {"status": "CheckFailed", "signer": ""})
    return results


# ---------------------------------------------------------------------------
# Evidence queries
# ---------------------------------------------------------------------------

def open_ro(db_path):
    uri = "file:%s?mode=ro" % str(db_path).replace("\\", "/").replace(" ", "%20")
    con = sqlite3.connect(uri, uri=True)
    con.row_factory = sqlite3.Row
    return con


def query_network_active_exes(con, hours):
    cutoff = (dt.datetime.now(UTC) - dt.timedelta(hours=hours)).isoformat()
    rows = con.execute(
        """
        select exe, exe_sha256, process_name,
               sum(bytes_up)+sum(bytes_down) total, count(*) flows,
               min(first_seen) first_seen, max(last_seen) last_seen
        from traffic_stats
        where last_seen >= ? and coalesce(exe,'') != ''
        group by exe order by total desc
        """, (cutoff,)).fetchall()
    return [dict(r) for r in rows]


def query_beaconing(con, hours, min_flows=8):
    """Periodicity heuristic: many flows to one endpoint, regular spacing of
    flow first-seen timestamps, small mean transfer. Coefficient of variation
    of inter-arrival gaps < 0.35 is treated as regular."""
    cutoff = (dt.datetime.now(UTC) - dt.timedelta(hours=hours)).isoformat()
    shapes = con.execute(
        """
        select process_name, exe, remote_host, remote_port, count(*) flows,
               sum(bytes_up)+sum(bytes_down) total,
               avg(coalesce(bytes_up,0)+coalesce(bytes_down,0)) mean_bytes
        from traffic_stats
        where first_seen >= ? and remote_host not like '127.%'
          and coalesce(remote_host,'') not in ('','::1')
        group by process_name, remote_host, remote_port
        having flows >= ? and mean_bytes < 65536
        order by flows desc limit 400
        """, (cutoff, min_flows)).fetchall()
    findings = []
    for s in shapes:
        times = [r[0] for r in con.execute(
            """
            select first_seen from traffic_stats
            where coalesce(process_name,'') = coalesce(?, '')
              and remote_host = ? and coalesce(remote_port,0) = coalesce(?, 0)
              and first_seen >= ? order by first_seen
            """, (s["process_name"], s["remote_host"], s["remote_port"], cutoff)).fetchall()]
        gaps = []
        parsed = []
        for t in times:
            try:
                parsed.append(dt.datetime.fromisoformat(str(t).replace("Z", "+00:00")))
            except ValueError:
                pass
        for a, b in zip(parsed, parsed[1:]):
            gaps.append((b - a).total_seconds())
        if len(gaps) < 4:
            continue
        mean_gap = sum(gaps) / len(gaps)
        if mean_gap <= 0:
            continue
        var = sum((g - mean_gap) ** 2 for g in gaps) / len(gaps)
        cv = (var ** 0.5) / mean_gap
        if cv < 0.35:
            findings.append({
                "process": s["process_name"], "exe": s["exe"],
                "endpoint": f"{s['remote_host']}:{s['remote_port']}",
                "flows": s["flows"], "mean_gap_seconds": round(mean_gap, 1),
                "cv": round(cv, 3), "mean_bytes": round(s["mean_bytes"] or 0, 1),
                "total_bytes": s["total"],
            })
    return findings


def query_exfil_asymmetry(con, hours, min_up=5 * 1024 * 1024):
    cutoff = (dt.datetime.now(UTC) - dt.timedelta(hours=hours)).isoformat()
    rows = con.execute(
        """
        select process_name, exe, remote_host, remote_port,
               sum(bytes_up) up, sum(bytes_down) down
        from traffic_stats
        where last_seen >= ? and remote_host not like '127.%'
          and coalesce(remote_host,'') not in ('','::1')
        group by process_name, remote_host
        having up >= ?
        order by up desc limit 120
        """, (cutoff, min_up)).fetchall()
    out = []
    for r in rows:
        up, down = r["up"] or 0, r["down"] or 0
        total = up + down
        ratio = up / total if total else 0
        out.append({**dict(r), "up_ratio": round(ratio, 3)})
    return out


def query_events_window(con, hours, events):
    cutoff = (dt.datetime.now(UTC) - dt.timedelta(hours=hours)).isoformat()
    marks = ",".join("?" for _ in events)
    rows = con.execute(
        "select ts,event,severity,json from events where ts >= ? and event in (%s) order by id" % marks,
        (cutoff, *events)).fetchall()
    out = []
    for ts, ev, sev, j in rows:
        try:
            payload = json.loads(j)
        except Exception:
            payload = {}
        out.append({"ts": ts, "event": ev, "severity": sev, "payload": payload})
    return out


def query_system_principals(con, hours):
    cutoff = (dt.datetime.now(UTC) - dt.timedelta(hours=hours)).isoformat()
    rows = con.execute(
        """
        select process_name, exe, count(*) flows,
               sum(bytes_up)+sum(bytes_down) total
        from traffic_stats
        where last_seen >= ? and remote_host not like '127.%'
          and coalesce(remote_host,'') not in ('','::1')
        group by process_name order by total desc limit 300
        """, (cutoff,)).fetchall()
    system = []
    for r in rows:
        jrow = con.execute(
            "select json from traffic_stats where coalesce(process_name,'') = coalesce(?, '') and last_seen >= ? limit 1",
            (r["process_name"], cutoff)).fetchone()
        username = ""
        svc = ""
        if jrow:
            try:
                proc = (json.loads(jrow[0]).get("process") or {})
                username = proc.get("username") or ""
                svc = proc.get("service_primary") or ",".join(proc.get("service_names") or [])
            except Exception:
                pass
        u = username.lower()
        if "system" in u or u in ("root",) or svc:
            system.append({**dict(r), "username": username, "service": svc})
    return system


# ---------------------------------------------------------------------------
# Section analysis
# ---------------------------------------------------------------------------

W_VOLATILE = 30
W_UNSIGNED = 25
W_INBOUND_ALLOW = 20
W_NOVEL = 12
W_PERSISTENCE = 18
W_DRIVER = 22
W_BEACON = 26
W_EXFIL = 20
W_TRACKER = 8


def section_firewall(state, day):
    findings = []
    current = collect_firewall_rules()
    meta = {"count": len(current), "supported": IS_WINDOWS, "baseline": False}
    if not IS_WINDOWS:
        meta["note"] = "firewall registry enumeration is Windows-specific"
        return findings, meta
    days = state.snapshot_days("firewall")
    previous = None
    for d in days:
        if d != day:
            previous = d
            break
    prior = state.load_snapshot("firewall", previous) if previous else {}
    state.store_snapshot("firewall", day, current)
    if not prior:
        meta["baseline"] = True
        meta["note"] = "first snapshot — baseline established, diffs appear from the next run"
        return findings, meta
    meta["diff_vs"] = previous
    for rid, rule in sorted(current.items()):
        old = prior.get(rid)
        active = str(rule.get("active", "")).upper() == "TRUE"
        action = str(rule.get("action", "")).lower()
        direction = str(rule.get("dir", "")).lower()
        app = expand_env_path(rule.get("app", ""))
        trust = path_trust(app)
        if old is None:
            weight = W_NOVEL
            if direction == "in" and action == "allow":
                weight += W_INBOUND_ALLOW
            if trust in ("volatile_temp", "user_writable"):
                weight += W_VOLATILE
            findings.append({
                "kind": "firewall_rule_added", "weight": weight,
                "summary": f"new firewall rule: {rule.get('name') or rid} — {direction}/{action}"
                           + (f" app {app}" if app else ""),
                "detail": {"rule": rule, "direction": direction, "action": action,
                           "app": app, "path_trust": trust, "active": active},
            })
        elif jdump({k: v for k, v in rule.items() if k != "rule_id"}) != \
                jdump({k: v for k, v in old.items() if k != "rule_id"}):
            findings.append({
                "kind": "firewall_rule_changed", "weight": 8,
                "summary": f"firewall rule changed: {rule.get('name') or rid}",
                "detail": {"before": old, "after": rule},
            })
    for rid, rule in sorted(prior.items()):
        if rid not in current:
            findings.append({
                "kind": "firewall_rule_removed", "weight": 10,
                "summary": f"firewall rule removed: {rule.get('name') or rid}",
                "detail": {"rule": rule},
            })
    meta["new_count"] = sum(1 for f in findings if f["kind"] == "firewall_rule_added")
    return findings, meta


def section_persistence(state, day, sig_results):
    findings = []
    meta = {"supported": IS_WINDOWS}
    if not IS_WINDOWS:
        meta["note"] = "persistence diffing currently implements Windows surfaces"
        return findings, meta
    collectors = {
        "runkeys": collect_run_keys(),
        "services": collect_services(),
        "tasks": collect_scheduled_tasks(),
    }
    for kind, current in collectors.items():
        days = state.snapshot_days(kind)
        previous = next((d for d in days if d != day), None)
        prior = state.load_snapshot(kind, previous) if previous else {}
        state.store_snapshot(kind, day, current)
        meta[f"{kind}_count"] = len(current)
        if not prior:
            meta.setdefault("baseline", []).append(kind)
            continue
        for key, item in sorted(current.items()):
            if key in prior:
                continue
            if kind == "runkeys":
                binary = extract_binary(item.get("command"))
            elif kind == "services":
                binary = extract_binary(item.get("image_path"))
            else:
                binary = extract_binary(item.get("exec"))
            trust = path_trust(binary)
            sig = sig_results.get(binary, {}) if binary else {}
            weight = W_NOVEL + W_PERSISTENCE
            if trust in ("volatile_temp", "user_writable"):
                weight += W_VOLATILE
            if sig.get("status") not in ("Valid", None, ""):
                weight += W_UNSIGNED
            elif sig.get("status") in (None, "") and binary:
                weight += W_UNSIGNED // 2
            findings.append({
                "kind": f"persistence_{kind}_added", "weight": weight,
                "summary": f"new {kind[:-1]} entry: {key}"
                           + (f" → {binary}" if binary else ""),
                "detail": {"entry": item, "binary": binary, "path_trust": trust,
                           "signature": sig or None},
            })
    return findings, meta


def collect_audit_binaries(persist_meta_needed, con, hours, state):
    """Distinct executables to signature-audit: network-active in the window
    plus persistence-referenced binaries."""
    exes = {}
    for row in query_network_active_exes(con, hours):
        exes[row["exe"]] = row
    return exes


CAPTURE_MODULES = ("wpcap.dll", "packet.dll", "npcap.dll", "npfsec.dll", "windivert.dll", "windivert14.dll")


def scan_capture_modules():
    """Per-process detection of raw capture/injection capability on Windows:
    a process using Npcap/WinPcap must load wpcap.dll/Packet.dll. This is the
    direct semantic analog of Linux /proc/net/raw per-process detection —
    capability attribution without packet capture duplication."""
    out = []
    if not IS_WINDOWS:
        return out
    try:
        import psutil
    except ImportError:
        return out
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            maps = proc.memory_maps()
            hits = sorted({os.path.basename(m.path).lower() for m in maps
                           if m.path and os.path.basename(m.path).lower() in CAPTURE_MODULES})
            if hits:
                out.append({
                    "pid": proc.info.get("pid"), "name": proc.info.get("name"),
                    "exe": proc.info.get("exe"), "capture_modules": hits})
        except Exception:
            continue
    return out


NETWORK_DRIVER_HINTS = (
    "npcap", "npf", "windivert", "netfilter", "wfp", "ndis", "filter",
    "capture", "sniff", "tap", "tunnel", "vpn", "wireguard", "openvpn")


def scan_loaded_drivers():
    """Kernel-level driver inventory: type=1 (kernel) services from SCM registry. Read-only."""
    drivers = {}
    if not IS_WINDOWS:
        return drivers
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services")
        i = 0
        while True:
            try:
                name = winreg.EnumKey(key, i)
            except OSError:
                break
            i += 1
            try:
                sub = winreg.OpenKey(key, name)
                def val(n, d=None):
                    try:
                        return winreg.QueryValueEx(sub, n)[0]
                    except OSError:
                        return d
                if val("Type") == 1:
                    drivers[name] = {
                        "name": name, "image": str(val("ImagePath", "") or ""),
                        "start": val("Start"), "display": str(val("DisplayName", "") or ""),
                        "network_hinted": any(h in name.lower() or h in str(val("ImagePath", "")).lower()
                                              for h in NETWORK_DRIVER_HINTS)}
                winreg.CloseKey(sub)
            except OSError:
                continue
        winreg.CloseKey(key)
    except OSError:
        pass
    return drivers


def scan_adapter_bindings():
    """Kernel interception activation surface: which filter drivers are bound
    to network adapters. npcap/WinDivert only intercept when bound."""
    if not IS_WINDOWS:
        return []
    script = (
        "$b = Get-NetAdapterBinding -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq $true }; "
        "$out = foreach ($x in $b) { [pscustomobject]@{ adapter = $x.Name; component = $x.ComponentID; display = $x.DisplayName } }; "
        "$out | ConvertTo-Json -Compress")
    try:
        proc = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
                              capture_output=True, text=True, timeout=120)
        data = json.loads(proc.stdout.strip() or "[]")
        if isinstance(data, dict):
            data = [data]
        interesting = []
        for row in data:
            comp = (row.get("component") or "").lower()
            disp = (row.get("display") or "").lower()
            if any(h in comp or h in disp for h in ("npcap", "npf", "windivert", "filter", "vpn", "tap", "capture")):
                interesting.append(row)
        return interesting
    except Exception:
        return []


DANGEROUS_PRIVILEGES = ("SeLoadDriverPrivilege", "SeDebugPrivilege", "SeImpersonatePrivilege",
                        "SeTcbPrivilege", "SeBackupPrivilege", "SeRestorePrivilege")


def scan_token_privileges(net_active_pids):
    """Privilege scan: processes holding kernel-relevant token privileges,
    cross-referenced with network activity. Pure ctypes, read-only."""
    findings = []
    if not IS_WINDOWS:
        return findings
    import ctypes
    from ctypes import wintypes
    advapi = ctypes.windll.advapi32
    kernel32 = ctypes.windll.kernel32
    TOKEN_QUERY = 0x0008
    PROCESS_QUERY_LIMITED = 0x1000
    TokenPrivileges = 3

    def luid_lookup(name):
        luid = wintypes.LARGE_INTEGER()
        if advapi.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
            return luid.value
        return None

    priv_luids = {n: luid_lookup(n) for n in DANGEROUS_PRIVILEGES}
    priv_luids = {k: v for k, v in priv_luids.items() if v is not None}
    try:
        import psutil
    except ImportError:
        return findings
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        pid = proc.info.get("pid") or 0
        if pid < 100:
            continue
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED, False, pid)
        if not handle:
            continue
        try:
            token = wintypes.HANDLE()
            if not advapi.OpenProcessToken(handle, TOKEN_QUERY, ctypes.byref(token)):
                continue
            try:
                size = wintypes.DWORD()
                advapi.GetTokenInformation(token, TokenPrivileges, None, 0, ctypes.byref(size))
                buf = ctypes.create_string_buffer(size.value)
                if not advapi.GetTokenInformation(token, TokenPrivileges, buf, size, ctypes.byref(size)):
                    continue
                count = ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD)).contents.value
                entry_size = 12
                held = []
                for idx in range(min(count, 64)):
                    off = 4 + idx * entry_size
                    luid_val = int.from_bytes(buf.raw[off:off + 8], "little")
                    attrs = int.from_bytes(buf.raw[off + 8:off + 12], "little")
                    for pname, pluid in priv_luids.items():
                        if luid_val == pluid:
                            held.append({"privilege": pname, "enabled": bool(attrs & 2)})
                dangerous = [h for h in held if h["privilege"] in
                             ("SeLoadDriverPrivilege", "SeTcbPrivilege", "SeDebugPrivilege")]
                if dangerous:
                    findings.append({
                        "pid": pid, "name": proc.info.get("name"), "exe": proc.info.get("exe"),
                        "dangerous_privileges": held,
                        "network_active": pid in net_active_pids})
            finally:
                kernel32.CloseHandle(token)
        finally:
            kernel32.CloseHandle(handle)
    return findings


def analyze(con, state, hours, live=True):
    day = today_utc()
    report = {"generated_ts": now_iso(), "window_hours": hours, "sections": {}}
    master = []

    # --- signature audit base: network-active executables in window
    net_exes = collect_audit_binaries(None, con, hours, state)
    sig_targets = set(net_exes)

    # pre-scan persistence binaries so their signatures are available to the
    # persistence section too
    if IS_WINDOWS and live:
        for command in [*(e.get("command") for e in collect_run_keys().values()),
                        *(s.get("image_path") for s in collect_services().values())]:
            b = extract_binary(command)
            if b:
                sig_targets.add(b)
        for t in collect_scheduled_tasks().values():
            b = extract_binary(t.get("exec"))
            if b:
                sig_targets.add(b)
    sig_results = check_signatures(sorted(sig_targets), state) if live or IS_WINDOWS else {}

    # --- firewall
    fw_findings, fw_meta = section_firewall(state, day) if live else ([], {"note": "live system disabled"})
    report["sections"]["firewall"] = {"meta": fw_meta, "findings": fw_findings}

    # --- persistence
    pe_findings, pe_meta = section_persistence(state, day, sig_results) if live else ([], {"note": "live system disabled"})
    report["sections"]["persistence"] = {"meta": pe_meta, "findings": pe_findings}

    # --- unsigned / invalid binaries with network activity
    sig_findings = []
    for exe, row in net_exes.items():
        sig = sig_results.get(exe)
        if not sig:
            continue
        status = sig.get("status") or ""
        if status in ("Valid",):
            continue
        trust = path_trust(exe)
        weight = W_UNSIGNED
        if status in ("HashMismatch", "Incompatible", "NotTrusted", "Revoked"):
            weight += 15
        if trust in ("volatile_temp", "user_writable"):
            weight += W_VOLATILE
        if (row.get("total") or 0) > 10 * 1024 * 1024:
            weight += 8
        sig_findings.append({
            "kind": "unsigned_network_binary", "weight": weight,
            "summary": f"{status or 'unsigned'} binary network-active: {row['process_name'] or exe} "
                       f"({qbytes(row.get('total'))})",
            "detail": {"exe": exe, "sha256": row.get("exe_sha256"), "status": status,
                       "signer": sig.get("signer"), "path_trust": trust,
                       "total_bytes": row.get("total"), "flows": row.get("flows"),
                       "last_seen": row.get("last_seen")},
        })
    report["sections"]["signature_audit"] = {
        "meta": {"audited": len(sig_results), "flagged": len(sig_findings)},
        "findings": sorted(sig_findings, key=lambda x: -x["weight"])}

    # --- malware-pattern inference from events
    events = query_events_window(con, hours, [
        "novel_process_image", "novel_driver_image", "novel_listener_profile",
        "process_integrity_malformed", "self_integrity_changed", "novel_inbound_peer_activity"])
    mal_findings = []
    driver_rows = []
    listeners = []
    integrity_rows = {}
    for e in events:
        p = e["payload"]
        if e["event"] == "novel_driver_image":
            driver = p.get("driver") or {}
            sigstatus = (driver.get("signature_status") or "").lower()
            signed_by = driver.get("signature") or ""
            weight = W_DRIVER + W_NOVEL
            if sigstatus and sigstatus not in ("valid",):
                weight += W_UNSIGNED
            driver_rows.append({"driver": driver, "ts": e["ts"], "weight": weight,
                                "signature_status": sigstatus, "signed_by": signed_by})
            mal_findings.append({
                "kind": "driver_load", "weight": weight,
                "summary": f"driver load: {driver.get('image') or '?'} "
                           f"({'signed by ' + signed_by if signed_by else 'unsigned/unknown'})",
                "detail": {"driver": driver, "ts": e["ts"]}})
        elif e["event"] == "novel_process_image":
            proc = p.get("process") or {}
            exe = proc.get("exe") or ""
            trust = path_trust(exe)
            weight = W_NOVEL
            if trust == "volatile_temp":
                weight += W_VOLATILE
            elif trust == "user_writable":
                weight += 6  # most legitimate Windows user software lives here
            sig = sig_results.get(exe) or {}
            if sig.get("status") and sig.get("status") != "Valid":
                weight += W_UNSIGNED
            mal_findings.append({
                "kind": "novel_process_image", "weight": weight,
                "summary": f"new process image: {exe or proc.get('name')} ({trust})",
                "detail": {"exe": exe, "path_trust": trust,
                           "signature": sig or None, "ts": e["ts"]}})
        elif e["event"] == "novel_listener_profile":
            sock = p.get("socket") or {}
            listeners.append({"socket": sock, "ts": e["ts"]})
        elif e["event"] in ("process_integrity_malformed", "self_integrity_changed"):
            integrity_rows.setdefault(e["event"], []).append(e["ts"])

    for kind, tss in sorted(integrity_rows.items()):
        # self-integrity changes are expected on redeploy; malformed scan rows
        # deserve more weight. Repeated identical rows collapse into one entry.
        base = 28 if kind == "self_integrity_changed" else 34
        count = len(tss)
        mal_findings.append({
            "kind": kind, "weight": base,
            "summary": f"{kind}: {count} integrity finding(s) in window "
                       f"(latest {tss[-1][:19]}); verify against deployment history",
            "detail": {"count": count, "timestamps": tss[-5:]}})

    # Noise reduction 1: collapse repeated novel-process-image rows for the
    # same executable path into one finding (the highest-weight instance),
    # recording repetition. Randomized temp extraction paths from the same
    # product (e.g. VS installer ServiceHub) collapse on their stable suffix.
    collapsed = {}
    for f in mal_findings:
        if f["kind"] != "novel_process_image":
            continue
        exe = (f["detail"].get("exe") or "").lower()
        # normalize random temp extraction dirs: <Temp>\<8-10 random chars>.xyz\...
        norm = re.sub(r"\\temp\\[a-z0-9]{6,12}\.[a-z0-9]{3}\\",
                      lambda _m: "\\temp\\<extract>\\", exe)
        key = norm or exe
        prev = collapsed.get(key)
        if prev is None or f["weight"] > prev["weight"]:
            if prev is not None:
                f["detail"]["repeat_count"] = prev["detail"].get("repeat_count", 1) + 1
            collapsed[key] = f
        else:
            prev["detail"]["repeat_count"] = prev["detail"].get("repeat_count", 1) + 1
    deduped = [f for f in mal_findings if f["kind"] != "novel_process_image"]
    for f in collapsed.values():
        reps = f["detail"].get("repeat_count", 1)
        if reps > 1:
            f["summary"] += f" (x{reps} variants)"
    deduped.extend(collapsed.values())
    mal_findings = deduped

    # Noise reduction 2: listeners are only security-interesting when they
    # expose a non-loopback surface; loopback IPC listeners are expected
    # constant churn on a developer workstation. External listeners are
    # deduplicated by process+endpoint shape.
    listener_shapes = {}
    loopback_dropped = 0
    for item in listeners:
        sock = item["socket"] or {}
        local = str(sock.get("local") or "")
        proc = ((sock.get("process") or {}) if isinstance(sock.get("process"), dict) else {})
        pname = proc.get("name") or sock.get("process_name") or "unknown"
        if local.startswith(("127.", "[::1]", "::1:")):
            loopback_dropped += 1
            continue
        key = (pname, local)
        if key not in listener_shapes:
            listener_shapes[key] = {
                "kind": "novel_listener_external", "weight": W_NOVEL + 14,
                "summary": f"new external listener: {pname} on {local}",
                "detail": {"socket": sock, "ts": item["ts"], "process": pname}}
    mal_findings.extend(listener_shapes.values())
    report["sections"]["malware_patterns"] = {
        "meta": {"events_examined": len(events),
                 "loopback_listeners_dropped": loopback_dropped,
                 "external_listener_shapes": len(listener_shapes)},
        "findings": mal_findings}

    # --- composite: new listener + new inbound allow firewall rule
    inbound_allows = [f for f in fw_findings
                      if f["kind"] == "firewall_rule_added"
                      and f["detail"].get("direction") == "in"
                      and f["detail"].get("action") == "allow"]
    composites = []
    for listener in listeners:
        sock = listener["socket"] or {}
        lport = None
        local = str(sock.get("local") or "")
        if ":" in local:
            try:
                lport = int(local.rsplit(":", 1)[1])
            except ValueError:
                pass
        for rule in inbound_allows:
            r = rule["detail"].get("rule") or {}
            lport_rule = str(r.get("lport") or "")
            if lport and lport_rule and str(lport) in lport_rule.split(","):
                composites.append({
                    "kind": "listener_firewall_correlation", "weight": 55,
                    "summary": f"composite: new listener on :{lport} coincides with new inbound firewall allow "
                               f"'{r.get('name') or r.get('rule_id')}'",
                    "detail": {"listener": sock, "rule": r, "ts": listener["ts"]}})
    report["sections"]["correlations"] = {"meta": {"count": len(composites)}, "findings": composites}

    # --- beaconing
    beacons = query_beaconing(con, hours)
    beacon_findings = []
    for b in beacons[:30]:
        weight = W_BEACON
        if b["mean_gap_seconds"] < 120:
            weight += 6
        trust = path_trust(b.get("exe"))
        if trust in ("volatile_temp", "user_writable"):
            weight += W_VOLATILE
        beacon_findings.append({
            "kind": "beaconing_pattern", "weight": weight,
            "summary": f"periodic contact: {b['process']} → {b['endpoint']} every "
                       f"~{int(b['mean_gap_seconds'])}s (cv={b['cv']}, {b['flows']} flows)",
            "detail": b})
    report["sections"]["beaconing"] = {"meta": {"candidates": len(beacons)},
                                       "findings": beacon_findings}

    # --- exfil asymmetry
    exfil = query_exfil_asymmetry(con, hours)
    exfil_findings = []
    known_uploaders = ("devin.exe", "onedrive.exe", "firefox.exe", "msedge.exe",
                       "chrome.exe", "dropbox.exe", "steam.exe", "epicgameslauncher.exe",
                       "fluxer.exe", "telegram.exe", "ssh.exe", "sync.exe")
    for x in exfil:
        proc = (x.get("process_name") or "").lower()
        if x["up_ratio"] < 0.8 or proc in known_uploaders:
            continue
        weight = W_EXFIL + (10 if x["up_ratio"] > 0.95 else 0)
        trust = path_trust(x.get("exe"))
        if trust in ("volatile_temp", "user_writable"):
            weight += W_VOLATILE
        exfil_findings.append({
            "kind": "exfil_asymmetry", "weight": weight,
            "summary": f"upload-heavy: {x['process_name']} → {x['remote_host']} "
                       f"{qbytes(x['up'])} up vs {qbytes(x['down'])} down ({x['up_ratio'] * 100:.0f}% up)",
            "detail": x})
    report["sections"]["exfil"] = {"meta": {"rows_examined": len(exfil)},
                                   "findings": exfil_findings}

    # --- tracking inference: sustained small-flow periodic contact is the
    # structural shape of telemetry/tracking beacons — reuse the beacon
    # candidate list at weaker significance.
    track_findings = []
    for b in beacons:
        if b["flows"] >= 12 and (b.get("mean_bytes") or 0) < 8192:
            track_findings.append({
                "kind": "tracking_pattern", "weight": W_TRACKER,
                "summary": f"telemetry-shaped contact: {b['process']} → {b['endpoint']} "
                           f"({b['flows']} small exchanges)",
                "detail": b})
    report["sections"]["tracking"] = {"meta": {}, "findings": track_findings}

    # --- system-permission activity
    sysrows = query_system_principals(con, hours)
    sys_findings = []
    for s in sysrows[:25]:
        if (s.get("total") or 0) < 64 * 1024:
            continue
        label = s.get("service") or s.get("username") or "system-context"
        sys_findings.append({
            "kind": "system_principal_network", "weight": 6,
            "summary": f"system-context network principal: {s['process_name']}"
                       + (f" [{s['service']}]" if s.get("service") else "")
                       + f" — {qbytes(s.get('total'))}",
            "detail": s})
    report["sections"]["system_permission"] = {"meta": {"principals": len(sysrows)},
                                               "findings": sys_findings}

    # --- capture-capability module scan (Windows raw-socket analog)
    capscan = scan_capture_modules() if live else []
    cap_findings = []
    for hit in capscan:
        trust = path_trust(hit.get("exe"))
        weight = 35 + (W_VOLATILE if trust in ("volatile_temp", "user_writable") else 0)
        cap_findings.append({
            "kind": "capture_capability_loaded", "weight": weight,
            "summary": f"raw capture capability loaded: {hit.get('name')} (pid {hit.get('pid')}) "
                       f"has {', '.join(hit.get('capture_modules') or [])}",
            "detail": {**hit, "path_trust": trust,
                       "ai_hint": "Loading wpcap/Packet dlls means the process can capture and "
                                  "inject raw packets. Legitimate users: Wireshark/dumpcap, "
                                  "npcap-aware monitors. Verify identity and signer before any verdict."}})
    report["sections"]["capture_capability"] = {
        "meta": {"processes_with_capability": len(capscan),
                 "note": "windows per-process raw-capability analog of linux /proc/net/raw detection"},
        "findings": cap_findings}

    # --- kernel/driver-level privilege scanning (Windows raw-socket elevation)
    kl_findings = []
    kl_meta = {"supported": IS_WINDOWS}
    if IS_WINDOWS and live:
        day = today_utc()
        drivers = scan_loaded_drivers()
        kl_meta["kernel_driver_count"] = len(drivers)
        kl_meta["network_hinted_drivers"] = sum(1 for d in drivers.values() if d["network_hinted"])
        days = state.snapshot_days("kernel_drivers")
        previous = next((d for d in days if d != day), None)
        prior = state.load_snapshot("kernel_drivers", previous) if previous else {}
        state.store_snapshot("kernel_drivers", day, drivers)
        for name, drv in sorted(drivers.items()):
            if name not in prior:
                weight = W_DRIVER + W_NOVEL + (20 if drv["network_hinted"] else 0)
                kl_findings.append({
                    "kind": "kernel_driver_new", "weight": weight if prior else 5,
                    "summary": f"new kernel driver: {name} ({drv['image'][-60:]})"
                               + (" [network-capable]" if drv["network_hinted"] else ""),
                    "detail": {**drv, "baseline": not prior,
                               "ai_hint": "Kernel drivers operate below all user-mode visibility. "
                                          "Network-capable new drivers are the interception surface "
                                          "for raw traffic. Verify signer and installation source."}})
        bindings = scan_adapter_bindings()
        kl_meta["interception_bindings"] = len(bindings)
        for b in bindings:
            kl_findings.append({
                "kind": "filter_driver_bound", "weight": 30,
                "summary": f"interception-capable filter bound: {b.get('display') or b.get('component')} on {b.get('adapter')}",
                "detail": {**b, "ai_hint": "A bound filter driver is ACTIVE kernel-level packet "
                              "interception, not just installed capability. npcap/vpn bindings are "
                              "typically legitimate; anything else needs owner verification."}})
        net_pids = set()
        try:
            cutoff = (dt.datetime.now(UTC) - dt.timedelta(hours=hours)).isoformat()
            for row in con.execute("select distinct json from traffic_stats where last_seen >= ? limit 500", (cutoff,)):
                try:
                    p = (json.loads(row[0]).get("process") or {})
                    if p.get("pid"):
                        net_pids.add(p["pid"])
                except Exception:
                    pass
        except Exception:
            pass
        privscan = scan_token_privileges(net_pids)
        kl_meta["dangerous_privilege_holders"] = len(privscan)
        for ps in privscan:
            weight = 25 + (15 if ps.get("network_active") else 0)
            privs = ", ".join(h["privilege"].replace("Privilege", "") + ("(on)" if h["enabled"] else "(off)")
                              for h in ps.get("dangerous_privileges") or [])
            kl_findings.append({
                "kind": "dangerous_privilege_process", "weight": weight,
                "summary": f"kernel-capable privileges: {ps.get('name')} (pid {ps.get('pid')}) holds {privs}"
                           + (" [network-active]" if ps.get("network_active") else ""),
                "detail": {**ps, "ai_hint": "SeLoadDriverPrivilege enables kernel escalation; combined "
                              "with network activity it is the loadable-rootkit shape. System services "
                              "hold these legitimately — verify binary signer and service identity."}})
    report["sections"]["kernel_level"] = {"meta": kl_meta, "findings": kl_findings}

    # --- open-port diagnosis: listener exposure with reversible disable recommendations
    op_meta = {"supported": True, "note": "exposure = bind scope x firewall coverage x peer evidence; "
                                          "recommendations are review-queue only, never auto-applied"}
    op_findings = []
    if live:
        fw_allows = firewall_inbound_allows() if IS_WINDOWS else []
        listeners = enumerate_listeners()
        op_meta["listener_count"] = len(listeners)
        op_meta["firewall_allow_rules_loaded"] = len(fw_allows)
        seen_prog_ports = set()
        for ln in listeners:
            exe = (ln.get("exe") or "").lower()
            key = (exe, ln.get("port"), ln.get("protocol"))
            if key in seen_prog_ports:
                continue
            seen_prog_ports.add(key)
            if ln.get("bind_scope") == "loopback":
                continue  # loopback-only listeners are not remote-reachable by construction
            sig = signer_status(ln.get("exe"))
            fw_match = firewall_rule_matches(fw_allows, ln.get("exe"), ln.get("port"), "Allow")
            fw_blocks = firewall_rule_matches(fw_allows, ln.get("exe"), ln.get("port"), "Block")
            peers = listener_remote_peers(con, ln.get("port"), ln.get("protocol")) if con else {"rows": 0, "peers": []}
            critical = os.path.basename(exe) in ("wininit.exe", "lsass.exe", "services.exe", "csrss.exe",
                                                 "smss.exe", "winlogon.exe", "svchost.exe", "system")
            reachable_now = bool(fw_match) and not bool(fw_blocks)
            weight = 10
            if fw_blocks:
                weight = 3  # control already in place — informational
            if reachable_now:
                weight += 30  # an enabled allow rule makes it reachable right now
            if ln.get("bind_scope") == "wildcard":
                weight += 10
            if peers.get("peers"):
                weight += 15  # remote peers have actually connected — proven exposure
            if sig not in ("valid",):
                weight += 15
            prog_disp = ln.get("exe") or ln.get("name") or "?"
            rule_name = "SentinelDiff Block Inbound %s %s" % (os.path.basename(prog_disp), ln.get("port"))
            block_cmd = ""
            rollback_cmd = ""
            if IS_WINDOWS:
                block_cmd = ("New-NetFirewallRule -DisplayName '%s' -Direction Inbound -Action Block "
                             "-Program '%s' -Protocol %s -RemoteAddress Any -Profile Any"
                             % (rule_name, prog_disp, str(ln.get("protocol", "tcp")).upper()))
                rollback_cmd = "Remove-NetFirewallRule -DisplayName '%s'" % rule_name
            op_findings.append({
                "kind": "open_port_exposure", "weight": weight,
                "summary": "listener %s (pid %s) %s/%s %s-bound — %s" % (
                    ln.get("name") or "?", ln.get("pid"), ln.get("protocol"), ln.get("port"),
                    ln.get("bind_scope"),
                    "BLOCKED by rule: " + "; ".join(b["name"] for b in fw_blocks) if fw_blocks
                    else "REACHABLE: enabled firewall allow rule matches" if reachable_now
                    else "no enabled allow rule (default-deny protected now, fragile)"),
                "detail": {
                    **ln, "signature": sig, "firewall_allow_match": fw_match,
                    "firewall_block_match": fw_blocks,
                    "remote_peer_evidence": peers,
                    "system_critical_process": critical,
                    "recommended_action": {
                        "type": "program_scoped_inbound_block",
                        "apply": block_cmd,
                        "rollback": rollback_cmd,
                        "constraint": "review first: block rules override allows in Windows Firewall; "
                                      "loopback/ALPC local IPC is unaffected — local service functionality "
                                      "of Windows RPC listeners does not depend on TCP loopback",
                        "never_process_action": critical,
                    },
                    "ai_hint": ("System-critical process — never kill or disable the process itself; "
                                "only network restriction is safe." if critical else
                                "Verify the service is needed remotely at all; if loopback-only usage "
                                "is observed, inbound blocking is impact-free.")}})
    report["sections"]["open_ports"] = {"meta": op_meta, "findings": op_findings}

    # --- master significance ordering
    for section, payload in report["sections"].items():
        for f in payload.get("findings", []):
            f["section"] = section
            master.append(f)
    master.sort(key=lambda x: -x.get("weight", 0))
    report["master"] = master
    report["counts"] = {s: len(p.get("findings", [])) for s, p in report["sections"].items()}
    return report


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def render_md(report, top):
    L = []
    L.append("# SentinelDiff daily activity summary")
    L.append("")
    L.append(f"Generated: {report['generated_ts']} — window {report['window_hours']}h")
    L.append("")
    counts = report.get("counts") or {}
    L.append("Sections: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    L.append("")
    L.append(f"## Master significance table (top {top})")
    L.append("")
    L.append("| weight | section | finding |")
    L.append("| ---: | --- | --- |")
    for f in report.get("master", [])[:top]:
        L.append(f"| {f.get('weight', 0)} | {f.get('section')} | {f.get('summary')} |")
    if not report.get("master"):
        L.append("| - | - | _no findings in window_ |")
    L.append("")
    order = ["correlations", "signature_audit", "malware_patterns", "persistence",
             "firewall", "beaconing", "exfil", "tracking", "system_permission"]
    for section in order:
        payload = report["sections"].get(section) or {}
        findings = payload.get("findings") or []
        meta = payload.get("meta") or {}
        L.append(f"## {section} ({len(findings)})")
        L.append("")
        notes = []
        if meta.get("baseline"):
            notes.append("baseline established this run — diffs appear from the next run")
        if meta.get("note"):
            notes.append(meta["note"])
        if meta.get("count") is not None:
            notes.append(f"snapshot count: {meta['count']}")
        if meta.get("diff_vs"):
            notes.append(f"diffed against: {meta['diff_vs']}")
        if notes:
            L.append("_" + "; ".join(notes) + "_")
            L.append("")
        for f in findings[:top]:
            L.append(f"- **[{f.get('weight', 0)}]** {f.get('summary')}")
        if len(findings) > top:
            L.append(f"- … {len(findings) - top} more in the JSON report")
        if not findings:
            L.append("- _none_")
        L.append("")
    return "\n".join(L) + "\n"


def enumerate_listeners():
    """All TCP/UDP listeners with process attribution and bind-scope classification."""
    out = []
    try:
        import psutil
    except Exception:
        return out
    try:
        conns = list(psutil.net_connections(kind="tcp")) + list(psutil.net_connections(kind="udp"))
    except Exception:
        return out
    seen = set()
    for cn in conns:
        proto = "tcp" if cn.type == 1 else "udp"
        if proto == "tcp" and cn.status != "LISTEN":
            continue
        if proto == "udp" and cn.status not in ("NONE", "LISTEN"):
            continue
        laddr = cn.laddr
        if not laddr:
            continue
        host, port = laddr.ip, laddr.port
        if not port:
            continue
        key = (proto, host, port, cn.pid)
        if key in seen:
            continue
        seen.add(key)
        if host in ("127.0.0.1", "::1"):
            scope = "loopback"
        elif host in ("0.0.0.0", "::"):
            scope = "wildcard"
        else:
            scope = "interface"
        name, exe = "", ""
        if cn.pid:
            try:
                p = psutil.Process(cn.pid)
                name = p.name()
                exe = p.exe() or ""
            except Exception:
                pass
        out.append({"protocol": proto, "host": host, "port": port, "pid": cn.pid or 0,
                    "name": name, "exe": exe, "bind_scope": scope})
    return out


def firewall_inbound_allows():
    """Enabled inbound ALLOW rules with program filters — one PowerShell batch call."""
    out = []
    try:
        # performant pattern: three bulk queries + client-side join. Per-rule filter
        # lookups are individual WMI round-trips and time out on real systems.
        ps = ("$rules = @(Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction SilentlyContinue); "
              "$afs = @{}; Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | ForEach-Object { $afs[$_.InstanceID] = $_.Program }; "
              "$pfs = @{}; Get-NetFirewallPortFilter -ErrorAction SilentlyContinue | ForEach-Object { $pfs[$_.InstanceID] = $_.LocalPort }; "
              "foreach ($r in $rules) { "
              "$prog = if ($afs.ContainsKey($r.InstanceID)) { $afs[$r.InstanceID] } else { 'Any' }; "
              "$lport = if ($pfs.ContainsKey($r.InstanceID)) { $pfs[$r.InstanceID] } else { 'Any' }; "
              "Write-Output ($r.DisplayName + '|' + $prog + '|' + $r.Action + '|' + $lport) }")
        r = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                           capture_output=True, text=True, timeout=60)
        for line in (r.stdout or "").splitlines():
            line = line.strip()
            if "|" in line:
                parts = line.rsplit("|", 3)
                if len(parts) == 4:
                    out.append({"name": parts[0].strip(), "program": parts[1].strip(),
                                "action": parts[2].strip(), "local_port": parts[3].strip()})
    except Exception:
        pass
    return out


def firewall_rule_matches(rules, exe, port=None, action="Allow"):
    """Enabled inbound rules of the given action whose program/port filter covers this executable.
    Port-scoped rules (program=Any, specific LocalPort) match any program on that port."""
    exe_l = (exe or "").lower().replace("/", "\\")
    hits = []
    for a in rules:
        if (a.get("action") or "Allow").lower() != action.lower():
            continue
        prog = (a.get("program") or "Any")
        pl = prog.lower().replace("%systemroot%", "c:\\windows")
        lp = str(a.get("local_port") or "Any")
        program_match = exe_l and (pl == exe_l or pl.endswith("\\" + exe_l.split("\\")[-1]))
        if pl in ("any", "") and lp in ("any", ""):
            hits.append({"name": a["name"], "match": "any-program"})
        elif pl in ("any", "") and lp not in ("any", "") and port and str(port) in lp.split(","):
            hits.append({"name": a["name"], "match": "port"})
        elif program_match:
            hits.append({"name": a["name"], "match": "program"})
    return hits


def listener_remote_peers(con, port, protocol, limit=6):
    """Evidence of remote peers connecting to this listener port (bounded, best-effort)."""
    out = {"rows": 0, "peers": []}
    if not con or not port:
        return out
    try:
        rows = con.execute(
            "select remote, count(*) c from backend_events where event_type in "
            "('network_connect','kernel_endpoint_observed') and json like ? "
            "and remote is not null and remote != '' and remote not like '127.%' "
            "group by remote order by c desc limit ?",
            ('%":' + str(port) + '"%', limit * 4)).fetchall()
        peers = []
        for remote, cnt in rows:
            try:
                rport = int(str(remote).rsplit(":", 1)[-1].rstrip("]"))
            except Exception:
                continue
            if rport == int(port):
                continue  # ephemeral-source coincidences are outbound rows, not listener peers
            peers.append({"remote": remote, "count": cnt})
            if len(peers) >= limit:
                break
        out = {"rows": len(rows), "peers": peers}
    except Exception:
        pass
    return out


def signer_status(exe):
    """Authenticode status for a path, cached per-path within one run."""
    if not exe or not IS_WINDOWS:
        return "unknown"
    key = exe.lower()
    if key in signer_status._cache:
        return signer_status._cache[key]
    val = "unknown"
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-Command",
                            "(Get-AuthenticodeSignature '%s').Status" % exe],
                           capture_output=True, text=True, timeout=15)
        val = (r.stdout or "").strip().lower() or "unknown"
    except Exception:
        pass
    signer_status._cache[key] = val
    return val


signer_status._cache = {}


def main(argv=None):
    ap = argparse.ArgumentParser(description="SentinelDiff daily activity summary")
    ap.add_argument("--db", required=True, help="sentineldiff.sqlite path")
    ap.add_argument("--state-db", default="",
                    help="snapshot state db (default <db parent>/analysis/daily-summary-state.sqlite)")
    ap.add_argument("--hours", type=float, default=48.0)
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--out-md", default="daily-summary.md")
    ap.add_argument("--out-json", default="daily-summary.json")
    ap.add_argument("--no-live", action="store_true",
                    help="skip live-system interrogation (database evidence only)")
    args = ap.parse_args(argv)

    state_path = args.state_db or str(
        Path(args.db).parent / "analysis" / "daily-summary-state.sqlite")
    state = SummaryState(state_path)
    con = open_ro(args.db)
    try:
        report = analyze(con, state, args.hours, live=not args.no_live)
    finally:
        con.close()
    report["state_db"] = state_path

    Path(args.out_json).write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    Path(args.out_md).write_text(render_md(report, args.top), encoding="utf-8")

    print(f"master findings: {len(report.get('master', []))}")
    for section, count in sorted((report.get("counts") or {}).items()):
        print(f"  {section:22s} {count}")
    print(f"json: {args.out_json}")
    print(f"markdown: {args.out_md}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
