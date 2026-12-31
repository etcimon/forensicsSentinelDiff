#!/usr/bin/env python3
"""Windows Update diagnostic — wu_diag.py

Standalone Windows-specific diagnostic that follows through on routine
analysis after BITS/DoSvc traffic categorization. Read-only against the
evidence database; the only system mutation is the explicitly requested
Delivery Optimization P2P default-off enforcement, which is logged and
reversible.

Conceptual model
----------------
Windows Update is a closed supply chain with strong invariants:

1. Payloads arrive over BITS (or DoSvc) exclusively from Microsoft update
   infrastructure or its contracted CDNs (Fastly 151.101.0.0/16, Akamai
   23.x/2x.x edges, Azure/FrontDoor ranges).
2. Payload files landing in ``C:\\Windows\\SoftwareDistribution\\Download``
   are Authenticode-signed — OS components by Microsoft, drivers by the
   vendor *and* expected signer consistency within each WU category.
3. Every catalog update carries a KB article identifier whose ``Learn more``
   link resolves to a real support.microsoft.com article mentioning the KB.
4. File sizes within a category follow stable magnitude patterns (Defender
   intelligence ~hundreds of MiB, .NET security tens of MiB, MSRT ~tens of
   MiB); cross-update comparison exposes substitution.
5. Delivery Optimization P2P extends the trust boundary to arbitrary
   internet/LAN peers — per operator policy it defaults OFF on detect.

Deviation from any invariant is evidence of tampering, masquerade, or
misconfiguration and is reported with the gathered data plus AI-evaluation
hints. Every detail (sizes, hashes, signers, timestamps, endpoints) is
logged into a state database so patterns cross-check across runs.

Sections
--------
A. wu_history      — COM update history, KB extraction, categorization
B. package_store   — download-folder inventory: cert validation, hashing,
                     category cross-validation, orphan detection
C. bits_traffic    — BITS/DoSvc service-attributed endpoints vs expected
                     update infrastructure; deviation flagging
D. delivery_opt    — P2P configuration state; peer-traffic detection;
                     default-off enforcement on detect
E. deviations      — merged significance-sorted deviation list with hints
"""

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import sqlite3
import subprocess
import sys
import urllib.request
from pathlib import Path

UTC = dt.timezone.utc
IS_WINDOWS = platform.system().lower() == "windows"
if IS_WINDOWS:
    import winreg

WU_DOWNLOAD = r"C:\Windows\SoftwareDistribution\Download"
DO_CACHE = r"C:\Windows\SoftwareDistribution\DeliveryOptimization"

# Microsoft update infrastructure heuristics (prefix match on IPv4)
UPDATE_INFRA_PREFIXES = (
    "151.101.",   # Fastly edge — primary WU CDN
    "23.",        # Akamai edge
    "2.16.", "2.17.", "2.18.", "2.19.", "2.20.", "2.21.", "2.22.", "2.23.",  # Akamai
    "13.", "20.", "40.", "52.", "104.4", "104.210.",  # Azure/FrontDoor ranges
    "72.21.", "72.246.",  # Akamai legacy
    "184.",       # Akamai high-volume edges
)


def now_iso():
    return dt.datetime.now(UTC).isoformat(timespec="seconds")


def qbytes(n):
    n = float(n or 0)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if abs(n) < 1024 or unit == "GiB":
            return f"{n:.1f}{unit}" if unit != "B" else f"{int(n)}B"
        n /= 1024
    return f"{n:.1f}GiB"


# ---------------------------------------------------------------------------
# State store
# ---------------------------------------------------------------------------

class WUState:
    def __init__(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS wu_updates(
            kb TEXT, title TEXT, category TEXT, result_code INTEGER,
            update_id TEXT, first_seen TEXT, last_seen TEXT,
            PRIMARY KEY(kb, title));
        CREATE TABLE IF NOT EXISTS wu_files(
            path TEXT PRIMARY KEY, sha256 TEXT, size INTEGER, mtime TEXT,
            sig_status TEXT, signer TEXT, category TEXT,
            first_seen TEXT, last_seen TEXT);
        CREATE TABLE IF NOT EXISTS kb_validation(
            kb TEXT PRIMARY KEY, url TEXT, validated_ts TEXT,
            reachable INTEGER, mentions_kb INTEGER, final_url TEXT, error TEXT);
        CREATE TABLE IF NOT EXISTS do_enforcement(
            ts TEXT, action TEXT, detail TEXT);
        CREATE TABLE IF NOT EXISTS bits_endpoints(
            remote_host TEXT, remote_port INTEGER, service TEXT,
            infra_aligned INTEGER, bytes_total INTEGER, first_seen TEXT, last_seen TEXT,
            PRIMARY KEY(remote_host, remote_port, service));
        """)
        self.db.commit()

    def kb_cached(self, kb):
        row = self.db.execute(
            "select url,validated_ts,reachable,mentions_kb,final_url,error from kb_validation where kb=?",
            (kb,)).fetchone()
        if not row:
            return None
        return {"url": row[0], "validated_ts": row[1], "reachable": bool(row[2]),
                "mentions_kb": bool(row[3]) if row[3] is not None else None,
                "final_url": row[4], "error": row[5]}

    def kb_store(self, kb, result):
        with self.db:
            self.db.execute(
                "insert or replace into kb_validation values(?,?,?,?,?,?,?)",
                (kb, result.get("url"), now_iso(), int(bool(result.get("reachable"))),
                 None if result.get("mentions_kb") is None else int(bool(result.get("mentions_kb"))),
                 result.get("final_url"), result.get("error")))


# ---------------------------------------------------------------------------
# A. Update history + categorization
# ---------------------------------------------------------------------------

CATEGORY_RULES = [
    ("defender_intelligence", re.compile(r"security intelligence update|defender antivirus", re.I)),
    ("msrt", re.compile(r"malicious software removal tool", re.I)),
    ("dotnet_framework", re.compile(r"\.net framework", re.I)),
    ("dotnet_modern", re.compile(r"\.net \d+\.\d+", re.I)),
    ("windows_cumulative", re.compile(r"cumulative update|security update \(kb\d+\) \(\d", re.I)),
    ("driver_intel", re.compile(r"intel.*driver|driver.*intel", re.I)),
    ("driver_nvidia", re.compile(r"nvidia", re.I)),
    ("driver_other", re.compile(r"\bdriver\b", re.I)),
    ("edge_update", re.compile(r"microsoft edge", re.I)),
    ("powershell", re.compile(r"powershell", re.I)),
]
KB_RE = re.compile(r"KB(\d{5,8})", re.I)


def categorize_update(title):
    for category, pattern in CATEGORY_RULES:
        if pattern.search(title or ""):
            return category
    return "uncategorized"


def collect_wu_history(limit=250):
    """COM Microsoft.Update.Session history. Empty off Windows or on failure."""
    if not IS_WINDOWS:
        return []
    script = (
        "$session = New-Object -ComObject Microsoft.Update.Session; "
        "$searcher = $session.CreateUpdateSearcher(); "
        "$count = $searcher.GetTotalHistoryCount(); "
        "$hist = $searcher.QueryHistory(0, [Math]::Min($count, %d)); "
        "$out = foreach ($h in $hist) { [pscustomobject]@{ "
        "  date = $h.Date.ToString('o'); title = $h.Title; rc = $h.ResultCode; "
        "  update_id = $h.UpdateIdentity.UpdateID; rev = $h.UpdateIdentity.RevisionNumber; "
        "  operation = $h.Operation } }; $out | ConvertTo-Json -Compress" % limit)
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True, text=True, timeout=180)
        data = json.loads(proc.stdout.strip() or "[]")
        if isinstance(data, dict):
            data = [data]
        out = []
        for row in data:
            title = row.get("title") or ""
            kb_match = KB_RE.search(title)
            out.append({
                "date": row.get("date"), "title": title,
                "kb": ("KB" + kb_match.group(1)) if kb_match else None,
                "category": categorize_update(title),
                "result_code": row.get("rc"), "update_id": row.get("update_id"),
                "operation": row.get("operation")})
        return out
    except Exception:
        return []


# ---------------------------------------------------------------------------
# B. Package store inventory + certificate validation
# ---------------------------------------------------------------------------

PAYLOAD_EXTS = (".cab", ".msu", ".exe", ".msix", ".appx", ".esd", ".psf", ".dll", ".mui")


def hash_file(path, cap_bytes=None):
    h = hashlib.sha256()
    read_total = 0
    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
                read_total += len(chunk)
                if cap_bytes and read_total >= cap_bytes:
                    break
    except OSError:
        return None
    return h.hexdigest()


def scan_download_store(state, hash_cap_mb=1536):
    """Inventory payload files. Returns (files, scan_meta)."""
    files = []
    meta = {"root": WU_DOWNLOAD, "accessible": os.path.isdir(WU_DOWNLOAD),
            "payload_files": 0, "unreadable": 0, "total_bytes": 0}
    if not meta["accessible"]:
        meta["note"] = "download store not accessible — run elevated for full coverage"
        return files, meta
    cap = hash_cap_mb * 1024 * 1024
    sig_pending = []
    for dirpath, _dirs, names in os.walk(WU_DOWNLOAD):
        for name in names:
            if not name.lower().endswith(PAYLOAD_EXTS):
                continue
            fpath = os.path.join(dirpath, name)
            try:
                st = os.stat(fpath)
            except OSError:
                meta["unreadable"] += 1
                continue
            digest = hash_file(fpath, cap_bytes=cap)
            entry = {
                "path": fpath, "name": name, "size": st.st_size,
                "mtime": dt.datetime.fromtimestamp(st.st_mtime, UTC).isoformat(timespec="seconds"),
                "sha256": digest, "ext": os.path.splitext(name)[1].lower(),
            }
            meta["payload_files"] += 1
            meta["total_bytes"] += st.st_size
            cached = state.db.execute(
                "select sig_status,signer from wu_files where path=? and sha256=?",
                (fpath, digest or "")).fetchone()
            if cached:
                entry["sig_status"], entry["signer"] = cached
            else:
                sig_pending.append(entry)
            files.append(entry)
    # batch signature validation for uncached payloads
    if sig_pending and IS_WINDOWS:
        flist = ";".join(e["path"] for e in sig_pending[:200]).replace("'", "''")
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
            by_path = {row.get("path"): row for row in data}
            for entry in sig_pending:
                row = by_path.get(entry["path"]) or {}
                entry["sig_status"] = row.get("status") or "CheckFailed"
                entry["signer"] = row.get("signer") or ""
        except Exception:
            for entry in sig_pending:
                entry.setdefault("sig_status", "CheckFailed")
                entry.setdefault("signer", "")
    # upsert into store
    with state.db:
        for entry in files:
            existing = state.db.execute(
                "select first_seen from wu_files where path=?", (entry["path"],)).fetchone()
            first = existing[0] if existing else now_iso()
            state.db.execute(
                "insert or replace into wu_files values(?,?,?,?,?,?,?,?,?)",
                (entry["path"], entry.get("sha256") or "", entry["size"], entry["mtime"],
                 entry.get("sig_status") or "", entry.get("signer") or "",
                 entry.get("category") or "", first, now_iso()))
    return files, meta


def validate_kb_online(kb, state, timeout=8):
    """Validate the KB 'learn more' link: support.microsoft.com article should
    resolve and mention the KB. Cached permanently in the state store."""
    cached = state.kb_cached(kb)
    if cached:
        return cached
    digits = kb[2:] if kb.upper().startswith("KB") else kb
    url = f"https://support.microsoft.com/en-us/kb/{digits}"
    result = {"url": url, "reachable": False, "mentions_kb": None, "final_url": None, "error": None}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 wu-diag"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(200000).decode("utf-8", errors="replace")
            result["reachable"] = resp.status == 200
            result["final_url"] = resp.geturl()
            result["mentions_kb"] = bool(re.search(r"KB\s*" + re.escape(digits), body, re.I)) or digits in body
    except Exception as exc:
        result["error"] = str(exc)[:200]
    state.kb_store(kb, result)
    return result


# ---------------------------------------------------------------------------
# C. BITS / DoSvc traffic verification
# ---------------------------------------------------------------------------

def infra_aligned(host):
    host = str(host or "")
    if host.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
                        "172.2", "172.30.", "172.31.", "169.254.", "127.", "::1", "fe80")):
        return None  # local / peer-shaped — neither infra nor internet
    return any(host.startswith(p) for p in UPDATE_INFRA_PREFIXES)


def collect_bits_traffic(db_path, hours):
    """Service-attributed BITS/DoSvc endpoints from traffic rows."""
    cutoff = (dt.datetime.now(UTC) - dt.timedelta(hours=hours)).isoformat()
    out = {"BITS": {}, "DoSvc": {}}
    try:
        con = sqlite3.connect("file:%s?mode=ro" % str(db_path).replace("\\", "/").replace(" ", "%20"), uri=True)
    except Exception:
        return out
    try:
        rows = con.execute(
            "select remote_host, remote_port, bytes_up, bytes_down, json from traffic_stats "
            "where process_name='svchost.exe' and last_seen >= ?", (cutoff,)).fetchall()
    except Exception:
        try:
            rows = con.execute(
                "select remote_host, remote_port, bytes_up, bytes_down, json from traffic_stats "
                "where last_seen >= ?", (cutoff,)).fetchall()
        except Exception:
            con.close()
            return out
    for host, port, up, down, j in rows:
        try:
            proc = (json.loads(j).get("process") or {})
        except Exception:
            proc = {}
        svc = proc.get("service_primary") or ""
        if svc not in out:
            continue
        key = (host, port)
        agg = out[svc].setdefault(key, {"remote_host": host, "remote_port": port, "bytes": 0, "flows": 0})
        agg["bytes"] += (up or 0) + (down or 0)
        agg["flows"] += 1
    con.close()
    for svc in out:
        for agg in out[svc].values():
            aligned = infra_aligned(agg["remote_host"])
            agg["infra_aligned"] = aligned
            agg["classification"] = (
                "update_infrastructure" if aligned is True
                else "peer_shaped" if aligned is None
                else "unrecognized_internet")
    return out


# ---------------------------------------------------------------------------
# D. Delivery Optimization state + enforcement
# ---------------------------------------------------------------------------

DO_CONFIG_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config"
DO_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization"
DO_MODES = {0: "http_only_no_peering", 1: "lan", 2: "group", 3: "internet", 99: "simple", 100: "bypass"}


def read_do_mode():
    if not IS_WINDOWS:
        return {"supported": False}
    out = {"supported": True, "config_mode": None, "policy_mode": None}
    for label, keypath in (("config_mode", DO_CONFIG_KEY), ("policy_mode", DO_POLICY_KEY)):
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, keypath)
            try:
                out[label] = winreg.QueryValueEx(key, "DODownloadMode")[0]
            except OSError:
                pass
            winreg.CloseKey(key)
        except OSError:
            pass
    effective = out["policy_mode"] if out["policy_mode"] is not None else out["config_mode"]
    out["effective_mode"] = effective
    out["effective_label"] = DO_MODES.get(effective, "default(lan/internet)" if effective is None else f"unknown({effective})")
    out["p2p_off"] = effective == 0
    return out


def enforce_p2p_off(state):
    """Set DODownloadMode=0 (HTTP-only, no peering). Returns action record."""
    record = {"ts": now_iso(), "action": "noop", "detail": ""}
    if not IS_WINDOWS:
        record.update(action="unsupported", detail="not windows")
        return record
    try:
        key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, DO_CONFIG_KEY, 0,
                                 winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY)
        winreg.SetValueEx(key, "DODownloadMode", 0, winreg.REG_DWORD, 0)
        winreg.CloseKey(key)
        record.update(action="enforced", detail="DODownloadMode=0 written to user config key")
    except OSError as exc:
        record.update(action="denied",
                      detail=f"registry write failed ({exc}); run elevated or apply manually: "
                             f"reg add HKLM\\{DO_CONFIG_KEY} /v DODownloadMode /t REG_DWORD /d 0 /f")
    with state.db:
        state.db.execute("insert into do_enforcement values(?,?,?)",
                         (record["ts"], record["action"], record["detail"]))
    return record


# ---------------------------------------------------------------------------
# E. Diagnostic evaluation
# ---------------------------------------------------------------------------

def evaluate(history, files, bits, do_state, kb_results, state):
    deviations = []

    # --- package certificate validation
    for f in files:
        status = f.get("sig_status") or ""
        if status in ("Valid",):
            signer = (f.get("signer") or "").lower()
            if "microsoft" not in signer and f["ext"] in (".cab", ".msu", ".esd", ".msix", ".appx"):
                deviations.append({
                    "kind": "wu_nonmicrosoft_signed_payload", "weight": 45,
                    "summary": f"WU-store payload signed outside Microsoft: {f['name']} "
                               f"(signer: {f.get('signer')})",
                    "detail": f, "ai_hint": "Driver payloads legitimately carry vendor certs; "
                               "OS-category cabs do not. Compare against same-category signer "
                               "history in wu_files before treating as tampering."})
        elif status and status not in ("Valid", "CheckFailed", "FileMissing"):
            deviations.append({
                "kind": "wu_unsigned_or_invalid_payload", "weight": 60,
                "summary": f"WU-store payload {status}: {f['name']} ({qbytes(f['size'])})",
                "detail": f, "ai_hint": "Every legitimate WU payload is Authenticode-valid. "
                           "Unsigned/invalid payload in the download store is a high-confidence "
                           "tamper or masquerade indicator — cross-check hash against wu_files "
                           "history and the update that ostensibly delivered it."})

    # --- category cross-validation: signer consistency + size outliers
    by_cat = {}
    for f in files:
        by_cat.setdefault(f["ext"], []).append(f)
    for ext, group in by_cat.items():
        signers = {(g.get("signer") or "") for g in group if g.get("sig_status") == "Valid"}
        if len(signers) > 3 and ext in (".cab", ".msu", ".esd"):
            deviations.append({
                "kind": "wu_signer_diversity_anomaly", "weight": 30,
                "summary": f"unusual signer diversity in {ext} payloads: {len(signers)} distinct signers",
                "detail": {"ext": ext, "signers": sorted(signers)},
                "ai_hint": "Within one payload type, signers are normally stable (Microsoft + "
                           "occasional vendor). Diversity suggests mixed-provenance content."})
        # size cross-checks apply within same-name families and only carry
        # weight when signature validation does not already establish
        # provenance. A Valid-signed large cab is ordinary; an unsigned or
        # unchecked payload whose size departs from its family median is not.
        families = {}
        for g in group:
            stem = re.sub(r"^[0-9a-f-]{20,}\.", "", g["name"].lower())
            stem = re.sub(r"kb\d+", "kb", stem)
            families.setdefault(stem, []).append(g)
        for stem, fam in families.items():
            sizes = sorted(x["size"] for x in fam if x["size"] > 0)
            if len(sizes) < 3:
                continue
            median = sizes[len(sizes) // 2]
            for g in fam:
                if median <= 0 or g["size"] <= 4096:
                    continue
                if not (g["size"] > median * 20 or g["size"] < median / 20):
                    continue
                signed_valid = g.get("sig_status") == "Valid"
                deviations.append({
                    "kind": "wu_size_outlier", "weight": 8 if signed_valid else 24,
                    "summary": f"size outlier in {ext}/{stem} payloads: {g['name']} "
                               f"({qbytes(g['size'])} vs family median {qbytes(median)})"
                               + (" [signed]" if signed_valid else " [provenance unverified]"),
                    "detail": g, "ai_hint": "Family-relative size outliers matter most when "
                           "signature state is missing or invalid — substitution of unsigned "
                           "content is the tamper shape. Signed outliers are informational: "
                           "compare across runs in wu_files before acting."})

    # --- KB validation
    for item in history:
        kb = item.get("kb")
        title = item.get("title") or ""
        if not kb and item.get("category") in ("windows_cumulative", "dotnet_framework", "defender_intelligence"):
            deviations.append({
                "kind": "wu_missing_kb_identifier", "weight": 25,
                "summary": f"{item['category']} update without KB number: {title[:80]}",
                "detail": item, "ai_hint": "Security-category updates always carry KB articles. "
                           "A missing KB on a security-labeled update is anomalous."})
        if kb:
            res = kb_results.get(kb)
            if res and res.get("reachable") and res.get("mentions_kb") is False:
                deviations.append({
                    "kind": "kb_article_mismatch", "weight": 35,
                    "summary": f"{kb} article reachable but does not mention the KB ({title[:60]})",
                    "detail": {"kb": kb, "validation": res, "title": title},
                    "ai_hint": "The learn-more article for a genuine KB mentions its number. "
                               "Mismatch suggests a fabricated or mistyped KB identifier."})
            elif res and not res.get("reachable") and res.get("error"):
                deviations.append({
                    "kind": "kb_article_unreachable", "weight": 10,
                    "summary": f"{kb} article unreachable: {str(res.get('error'))[:60]}",
                    "detail": {"kb": kb, "validation": res},
                    "ai_hint": "Usually network noise; only significant if consistent across runs "
                               "for a security-critical KB."})
    # repeated failures
    failures = [h for h in history if h.get("result_code") not in (1, 2)]
    if len(failures) >= 3:
        deviations.append({
            "kind": "wu_repeated_failures", "weight": 15,
            "summary": f"{len(failures)} failed/aborted update operations in history window",
            "detail": {"count": len(failures), "recent": failures[:5]},
            "ai_hint": "Repeated failures can indicate corruption of the update store, servicing "
                       "stack tampering, or blocking interference."})

    # --- BITS traffic verification
    for svc, endpoints in bits.items():
        for ep in endpoints.values():
            if ep["classification"] == "unrecognized_internet" and ep["bytes"] > 65536:
                deviations.append({
                    "kind": "bits_unrecognized_endpoint", "weight": 40 if svc == "BITS" else 30,
                    "summary": f"svchost[{svc}] transferred {qbytes(ep['bytes'])} with unrecognized "
                               f"internet endpoint {ep['remote_host']}:{ep['remote_port']}",
                    "detail": ep, "ai_hint": "BITS should only reach Microsoft update infra or its "
                               "CDNs. For DoSvc, ISP-adjacent addresses (same ISP allocation as the "
                               "host) usually indicate Delivery Optimization internet peering rather "
                               "than abuse — corroborate with the P2P enforcement state. For BITS "
                               "proper, bulk transfer with an unrecognized internet endpoint is the "
                               "classic BITS-abuse exfil/download shape — verify the remote host's "
                               "ownership before any trust decision."})
            elif ep["classification"] == "peer_shaped" and svc == "DoSvc" and ep["bytes"] > 65536:
                deviations.append({
                    "kind": "dosvc_p2p_peer_traffic", "weight": 25,
                    "summary": f"svchost[DoSvc] P2P-shaped traffic with {ep['remote_host']}:{ep['remote_port']} "
                               f"({qbytes(ep['bytes'])})",
                    "detail": ep, "ai_hint": "LAN/ISP-local endpoints in DoSvc indicate Delivery "
                               "Optimization peering is or was active. Compare with the enforced "
                               "P2P state; traffic after enforcement contradicts the setting."})

    # --- DO config contradictions
    if do_state.get("supported") and not do_state.get("p2p_off"):
        deviations.append({
            "kind": "do_p2p_not_default_off", "weight": 18,
            "summary": f"Delivery Optimization mode is {do_state.get('effective_label')} (policy: default-off)",
            "detail": do_state, "ai_hint": "Operator policy: P2P default-off. Mode should be 0 "
                       "(http_only_no_peering). Enforcement is attempted automatically; persistent "
                       "non-zero values after enforcement indicate policy override or permission failure."})
    return sorted(deviations, key=lambda x: -x["weight"])


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def run_wu_diagnostics(db_path, state_db, hours=72, online_kb=True,
                       p2p_enforce=True, history_limit=250, hash_cap_mb=1536):
    state = WUState(state_db)
    report = {"generated_ts": now_iso(), "window_hours": hours,
              "supported": IS_WINDOWS, "sections": {}}
    if not IS_WINDOWS:
        report["note"] = "windows update diagnostics is windows-specific"
        return report

    # A. history
    history = collect_wu_history(limit=history_limit)
    with state.db:
        for item in history:
            if not item.get("kb"):
                continue
            existing = state.db.execute(
                "select first_seen from wu_updates where kb=? and title=?",
                (item["kb"], item["title"])).fetchone()
            state.db.execute(
                "insert or replace into wu_updates values(?,?,?,?,?,?,?)",
                (item["kb"], item["title"], item["category"], item.get("result_code"),
                 item.get("update_id"), existing[0] if existing else now_iso(), now_iso()))
    cat_counts = {}
    for item in history:
        cat_counts[item["category"]] = cat_counts.get(item["category"], 0) + 1
    report["sections"]["wu_history"] = {
        "entries": len(history), "categories": cat_counts,
        "with_kb": sum(1 for h in history if h.get("kb")),
        "recent": history[:10]}

    # B. package store
    files, scan_meta = scan_download_store(state, hash_cap_mb=hash_cap_mb)
    report["sections"]["package_store"] = {
        "meta": scan_meta,
        "sig_status_counts": {},
        "largest": sorted(files, key=lambda x: -x["size"])[:8]}
    for f in files:
        k = f.get("sig_status") or "unchecked"
        report["sections"]["package_store"]["sig_status_counts"][k] = \
            report["sections"]["package_store"]["sig_status_counts"].get(k, 0) + 1

    # C. bits/dosvc traffic
    bits = collect_bits_traffic(db_path, hours) if db_path else {}
    bits_summary = {}
    for svc, endpoints in bits.items():
        for ep in endpoints.values():
            key = (svc, ep["classification"])
            cur = bits_summary.setdefault(key, {"bytes": 0, "endpoints": 0})
            cur["bytes"] += ep["bytes"]
            cur["endpoints"] += 1
            with state.db:
                state.db.execute(
                    "insert or replace into bits_endpoints values(?,?,?,?,?,?,?)",
                    (ep["remote_host"], ep["remote_port"], svc,
                     None if ep["infra_aligned"] is None else int(ep["infra_aligned"]),
                     ep["bytes"], now_iso(), now_iso()))
    report["sections"]["bits_traffic"] = {
        "summary": {f"{svc}/{cls}": v for (svc, cls), v in sorted(bits_summary.items())},
        "endpoints": {svc: sorted((e for e in eps.values()), key=lambda x: -x["bytes"])[:12]
                      for svc, eps in bits.items()}}

    # D. delivery optimization + enforcement
    do_state = read_do_mode()
    enforcement = None
    peer_evidence = any(
        ep["classification"] == "peer_shaped" and ep["bytes"] > 65536
        for ep in bits.get("DoSvc", {}).values())
    if p2p_enforce and do_state.get("supported") and not do_state.get("p2p_off"):
        enforcement = enforce_p2p_off(state)
        do_state_after = read_do_mode()
    else:
        do_state_after = read_do_mode()
    report["sections"]["delivery_optimization"] = {
        "state_before": do_state, "state_after": do_state_after,
        "enforcement": enforcement, "peer_traffic_evidence": peer_evidence}

    # E. KB online validation (only KBs not already cached)
    kb_results = {}
    if online_kb:
        kbs = sorted({h["kb"] for h in history if h.get("kb")})[:24]
        for kb in kbs:
            kb_results[kb] = validate_kb_online(kb, state)
    else:
        for h in history:
            if h.get("kb"):
                cached = state.kb_cached(h["kb"])
                if cached:
                    kb_results[h["kb"]] = cached
    report["sections"]["kb_validation"] = {
        "validated": len(kb_results),
        "results": {k: {kk: v for kk, v in r.items()} for k, r in sorted(kb_results.items())}}

    # E. deviations
    deviations = evaluate(history, files, bits, do_state, kb_results, state)
    report["sections"]["deviations"] = {"count": len(deviations), "findings": deviations}
    report["deviation_count"] = len(deviations)
    report["p2p_enforced"] = bool(enforcement and enforcement.get("action") == "enforced")
    state.db.close()
    return report


def render_md(report, top=30):
    L = ["# Windows Update diagnostic report", "",
         f"Generated: {report['generated_ts']} — window {report['window_hours']}h", ""]
    if not report.get("supported"):
        L.append("_windows-specific diagnostic — not supported on this platform_")
        return "\n".join(L) + "\n"
    hist = report["sections"]["wu_history"]
    L.append(f"Update history: {hist['entries']} entries — " +
             ", ".join(f"{k}={v}" for k, v in sorted(hist['categories'].items())))
    store = report["sections"]["package_store"]
    L.append(f"Package store: {store['meta'].get('payload_files', 0)} payloads "
             f"({qbytes(store['meta'].get('total_bytes', 0))}); signatures: " +
             ", ".join(f"{k}={v}" for k, v in sorted(store['sig_status_counts'].items())))
    do = report["sections"]["delivery_optimization"]
    enf = do.get("enforcement") or {}
    L.append(f"Delivery Optimization: {do['state_before'].get('effective_label')} → "
             f"{do['state_after'].get('effective_label')}"
             + (f" (enforcement: {enf.get('action')})" if enf else ""))
    L.append("")
    devs = report["sections"]["deviations"]
    L.append(f"## Deviations ({devs['count']})")
    L.append("")
    L.append("| weight | kind | finding |")
    L.append("| ---: | --- | --- |")
    for d in devs["findings"][:top]:
        L.append(f"| {d['weight']} | {d['kind']} | {d['summary']} |")
    if not devs["findings"]:
        L.append("| - | - | _no deviations — all invariants hold in window_ |")
    L.append("")
    L.append("## AI-evaluation hints")
    L.append("")
    for d in devs["findings"][:top]:
        if d.get("ai_hint"):
            L.append(f"- **{d['kind']}**: {d['ai_hint']}")
    L.append("")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Windows Update diagnostic")
    ap.add_argument("--db", default=str(Path(__file__).resolve().parent / "logs" / "sentineldiff.sqlite"))
    ap.add_argument("--state-db", default=None,
                    help="default <db parent>/analysis/wu-diag-state.sqlite")
    ap.add_argument("--hours", type=float, default=72.0)
    ap.add_argument("--no-online-kb", action="store_true", help="skip live KB article validation")
    ap.add_argument("--no-p2p-enforce", action="store_true", help="do not enforce P2P default-off")
    ap.add_argument("--out-md", default=None)
    ap.add_argument("--out-json", default=None)
    args = ap.parse_args(argv)

    db_path = Path(args.db)
    state_db = args.state_db or str(db_path.parent / "analysis" / "wu-diag-state.sqlite")
    report = run_wu_diagnostics(
        str(db_path), state_db, hours=args.hours,
        online_kb=not args.no_online_kb, p2p_enforce=not args.no_p2p_enforce)
    out_json = args.out_json or str(db_path.parent / "analysis" / "wu-diag.json")
    out_md = args.out_md or str(db_path.parent / "analysis" / "wu-diag.md")
    Path(out_json).parent.mkdir(parents=True, exist_ok=True)
    Path(out_json).write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    Path(out_md).write_text(render_md(report), encoding="utf-8")
    print(f"deviations: {report.get('deviation_count', 0)}  "
          f"p2p_enforced: {report.get('p2p_enforced')}  "
          f"json: {out_json}  md: {out_md}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
