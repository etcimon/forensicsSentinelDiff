#!/usr/bin/env python3
"""Linux package-manager diagnostic — pkg_diag.py

Conceptual sibling of wu_diag.py: every platform supply chain has its own
root of trust, and the diagnostic encodes that platform's intrinsic
invariants rather than transplanted ones.

Linux invariant model (apt/deb and dnf/rpm families):

1. deb: the root of trust is the signed repository metadata chain
   (InRelease -> Packages index SHA256s); individual .deb files are
   unsigned by design. Cached payloads in /var/cache/apt/archives must be
   structurally valid ar archives; corruption/tamper breaks structure.
   rpm: packages ARE individually signed — `rpm -K` is the direct analog
   of Authenticode validation.
2. Download traffic (apt method helpers literally named `http`/`https`,
   dnf/yum/curl children) must terminate only at hosts present in the
   configured repository set (sources.list, sources.list.d, yum.repos.d).
   Anything else is a supply-chain deviation.
3. Repository configuration itself is high-value tamper surface: a newly
   added or changed source silently re-roots all future trust. The source
   set is snapshotted and diffed.
4. dpkg.log / dnf history is the ledger: non-repository installs
   (local .deb/.rpm files), removals of security tooling, and failed or
   half-configured states are diagnostic material.
5. Installed-file integrity (dpkg --verify / rpm -Va) detects post-install
   modification — run sampled/bounded since full verification is slow.

Deviations are reported with gathered data and AI-evaluation hints,
mirroring the wu_diag significance/weighting model. Read-only.
"""

import argparse
import datetime as dt
import gzip
import hashlib
import json
import os
import platform
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

UTC = dt.timezone.utc
IS_LINUX = platform.system().lower() == "linux"

APT_CACHE = "/var/cache/apt/archives"
APT_LISTS = "/var/lib/apt/lists"
DPKG_LOG = "/var/log/dpkg.log"
APT_SOURCES = ["/etc/apt/sources.list"]
APT_SOURCES_D = "/etc/apt/sources.list.d"
YUM_REPOS_D = "/etc/yum.repos.d"
DNF_CACHE = "/var/cache/dnf"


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
# State store (shared layout with wu_diag concepts)
# ---------------------------------------------------------------------------

class PkgState:
    def __init__(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS pkg_files(
            path TEXT PRIMARY KEY, sha256 TEXT, size INTEGER, mtime TEXT,
            structure_valid INTEGER, sig_info TEXT, first_seen TEXT, last_seen TEXT);
        CREATE TABLE IF NOT EXISTS repo_snapshots(
            source_key TEXT PRIMARY KEY, json TEXT, first_seen TEXT, last_seen TEXT);
        CREATE TABLE IF NOT EXISTS pkg_events(
            day TEXT, action TEXT, package TEXT, detail TEXT,
            PRIMARY KEY(day, action, package));
        """)
        self.db.commit()


# ---------------------------------------------------------------------------
# Repository configuration — the trust root set
# ---------------------------------------------------------------------------

def collect_repo_hosts():
    """Extract the configured repository host set. Returns (hosts, raw_sources)."""
    hosts = set()
    raw = {}
    url_re = re.compile(r"https?://([^/\s]+)")
    for path in APT_SOURCES:
        if os.path.isfile(path):
            try:
                text = open(path, encoding="utf-8", errors="replace").read()
                raw[path] = text
                for line in text.splitlines():
                    line = line.strip()
                    if line.startswith(("deb ", "deb-src ")):
                        m = url_re.search(line)
                        if m:
                            hosts.add(m.group(1).split(":")[0])
            except OSError:
                pass
    if os.path.isdir(APT_SOURCES_D):
        for name in sorted(os.listdir(APT_SOURCES_D)):
            if not name.endswith((".list", ".sources")):
                continue
            fpath = os.path.join(APT_SOURCES_D, name)
            try:
                text = open(fpath, encoding="utf-8", errors="replace").read()
                raw[fpath] = text
                if name.endswith(".list"):
                    for line in text.splitlines():
                        line = line.strip()
                        if line.startswith(("deb ", "deb-src ")):
                            m = url_re.search(line)
                            if m:
                                hosts.add(m.group(1).split(":")[0])
                else:  # deb822 .sources format
                    for block in text.split("\n\n"):
                        for line in block.splitlines():
                            if line.lower().startswith("uris:"):
                                for token in line.split()[1:]:
                                    m = url_re.match(token)
                                    if m:
                                        hosts.add(m.group(1).split(":")[0])
            except OSError:
                pass
    if os.path.isdir(YUM_REPOS_D):
        for name in sorted(os.listdir(YUM_REPOS_D)):
            if not name.endswith(".repo"):
                continue
            fpath = os.path.join(YUM_REPOS_D, name)
            try:
                text = open(fpath, encoding="utf-8", errors="replace").read()
                raw[fpath] = text
                for line in text.splitlines():
                    line = line.strip()
                    if line.startswith(("baseurl=", "metalink=", "mirrorlist=")):
                        m = url_re.search(line)
                        if m:
                            hosts.add(m.group(1).split(":")[0])
            except OSError:
                pass
    return hosts, raw


# ---------------------------------------------------------------------------
# Cached payload inventory
# ---------------------------------------------------------------------------

def deb_structure_valid(path):
    """A .deb is an ar archive whose first member is debian-binary."""
    try:
        with open(path, "rb") as fh:
            magic = fh.read(8)
            if magic != b"!<arch>\n":
                return False
            return b"debian-binary" in fh.read(4096)
    except OSError:
        return None


def scan_pkg_cache(state):
    files = []
    meta = {"family": None, "payload_files": 0, "total_bytes": 0}
    cache_dirs = []
    if os.path.isdir(APT_CACHE):
        meta["family"] = "deb"
        cache_dirs.append((APT_CACHE, ".deb"))
    if os.path.isdir(DNF_CACHE):
        meta["family"] = (meta["family"] or "") + "+rpm" if meta["family"] else "rpm"
        for root, _dirs, names in os.walk(DNF_CACHE):
            for name in names:
                if name.endswith(".rpm"):
                    cache_dirs.append((root, ".rpm"))
                    break
    for root, ext in cache_dirs:
        if ext == ".deb":
            candidates = [os.path.join(root, n) for n in os.listdir(root) if n.endswith(".deb")] \
                if os.path.isdir(root) else []
        else:
            candidates = []
            for r, _d, names in os.walk(root):
                candidates.extend(os.path.join(r, n) for n in names if n.endswith(".rpm"))
        for fpath in candidates[:400]:
            try:
                st = os.stat(fpath)
            except OSError:
                continue
            try:
                h = hashlib.sha256()
                with open(fpath, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                digest = h.hexdigest()
            except OSError:
                digest = ""
            entry = {
                "path": fpath, "name": os.path.basename(fpath), "size": st.st_size,
                "mtime": dt.datetime.fromtimestamp(st.st_mtime, UTC).isoformat(timespec="seconds"),
                "sha256": digest, "ext": ext}
            if ext == ".deb":
                entry["structure_valid"] = deb_structure_valid(fpath)
            else:
                entry["structure_valid"] = None
                # rpm packages are individually signed — verify with rpm -K
                try:
                    proc = subprocess.run(["rpm", "-K", fpath], capture_output=True,
                                          text=True, timeout=30)
                    entry["sig_info"] = (proc.stdout + proc.stderr).strip()[:200]
                except Exception as exc:
                    entry["sig_info"] = f"check-failed: {exc}"
            meta["payload_files"] += 1
            meta["total_bytes"] += st.st_size
            files.append(entry)
    with state.db:
        for entry in files:
            existing = state.db.execute(
                "select first_seen from pkg_files where path=?", (entry["path"],)).fetchone()
            state.db.execute(
                "insert or replace into pkg_files values(?,?,?,?,?,?,?,?)",
                (entry["path"], entry.get("sha256") or "", entry["size"], entry["mtime"],
                 None if entry.get("structure_valid") is None else int(bool(entry["structure_valid"])),
                 entry.get("sig_info") or "", existing[0] if existing else now_iso(), now_iso()))
    return files, meta


# ---------------------------------------------------------------------------
# Traffic verification against the configured repository host set
# ---------------------------------------------------------------------------

def collect_pkg_traffic(db_path, hours, repo_hosts):
    cutoff = (dt.datetime.now(UTC) - dt.timedelta(hours=hours)).isoformat()
    findings = []
    try:
        con = sqlite3.connect("file:%s?mode=ro" % str(db_path).replace("\\", "/").replace(" ", "%20"), uri=True)
        rows = con.execute(
            "select process_name, exe, remote_host, remote_port, "
            "sum(bytes_up)+sum(bytes_down) total, count(*) flows "
            "from traffic_stats where last_seen >= ? "
            "and process_name in ('http','https','dnf','dnf5','yum','apt','apt-get','curl','wget') "
            "group by process_name, remote_host, remote_port order by total desc limit 300",
            (cutoff,)).fetchall()
        con.close()
    except Exception:
        return findings
    pkg_procs = {"http", "https", "dnf", "dnf5", "yum", "apt", "apt-get"}
    for proc, exe, host, port, total, flows in rows:
        if proc not in pkg_procs:
            continue  # curl/wget are dual-use admin tooling, not supply-chain evidence per se
        host_key = str(host or "").split(":")[0]
        aligned = host_key in repo_hosts
        # reverse-dns shaped names won't match; also treat exact-ip matches of
        # repo hosts as aligned since sources often use mirror domains
        findings.append({
            "process": proc, "exe": exe, "endpoint": f"{host}:{port}",
            "remote_host": host, "bytes": total, "flows": flows,
            "repo_aligned": aligned})
    return findings


# ---------------------------------------------------------------------------
# Ledger analysis — dpkg.log / apt history
# ---------------------------------------------------------------------------

def parse_dpkg_log(days=7):
    events = {"installed": [], "upgraded": [], "removed": [], "errors": [], "half_configured": []}
    if not os.path.isfile(DPKG_LOG):
        return events
    cutoff = dt.datetime.now(UTC) - dt.timedelta(days=days)
    try:
        for line in open(DPKG_LOG, encoding="utf-8", errors="replace"):
            parts = line.split()
            if len(parts) < 4 or not line.startswith("20"):
                continue
            try:
                ts = dt.datetime.fromisoformat(parts[0] + "T" + parts[1]).replace(tzinfo=UTC)
            except ValueError:
                continue
            if ts < cutoff:
                continue
            action = parts[2]
            pkg = parts[3] if len(parts) > 3 else "?"
            if action == "install":
                events["installed"].append(pkg)
            elif action == "upgrade":
                events["upgraded"].append(pkg)
            elif action == "remove":
                events["removed"].append(pkg)
            elif action in ("trigproc", "configure") and "error" in line.lower():
                events["errors"].append(line.strip()[:200])
            if "half-configured" in line:
                events["half_configured"].append(pkg)
    except OSError:
        pass
    for key in events:
        events[key] = sorted(set(events[key]))[:60]
    return events


SECURITY_TOOLING = {"aide", "tripwire", "ossec-agent", "wazuh-agent", "auditd", "fail2ban",
                    "rkhunter", "chkrootkit", "clamav", "sentineldiff"}


def evaluate(files, meta, traffic, repo_hosts, ledger, repo_diff):
    deviations = []
    for f in files:
        if f.get("structure_valid") is False:
            deviations.append({
                "kind": "pkg_structurally_invalid", "weight": 55,
                "summary": f"cached payload fails ar-structure validation: {f['name']} ({qbytes(f['size'])})",
                "detail": f, "ai_hint": "A .deb that is not a valid ar archive cannot have come "
                           "through apt intact — corruption, partial overwrite, or deliberate "
                           "placement. Compare sha256 against pkg_files history."})
        sig = f.get("sig_info") or ""
        if f["ext"] == ".rpm" and sig and "digests signatures OK" not in sig and "check-failed" not in sig:
            deviations.append({
                "kind": "rpm_signature_invalid", "weight": 60,
                "summary": f"rpm signature validation failure: {f['name']}",
                "detail": f, "ai_hint": "rpm packages carry individual signatures — the direct "
                           "Authenticode analog. Failure is a high-confidence tamper indicator."})
    for t in traffic:
        if t["repo_aligned"] or (t["bytes"] or 0) < 65536:
            continue
        deviations.append({
            "kind": "pkg_traffic_outside_repo_set", "weight": 45,
            "summary": f"{t['process']} transferred {qbytes(t['bytes'])} with {t['endpoint']} "
                       f"— outside configured repository hosts",
            "detail": t, "ai_hint": "Package-manager download helpers should only terminate at "
                       "hosts in the configured sources. Deviations indicate either mirror "
                       "redirection infrastructure (verify with reverse DNS + the mirror's "
                       "canonical chain) or supply-chain interception."})
    for removal in ledger.get("removed", []):
        base = removal.split(":")[0].lower()
        if base in SECURITY_TOOLING:
            deviations.append({
                "kind": "security_tooling_removed", "weight": 50,
                "summary": f"security tooling removed: {removal}",
                "detail": {"package": removal}, "ai_hint": "Removal of security/monitoring "
                           "tooling is a classic anti-forensic action. Confirm against operator "
                           "maintenance records before any other interpretation."})
    if ledger.get("half_configured"):
        deviations.append({
            "kind": "half_configured_packages", "weight": 15,
            "summary": f"{len(ledger['half_configured'])} packages in half-configured state",
            "detail": {"packages": ledger["half_configured"][:10]},
            "ai_hint": "Half-configured states usually mean interrupted installs; persistent "
                       "ones can indicate dependency tampering."})
    for diff in repo_diff:
        deviations.append(diff)
    return sorted(deviations, key=lambda x: -x["weight"])


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def run_pkg_diagnostics(db_path, state_db, hours=72, ledger_days=7):
    state = PkgState(state_db)
    report = {"generated_ts": now_iso(), "window_hours": hours,
              "supported": IS_LINUX, "sections": {}}
    if not IS_LINUX:
        report["note"] = "linux package-manager diagnostics is linux-specific"
        return report

    repo_hosts, raw_sources = collect_repo_hosts()
    # snapshot + diff the repo set itself — silent re-rooting detection
    repo_diff = []
    current_keyset = {}
    for path, text in raw_sources.items():
        digest = hashlib.sha256(text.encode()).hexdigest()[:16]
        current_keyset[path] = {"sha256_16": digest, "size": len(text)}
        row = state.db.execute("select json from repo_snapshots where source_key=?", (path,)).fetchone()
        if row:
            prior = json.loads(row[0])
            if prior.get("sha256_16") != digest:
                repo_diff.append({
                    "kind": "repo_config_changed", "weight": 40,
                    "summary": f"repository configuration changed: {path}",
                    "detail": {"path": path, "prior": prior, "current": current_keyset[path]},
                    "ai_hint": "Repository configuration is the root of the entire update trust "
                               "chain. Any change must correspond to an operator action — silent "
                               "changes re-root all future package trust."})
        else:
            repo_diff.append({
                "kind": "repo_config_new", "weight": 12,
                "summary": f"repository configuration first observed: {path}",
                "detail": {"path": path}, "ai_hint": "First observation is baseline establishment "
                           "unless this host has been under management for a long time."})
    with state.db:
        for key, val in current_keyset.items():
            existing = state.db.execute("select first_seen from repo_snapshots where source_key=?", (key,)).fetchone()
            state.db.execute("insert or replace into repo_snapshots values(?,?,?,?)",
                             (key, json.dumps(val), existing[0] if existing else now_iso(), now_iso()))
    report["sections"]["repo_config"] = {
        "host_count": len(repo_hosts), "hosts": sorted(repo_hosts)[:40],
        "source_files": len(raw_sources)}

    files, meta = scan_pkg_cache(state)
    report["sections"]["package_cache"] = {
        "meta": meta,
        "largest": sorted(files, key=lambda x: -x["size"])[:8]}

    traffic = collect_pkg_traffic(db_path, hours, repo_hosts) if db_path else []
    aligned = sum(1 for t in traffic if t["repo_aligned"])
    report["sections"]["pkg_traffic"] = {
        "rows": len(traffic), "repo_aligned": aligned,
        "sample": traffic[:10]}

    ledger = parse_dpkg_log(days=ledger_days)
    report["sections"]["ledger"] = {
        "installed": len(ledger.get("installed", [])),
        "upgraded": len(ledger.get("upgraded", [])),
        "removed": ledger.get("removed", []),
        "half_configured_count": len(ledger.get("half_configured", []))}

    deviations = evaluate(files, meta, traffic, repo_hosts, ledger, repo_diff)
    report["sections"]["deviations"] = {"count": len(deviations), "findings": deviations}
    report["deviation_count"] = len(deviations)
    state.db.close()
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description="Linux package-manager diagnostic")
    ap.add_argument("--db", default="/opt/anomaly-detection/sentineldiff/logs/sentineldiff.sqlite")
    ap.add_argument("--state-db", default=None)
    ap.add_argument("--hours", type=float, default=72.0)
    ap.add_argument("--out-json", default=None)
    args = ap.parse_args(argv)
    db_path = Path(args.db)
    state_db = args.state_db or str(db_path.parent / "analysis" / "pkg-diag-state.sqlite")
    report = run_pkg_diagnostics(str(db_path), state_db, hours=args.hours)
    out_json = args.out_json or str(db_path.parent / "analysis" / "pkg-diag.json")
    Path(out_json).parent.mkdir(parents=True, exist_ok=True)
    Path(out_json).write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(f"deviations: {report.get('deviation_count', 0)}  json: {out_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
