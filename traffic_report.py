#!/usr/bin/env python3
"""Batch SQLite traffic reporting for SentinelDiff.

Read-only fleet reporter: runs a fixed battery of SQL queries against one or
more ``sentineldiff.sqlite`` databases and emits a significance-sorted
markdown/JSON report. Designed for the manually triggered daily review so an
operator or agent can see *what changed* before drilling into detail.

Query battery (all batched in one pass per database):

1. day-over-day traffic deltas from ``traffic_daily`` — latest complete day
   vs the previous day, and vs the trailing baseline average, per
   process/service/endpoint shape;
2. new endpoints and new processes first seen inside the novelty window;
3. ceased traffic shapes present in the baseline but absent on the latest day;
4. current top talkers from ``traffic_stats`` by measured bytes;
5. IP churn per (process, port): distinct remote hosts, separating expected
   CDN failover rotation from suspicious dispersal;
6. uncommon-port traffic ranked by bytes.

Significance is intentionally transparent: each row carries the raw numbers
(bytes, ratio, novelty age) and a simple documented score so ordering can be
audited. No enforcement, no writes to the inspected database.
"""

import argparse
import datetime as dt
import json
import math
import re
import sqlite3
import sys
from pathlib import Path

UTC = dt.timezone.utc


def connect(path):
    uri = "file:%s?mode=ro" % str(path).replace("\\", "/").replace(" ", "%20")
    con = sqlite3.connect(uri, uri=True)
    con.row_factory = sqlite3.Row
    return con


def table_exists(con, name):
    return bool(con.execute(
        "select 1 from sqlite_master where type='table' and name=?", (name,)).fetchone())


def qbytes(n):
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:.1f}{unit}" if unit != "B" else f"{int(n)}B"
        n /= 1024
    return f"{n:.1f}TiB"


def significance(delta_bytes, ratio, is_new):
    """Transparent ordering score: log-scaled absolute delta, boosted for
    large relative increases and for shapes with no baseline history."""
    mag = math.log10(max(abs(delta_bytes), 1))
    rel = min(math.log10(max(ratio, 1)), 3.0) if ratio else 0.0
    return round(mag + 0.75 * rel + (2.0 if is_new else 0.0), 3)


# ---------------------------------------------------------------------------
# Query battery
# ---------------------------------------------------------------------------

LOOPBACK_EXCLUDE = (
    "remote_host not like '127.%' and remote_host not in ('::1','0.0.0.0','::','') "
    "and remote_host not like 'fe80:%'"
)


def query_daily_deltas(con, baseline_days):
    """Latest day vs previous day vs trailing baseline, per traffic shape."""
    days = [r[0] for r in con.execute(
        "select distinct day from traffic_daily order by day desc limit %d" % (baseline_days + 2))]
    if len(days) < 2:
        return {"error": "fewer than two daily rollup days present", "days": days}
    latest, previous = days[0], days[1]
    baseline = days[1:]
    rows = con.execute(
        """
        select day,
               coalesce(process_name,'') process_name,
               coalesce(remote_host,'') remote_host,
               coalesce(remote_port,0) remote_port,
               coalesce(service_category,'') service_category,
               sum(total_bytes) total_bytes,
               sum(bytes_up) bytes_up,
               sum(bytes_down) bytes_down,
               sum(flow_count) flow_count
        from traffic_daily
        where day >= ? and """ + LOOPBACK_EXCLUDE + """
        group by day, process_name, remote_host, remote_port, service_category
        """, (min(baseline),)).fetchall()
    shape = {}
    for r in rows:
        key = (r["process_name"], r["remote_host"], r["remote_port"], r["service_category"])
        shape.setdefault(key, {})[r["day"]] = {
            "total": r["total_bytes"] or 0, "up": r["bytes_up"] or 0,
            "down": r["bytes_down"] or 0, "flows": r["flow_count"] or 0,
        }
    out = []
    for key, byday in shape.items():
        cur = byday.get(latest, {"total": 0, "up": 0, "down": 0, "flows": 0})
        prev = byday.get(previous, {"total": 0, "up": 0, "down": 0, "flows": 0})
        base_vals = [byday[d]["total"] for d in baseline if d in byday]
        base_avg = (sum(base_vals) / len(base_vals)) if base_vals else 0.0
        delta = cur["total"] - prev["total"]
        ratio = (cur["total"] / base_avg) if base_avg else (float("inf") if cur["total"] else 0.0)
        is_new = not base_vals and cur["total"] > 0
        ceased = cur["total"] == 0 and base_avg > 0
        out.append({
            "process": key[0], "remote_host": key[1], "remote_port": key[2],
            "service_category": key[3],
            "latest_bytes": cur["total"], "previous_bytes": prev["total"],
            "baseline_avg_bytes": round(base_avg, 1),
            "delta_vs_previous": delta,
            "ratio_vs_baseline": (round(ratio, 2) if ratio != float("inf") else "new"),
            "bytes_up": cur["up"], "bytes_down": cur["down"], "flows": cur["flows"],
            "is_new_shape": bool(is_new), "ceased": bool(ceased),
            "significance": significance(delta, ratio if ratio != float("inf") else 1000.0, is_new),
        })
    increases = sorted((o for o in out if o["delta_vs_previous"] > 0 and not o["ceased"]),
                       key=lambda x: -x["significance"])
    decreases = sorted((o for o in out if o["delta_vs_previous"] < 0),
                       key=lambda x: x["delta_vs_previous"])
    ceased_rows = sorted((o for o in out if o["ceased"]),
                         key=lambda x: -x["baseline_avg_bytes"])
    return {"latest_day": latest, "previous_day": previous,
            "baseline_days": baseline, "increases": increases,
            "decreases": decreases, "ceased": ceased_rows}


def query_novelty(con, hours):
    cutoff = (dt.datetime.now(UTC) - dt.timedelta(hours=hours)).isoformat()
    rows = []
    if table_exists(con, "traffic_stats"):
        rows = con.execute(
            """
            select process_name, remote_host, remote_port, protocol,
                   min(first_seen) first_seen, max(last_seen) last_seen,
                   sum(bytes_up)+sum(bytes_down) total_bytes, count(*) flows
            from traffic_stats
            where first_seen >= ? and coalesce(remote_host,'') != ''
              and remote_host not like '127.%' and remote_host != '::1'
            group by process_name, remote_host, remote_port
            order by total_bytes desc
            """, (cutoff,)).fetchall()
    endpoints = [dict(r) for r in rows]
    procs = {}
    for r in endpoints:
        procs.setdefault(r["process_name"] or "(unknown)", []).append(r)
    return {"cutoff": cutoff, "new_endpoints": endpoints,
            "new_process_count": len(procs)}


def query_top_talkers(con, limit):
    if not table_exists(con, "traffic_stats"):
        return []
    rows = con.execute(
        """
        select process_name, remote_host, remote_port,
               sum(bytes_up) up, sum(bytes_down) down,
               sum(bytes_up)+sum(bytes_down) total,
               count(*) flows, min(first_seen) first_seen, max(last_seen) last_seen
        from traffic_stats
        where remote_host not like '127.%' and coalesce(remote_host,'') not in ('','::1')
        group by process_name, remote_host, remote_port
        order by total desc limit ?
        """, (limit,)).fetchall()
    return [dict(r) for r in rows]


def query_ip_churn(con, min_hosts):
    """Distinct remote IPs per (process, port): failover rotation vs dispersal."""
    if not table_exists(con, "traffic_stats"):
        return []
    rows = con.execute(
        """
        select process_name, remote_port, protocol,
               count(distinct remote_host) distinct_hosts,
               count(*) flows,
               sum(bytes_up)+sum(bytes_down) total,
               min(first_seen) first_seen, max(last_seen) last_seen
        from traffic_stats
        where remote_host not like '127.%' and coalesce(remote_host,'') not in ('','::1')
          and coalesce(process_name,'') != ''
        group by process_name, remote_port, protocol
        having distinct_hosts >= ?
        order by distinct_hosts desc
        """, (min_hosts,)).fetchall()
    out = []
    for r in rows:
        hosts = con.execute(
            """
            select distinct remote_host from traffic_stats
            where coalesce(process_name,'') = coalesce(?, '') 
              and coalesce(remote_port,0) = coalesce(?, 0)
              and remote_host not like '127.%' and coalesce(remote_host,'') != ''
            limit 12
            """, (r["process_name"], r["remote_port"])).fetchall()
        d = dict(r)
        d["sample_hosts"] = [h[0] for h in hosts]
        # /16 dispersion: CDN failover rotates inside a small number of
        # prefixes; dispersed /16s are a different structural shape.
        prefixes = set()
        for h in d["sample_hosts"]:
            parts = h.split(".")
            if len(parts) == 4:
                prefixes.add(".".join(parts[:2]))
        d["sample_prefix16_count"] = len(prefixes)
        out.append(d)
    return out


def query_uncommon_ports(con, limit):
    if not table_exists(con, "traffic_stats"):
        return []
    common = (80, 443, 53, 123, 22, 25, 110, 143, 465, 587, 993, 995, 67, 68)
    rows = con.execute(
        """
        select process_name, remote_host, remote_port, protocol,
               sum(bytes_up)+sum(bytes_down) total, count(*) flows,
               min(first_seen) first_seen, max(last_seen) last_seen
        from traffic_stats
        where remote_port not in (%s)
          and remote_port is not null and remote_port != 0
          and remote_host not like '127.%%' and coalesce(remote_host,'') not in ('','::1')
        group by process_name, remote_host, remote_port
        order by total desc limit ?
        """ % (",".join(str(p) for p in common)), (limit,)).fetchall()
    return [dict(r) for r in rows]


def query_svchost_traffic(con, limit):
    """svchost.exe traffic grouped by pid+endpoint for service resolution."""
    if not table_exists(con, "traffic_stats"):
        return []
    rows = con.execute(
        """
        select pid, remote_host, remote_port,
               sum(bytes_up) up, sum(bytes_down) down,
               sum(bytes_up)+sum(bytes_down) total,
               count(*) flows, min(first_seen) first_seen, max(last_seen) last_seen
        from traffic_stats
        where lower(process_name) = 'svchost.exe' and pid is not null and pid != 0
          and remote_host not like '127.%' and coalesce(remote_host,'') not in ('','::1')
        group by pid, remote_host, remote_port
        order by total desc limit ?
        """, (limit * 4,)).fetchall()
    return [dict(r) for r in rows]


def svchost_label_from_json(json_text):
    """Extract capture-time service attribution embedded in a traffic row.

    Cascade: collector SCM annotation (service_primary/service_names) →
    ``-s <service>`` cmdline flag (exact) → ``-k <group>`` group-only label
    (partial). Returns (label, quality) or (None, None)."""
    if not json_text:
        return None, None
    try:
        proc = (json.loads(json_text).get("process") or {})
    except Exception:
        return None, None
    primary = proc.get("service_primary")
    if primary:
        return "svchost.exe[%s]" % primary, "exact_annotation"
    names = proc.get("service_names")
    if names and len(names) == 1:
        return "svchost.exe[%s]" % names[0], "exact_annotation"
    if names and len(names) > 1:
        return "svchost.exe{%s}" % ",".join(sorted(names)[:4]), "shared_annotation"
    cmd = proc.get("cmdline") or ""
    if isinstance(cmd, list):
        cmd = " ".join(str(x) for x in cmd)
    cmd = str(cmd)
    m = re.search(r"-s\s+([A-Za-z0-9_.-]+)", cmd)
    if m:
        return "svchost.exe[%s]" % m.group(1), "exact_cmdline"
    m = re.search(r"-k\s+([A-Za-z0-9_.-]+)", cmd)
    if m:
        return "svchost.exe(-k %s)" % m.group(1), "group_cmdline"
    return None, None


# Evidence quality ranking: exact capture-time evidence and exact live SCM
# resolution both beat group-only cmdline hints. A pid's best evidence wins.
SVC_QUALITY_RANK = {
    "exact_annotation": 50, "exact_cmdline": 40, "live_exact": 40,
    "shared_annotation": 30, "live_shared": 30, "group_cmdline": 10,
}


def resolve_service_labels(rows, pid_json=None):
    """Resolve svchost pids through an evidence-quality cascade: embedded
    collector/cmdline capture-time evidence and live Service Control Manager
    resolution compete on quality, so exact evidence always beats group-only
    hints. Returns {pid: label} plus resolution stats."""
    labels = {}      # pid -> label
    quality = {}     # pid -> quality key
    stats = {"resolved_exact": 0, "resolved_shared": 0, "unresolved": 0,
             "capture_time": 0, "live_scm": 0,
             "supported": False, "note": ""}
    pid_json = pid_json or {}
    pids = {r["pid"] for r in rows if r.get("pid")}

    def offer(pid, label, qkey):
        if not label:
            return
        if SVC_QUALITY_RANK.get(qkey, 0) > SVC_QUALITY_RANK.get(quality.get(pid), 0):
            labels[pid] = label
            quality[pid] = qkey

    # pass 1: capture-time evidence embedded in the rows themselves
    for pid in sorted(pids):
        label, qkey = svchost_label_from_json(pid_json.get(pid))
        if label:
            offer(pid, label, qkey)
            stats["capture_time"] += 1

    # pass 2: live SCM resolution (exact/shared beats group-only cmdline)
    try:
        from service_resolver import ServiceResolver
    except Exception:
        ServiceResolver = None
    import platform as _platform
    if ServiceResolver is not None and _platform.system().lower() == "windows":
        stats["supported"] = True
        resolver = ServiceResolver()
        for pid in sorted(pids):
            services = resolver.for_pid(pid)
            running = [s for s in services if s.get("state") == "running"] or services
            names = sorted(s.get("name") or "" for s in running if s.get("name"))
            if len(names) == 1:
                if quality.get(pid) not in ("exact_annotation", "exact_cmdline"):
                    stats["live_scm"] += 1
                offer(pid, "svchost.exe[%s]" % names[0], "live_exact")
            elif names:
                offer(pid, "svchost.exe{%s}" % ",".join(names[:4]), "live_shared")
    elif ServiceResolver is None:
        stats["note"] = "service_resolver module unavailable"
    else:
        stats["note"] = "live SCM resolution requires the Windows host"

    for pid in sorted(pids):
        q = quality.get(pid)
        if q in ("exact_annotation", "exact_cmdline", "live_exact"):
            stats["resolved_exact"] += 1
        elif q in ("shared_annotation", "live_shared"):
            stats["resolved_shared"] += 1
        elif q == "group_cmdline":
            pass
        else:
            labels[pid] = "svchost.exe[pid:%d unresolved]" % pid
            stats["unresolved"] += 1
    return labels, stats


# ---------------------------------------------------------------------------
# Report assembly
# ---------------------------------------------------------------------------

def analyze_db(label, path, hours_new, top, min_churn):
    con = connect(path)
    res = {"label": label, "db": str(path)}
    try:
        res["days_present"] = [r[0] for r in con.execute(
            "select distinct day from traffic_daily order by day desc limit 10")] \
            if table_exists(con, "traffic_daily") else []
        res["deltas"] = query_daily_deltas(con, baseline_days=7) \
            if table_exists(con, "traffic_daily") else {"error": "no traffic_daily table"}
        res["novelty"] = query_novelty(con, hours_new)
        res["top_talkers"] = query_top_talkers(con, top)
        res["ip_churn"] = query_ip_churn(con, min_churn)
        res["uncommon_ports"] = query_uncommon_ports(con, top)
        svc_rows = query_svchost_traffic(con, top)
        pid_json = {}
        svc_pids = sorted({r["pid"] for r in svc_rows if r.get("pid")})
        if svc_pids:
            marks = ",".join("?" for _ in svc_pids)
            for prow in con.execute(
                    "select pid, json from traffic_stats where pid in (%s) "
                    "and lower(process_name)='svchost.exe' group by pid" % marks,
                    svc_pids):
                pid_json[prow[0]] = prow[1]
        labels, svc_stats = resolve_service_labels(svc_rows, pid_json)
        for row in svc_rows:
            row["service_label"] = labels.get(row.get("pid"), "svchost.exe")
        res["svchost_breakdown"] = {"rows": svc_rows, "resolution": svc_stats}
    finally:
        con.close()
    return res


def md_section(res, top):
    L = []
    L.append(f"## {res['label']}")
    L.append("")
    L.append(f"database: `{res['db']}`")
    d = res.get("deltas") or {}
    if d.get("error"):
        L.append(f"\n_daily rollup unavailable: {d['error']}_")
    else:
        L.append(f"\nlatest rollup day **{d['latest_day']}** vs previous **{d['previous_day']}** "
                 f"(baseline: {len(d['baseline_days'])} day(s))")
    L.append("")

    if not d.get("error"):
        L.append(f"### Traffic increases vs previous day (top {top} by significance)")
        L.append("")
        L.append("| significance | shape | latest | previous | baseline avg | ratio |")
        L.append("| ---: | --- | ---: | ---: | ---: | ---: |")
        for r in d["increases"][:top]:
            shape = f"{r['process']} → {r['remote_host']}:{r['remote_port']}"
            if r["service_category"]:
                shape += f" ({r['service_category']})"
            L.append(f"| {r['significance']} | {shape} | {qbytes(r['latest_bytes'])} | "
                     f"{qbytes(r['previous_bytes'])} | {qbytes(r['baseline_avg_bytes'])} | "
                     f"{r['ratio_vs_baseline']} |")
        if not d["increases"][:top]:
            L.append("| - | _no increases_ | | | | |")
        L.append("")
        L.append(f"### Traffic decreases (top {top})")
        L.append("")
        L.append("| shape | latest | previous | delta |")
        L.append("| --- | ---: | ---: | ---: |")
        for r in d["decreases"][:top]:
            L.append(f"| {r['process']} → {r['remote_host']}:{r['remote_port']} | "
                     f"{qbytes(r['latest_bytes'])} | {qbytes(r['previous_bytes'])} | "
                     f"{qbytes(r['delta_vs_previous'])} |")
        L.append("")
        if d["ceased"][:5]:
            L.append("### Ceased shapes (present in baseline, absent latest day)")
            L.append("")
            for r in d["ceased"][:5]:
                L.append(f"- {r['process']} → {r['remote_host']}:{r['remote_port']} "
                         f"(baseline avg {qbytes(r['baseline_avg_bytes'])}/day)")
            L.append("")

    nov = res.get("novelty") or {}
    ep = nov.get("new_endpoints") or []
    L.append(f"### New endpoints in novelty window ({len(ep)} since {str(nov.get('cutoff'))[:16]})")
    L.append("")
    if ep:
        L.append("| first seen | process | endpoint | bytes |")
        L.append("| --- | --- | --- | ---: |")
        for r in ep[:top]:
            L.append(f"| {str(r['first_seen'])[:16]} | {r['process_name'] or '(unknown)'} | "
                     f"{r['remote_host']}:{r['remote_port']} | {qbytes(r['total_bytes'])} |")
    else:
        L.append("_none_")
    L.append("")

    churn = res.get("ip_churn") or []
    L.append(f"### IP churn / failover rotation ({len(churn)} shapes)")
    L.append("")
    if churn:
        L.append("| process | port | distinct IPs | flows | total | sample hosts |")
        L.append("| --- | ---: | ---: | ---: | ---: | --- |")
        for r in churn[:top]:
            L.append(f"| {r['process_name']} | {r['remote_port']} | {r['distinct_hosts']} | "
                     f"{r['flows']} | {qbytes(r['total'])} | "
                     f"{', '.join(r['sample_hosts'][:4])}{'…' if r['distinct_hosts'] > 4 else ''} |")
    else:
        L.append("_none above threshold_")
    L.append("")

    svc = res.get("svchost_breakdown") or {}
    svc_rows = svc.get("rows") or []
    if svc_rows:
        resolution = svc.get("resolution") or {}
        L.append("### svchost service breakdown")
        L.append("")
        L.append(f"resolution: {resolution.get('resolved_exact', 0)} exact "
                 f"({resolution.get('capture_time', 0)} capture-time, "
                 f"{resolution.get('live_scm', 0)} live SCM), "
                 f"{resolution.get('resolved_shared', 0)} shared-host, "
                 f"{resolution.get('unresolved', 0)} unresolved pids. "
                 "`svc{…}` = shared service host (candidate set); "
                 "`(-k group)` = group-only evidence. "
                 + ("" if resolution.get("supported") else
                    "_" + (resolution.get("note") or "") + " — run on the live host for live SCM backfill._"))
        L.append("")
        agg = {}
        for r in svc_rows:
            key = (r.get("service_label") or "svchost.exe", r["remote_host"], r["remote_port"])
            a = agg.setdefault(key, {"total": 0, "up": 0, "down": 0, "flows": 0,
                                     "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                                     "pids": set()})
            a["total"] += r["total"] or 0
            a["up"] += r["up"] or 0
            a["down"] += r["down"] or 0
            a["flows"] += r["flows"] or 0
            a["pids"].add(r.get("pid"))
            a["last_seen"] = max(str(a["last_seen"]), str(r["last_seen"]))
        L.append("| service | endpoint | bytes | up | down | flows | last seen |")
        L.append("| --- | --- | ---: | ---: | ---: | ---: | --- |")
        for (label, host, port), a in sorted(agg.items(), key=lambda kv: -kv[1]["total"])[:top]:
            L.append(f"| {label} | {host}:{port} | {qbytes(a['total'])} | "
                     f"{qbytes(a['up'])} | {qbytes(a['down'])} | {a['flows']} | "
                     f"{str(a['last_seen'])[:16]} |")
        L.append("")

    uc = res.get("uncommon_ports") or []
    L.append(f"### Uncommon-port traffic by volume")
    L.append("")
    if uc:
        L.append("| process | endpoint | bytes | flows |")
        L.append("| --- | --- | ---: | ---: |")
        for r in uc[:top]:
            L.append(f"| {r['process_name']} | {r['remote_host']}:{r['remote_port']} | "
                     f"{qbytes(r['total'])} | {r['flows']} |")
    else:
        L.append("_none_")
    L.append("")
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Batch SQLite traffic reporter")
    ap.add_argument("--db", action="append", required=True,
                    help="sqlite path, optionally label=path; repeatable")
    ap.add_argument("--hours-new", type=float, default=48.0,
                    help="novelty window in hours (default 48)")
    ap.add_argument("--top", type=int, default=12, help="rows per section")
    ap.add_argument("--min-churn", type=int, default=4,
                    help="minimum distinct IPs for churn section")
    ap.add_argument("--out-md", default="traffic-report.md")
    ap.add_argument("--out-json", default="traffic-report.json")
    args = ap.parse_args(argv)

    results = []
    for spec in args.db:
        if "=" in spec:
            label, path = spec.split("=", 1)
        else:
            label, path = Path(spec).parent.parent.name or "db", spec
        try:
            results.append(analyze_db(label, path, args.hours_new, args.top, args.min_churn))
        except (sqlite3.Error, OSError) as exc:
            results.append({"label": label, "db": path, "error": str(exc)})

    payload = {
        "generated_ts": dt.datetime.now(UTC).isoformat(),
        "tool": "traffic_report.py",
        "machines": results,
    }
    Path(args.out_json).write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")

    parts = ["# SentinelDiff batch traffic report", "",
             f"Generated: {payload['generated_ts']}", ""]
    for res in results:
        if res.get("error"):
            parts.append(f"## {res['label']}\n\n_error: {res['error']}_\n")
        else:
            parts.append(md_section(res, args.top))
    Path(args.out_md).write_text("\n".join(parts) + "\n", encoding="utf-8")

    for res in results:
        if res.get("error"):
            print(f"{res['label']}: ERROR {res['error']}")
            continue
        d = res.get("deltas") or {}
        inc = len(d.get("increases") or [])
        nov = len((res.get("novelty") or {}).get("new_endpoints") or [])
        churn = len(res.get("ip_churn") or [])
        print(f"{res['label']}: {inc} increases, {nov} new endpoints, {churn} churn shapes")
    print(f"json: {args.out_json}")
    print(f"markdown: {args.out_md}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
