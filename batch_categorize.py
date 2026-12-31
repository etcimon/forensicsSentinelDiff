#!/usr/bin/env python3
"""Batch structural categorization of SentinelDiff routine-analysis findings.

Reads one or more routine-analysis actionables JSON reports (typically pulled
from several fleet machines) and assigns evidence-based structural categories
to findings that the primary classifier left in review states (default:
``unknown_review``).

The categorization is compositional: every finding is first decomposed into
structural axes (process class/vendor, target infrastructure class, transport
semantics, behavior), and categories are then assigned from the axis
combination. Each assignment carries the axis values and a human-readable
rationale so later AI-backed review can audit exactly why a finding was
categorized.

The tool is read-only. It never touches the collector database, never blocks
traffic, and never modifies classification-config.json. Optionally it emits
*proposals* for classification-config custom rules, written disabled unless
``--emit-rules-enabled`` is given, so a human or agent can review them before
adopting.
"""

import argparse
import datetime as dt
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

# ---------------------------------------------------------------------------
# Structural reference data
# ---------------------------------------------------------------------------

# Process-name/exe-path fragments mapped to vendor families. Matching is
# case-insensitive on the process base name first, then the exe path.
VENDOR_PROCESS_MAP = {
    "microsoft": [
        "svchost.exe", "system", "explorer.exe", "gamingservices.exe",
        "microsoftstartfeedprovider.exe", "textinputhost.exe",
        "systemsettings.exe", "backgroundtransferhost.exe",
        "backgroundtaskhost.exe", "copilotapp.exe", "searchhost.exe",
        "startmenuexperiencehost.exe", "shellexperiencehost.exe",
        "runtimebroker.exe", "dllhost.exe", "lsass.exe", "csrss.exe",
        "msedge.exe", "msedgewebview2.exe", "smartscreen.exe",
        "securityhealthservice.exe", "mpcmdrun.exe", "mssense.exe",
        "windowsupdate", "tiworker.exe", "trustedinstaller.exe",
    ],
    "valve": ["steam.exe", "steamwebhelper.exe", "steamservice.exe"],
    "epic": [
        "epicgameslauncher.exe", "eosoverlayrenderer-win64-shipping.exe",
        "epicwebhelper.exe", "epiconlineservices.exe",
    ],
    "telegram": ["telegram.exe"],
    "nordvpn": ["nordvpn.exe", "nordvpn-service.exe", "nordupdateservice.exe"],
    "intel": [
        "intelconnectivitynetworkservice.exe", "intelhaxm.exe",
        "apphelpercap.exe",
    ],
    "zoom": ["zoom.exe"],
    "dropbox": ["dropbox.exe"],
    "xai": ["grok.exe"],
    "fluxer": ["fluxer.exe"],
    "anydesk": ["anydesk.exe"],
    "iskysoft": ["penotify.exe", "pdfelement"],
    "canonical": ["ubuntu", "snapd"],
    "redhat": ["redhat", "fedora"],
}

# Markers that are too generic for substring matching: they only count when
# the process base name matches exactly (prevents e.g. 'systemd-network'
# being misattributed to microsoft because it contains 'system').
EXACT_ONLY_MARKERS = {"system", "ubuntu", "redhat", "fedora"}

# Organization substrings (from ip_intel.organization) mapped to network
# families. First match wins, order matters for overlapping providers.
ORG_FAMILY_MAP = [
    ("microsoft", "microsoft"),
    ("amazon", "aws"),
    ("cloudflare", "cloudflare"),
    ("akamai", "akamai"),
    ("fastly", "fastly"),
    ("cdn77", "cdn77"),
    ("google", "google"),
    ("valve", "valve"),
    ("telegram", "telegram"),
    ("ovh", "ovh"),
    ("videotron", "isp_videotron"),
    ("packethub", "packethub"),
    ("datacamp", "cdn77"),
    ("dropbox", "dropbox"),
    ("github", "github"),
    ("netflix", "netflix"),
    ("alibaba", "alibaba"),
    ("arin operations", "arin"),
    ("g-core", "gcore"),
    ("ghost g-core", "gcore"),
]

# Vendor-family alignment: which network families are expected infrastructure
# for a process vendor. Used for the vendor_aligned_service category.
VENDOR_NETWORK_ALIGNMENT = {
    "microsoft": {"microsoft", "azure", "akamai"},
    "valve": {"valve", "akamai", "aws"},
    "epic": {"aws", "cloudflare", "akamai"},
    "telegram": {"telegram"},
    "nordvpn": {"cdn77", "packethub", "cloudflare", "datacamp", "aws"},
    "iskysoft": {"alibaba", "aws", "cloudflare"},
    "anydesk": {"gcore", "cdn77", "cloudflare", "aws", "datacamp"},
    "intel": {"intel", "akamai", "aws", "netflix"},
    "zoom": {"zoom", "aws", "cloudflare"},
    "dropbox": {"dropbox", "amazon", "aws"},
    "xai": {"xai", "cloudflare"},
}

# Script interpreters / living-off-the-land / ad-hoc admin tooling.
INTERPRETER_NAMES = {
    "python.exe", "python", "python3", "python3.11", "python3.12", "perl",
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "bash", "sh", "zsh", "node.exe", "node",
    "php", "ruby",
}
ADMIN_TOOL_NAMES = {
    "curl", "curl.exe", "wget", "dig", "nslookup", "ssh", "scp", "sftp",
    "git", "git-remote-https.exe", "ssh.exe",
    "nc", "ncat", "ping", "traceroute", "openssl", "psql", "pgcli",
}
SECURITY_TOOL_NAMES = {
    "f2b/f.postfix", "f2b/f.sshd", "f2b/f.dovecot", "fail2ban-server",
    "sentineldiff", "sentineldiff.exe", "rkhunter", "clamav", "freshclam",
}
OS_SERVICE_LINUX = {
    "systemd-timesyn", "systemd-network", "systemd-resolve", "sd-resolve",
    "systemd-resolved", "chronyd", "ntpd", "dbus-daemon", "rsyslogd",
    "systemd-journal", "irqbalance", "cron", "crond", "named", "unbound",
    "dnsmasq", "dhcpcd", "networkmanager",
}
PACKAGE_MANAGER_NAMES = {
    "dnf", "yum", "apt", "apt-get", "aptitude", "zypper", "rpm", "dpkg",
    "snapd", "snap", "pacman", "apk", "flatpak",
    "winget.exe", "choco.exe", "pip", "pip.exe", "pip3",
}
# Process names that are only package managers when launched from the distro
# method path (apt download methods are literally named http/https).
PACKAGE_MANAGER_PATH_NAMES = {"http", "https", "gpg", "store", "ftp"}
PACKAGE_MANAGER_PATH_HINTS = ("/usr/lib/apt/methods/", "/usr/libexec/packagekit")
OS_SERVICE_WINDOWS = {
    "svchost.exe", "system", "lsass.exe", "csrss.exe", "smss.exe",
    "services.exe", "wininit.exe", "winlogon.exe", "fontdrvhost.exe",
    "dwm.exe", "ctfmon.exe", "conhost.exe",
}

LEGACY_NAME_PORTS = {137, 138, 139}
SMB_PORTS = {445}
WEB_PORTS = {80, 443, 8080, 8443}
DNS_PORTS = {53}
NTP_PORTS = {123}
MAIL_PORTS = {25, 110, 143, 465, 587, 993, 995}
DHCP_PORTS = {67, 68}
DATABASE_PORTS = {1433, 1521, 3306, 5432, 6379, 27017, 9200}

# ---------------------------------------------------------------------------
# Normalization helpers
# ---------------------------------------------------------------------------


def _proc_name(finding):
    proc = finding.get("process") or {}
    name = proc.get("name") or ""
    return str(name).strip()


def _proc_exe(finding):
    proc = finding.get("process") or {}
    return str(proc.get("exe") or "").strip()


def _proc_cmdline(finding):
    proc = finding.get("process") or {}
    cmd = proc.get("cmdline") or ""
    if isinstance(cmd, list):
        cmd = " ".join(str(x) for x in cmd)
    return str(cmd)


def _norm_name(name):
    return str(name or "").strip().lower()


def infer_vendor(name, exe, cmdline):
    """Infer the vendor family of a process from its name/path."""
    base = _norm_name(name)
    path = _norm_name(exe).replace("\\", "/")
    hay = f"{base} {path}"
    for vendor, markers in VENDOR_PROCESS_MAP.items():
        for marker in markers:
            m = marker.lower()
            if base == m:
                return vendor
            if m in EXACT_ONLY_MARKERS:
                continue
            if m in hay:
                return vendor
    if "microsoft" in hay or "/windows/" in hay or "c:/windows" in hay:
        return "microsoft"
    return ""


def org_family(org):
    text = str(org or "").lower()
    for needle, fam in ORG_FAMILY_MAP:
        if needle in text:
            return fam
    return ""


def transport_class(port, protocol):
    try:
        p = int(port) if port is not None else None
    except (TypeError, ValueError):
        p = None
    if p is None:
        return "unattributed_transport"
    if p in LEGACY_NAME_PORTS:
        return "legacy_netbios"
    if p in SMB_PORTS:
        return "smb"
    if p in DHCP_PORTS:
        return "dhcp"
    if p in DNS_PORTS:
        return "dns"
    if p in NTP_PORTS:
        return "ntp"
    if p in MAIL_PORTS:
        return "mail"
    if p in DATABASE_PORTS:
        return "database"
    if p == 443:
        return "web_tls"
    if p in WEB_PORTS:
        return "web_plain"
    if p >= 49152:
        return "ephemeral"
    return "uncommon_service"


def process_class(name, exe, cmdline, os_hint):
    base = _norm_name(name)
    if not base or base == "unknown":
        return "unattributed"
    if base in SECURITY_TOOL_NAMES or base.startswith("f2b/"):
        return "security_tooling"
    if base in INTERPRETER_NAMES:
        return "script_interpreter"
    if base in ADMIN_TOOL_NAMES:
        return "admin_tooling"
    if base in PACKAGE_MANAGER_NAMES:
        return "package_manager"
    if base in PACKAGE_MANAGER_PATH_NAMES and any(
            h in _norm_name(exe) for h in PACKAGE_MANAGER_PATH_HINTS):
        return "package_manager"
    if base in OS_SERVICE_WINDOWS or base in OS_SERVICE_LINUX:
        return "os_service"
    if base.startswith("systemd-") or base.startswith("f2b/"):
        return "os_service"
    if os_hint == "windows" and ("/windows/" in _norm_name(exe).replace("\\", "/")):
        return "os_service"
    return "application"


def behavior_flags(finding):
    flags = set()
    indicators = finding.get("indicators") or []
    itext = " | ".join(str(i).lower() for i in indicators)
    if "rare/one-shot" in itext:
        flags.add("rare_one_shot")
    if "executable path is unavailable" in itext:
        flags.add("missing_path")
    if "elevated/system-wide capability" in itext or "system_kernel_capable" in itext:
        flags.add("elevated")
    if "backgrounded" in itext:
        flags.add("backgrounded")
    tb = finding.get("transfer_bytes") or {}
    total = tb.get("total_bytes")
    if isinstance(total, (int, float)) and total >= 1_000_000:
        flags.add("measured_bulk")
    elif tb.get("measured"):
        flags.add("measured")
    if (finding.get("event_count") or 1) >= 5:
        flags.add("repeated")
    return flags


def decompose(finding, os_hint):
    """Decompose a finding into structural axis values."""
    name = _proc_name(finding)
    exe = _proc_exe(finding)
    cmdline = _proc_cmdline(finding)
    intel = finding.get("ip_intel") or {}
    org = intel.get("organization") or ""
    vendor = infer_vendor(name, exe, cmdline)
    axes = {
        "process_name": name or "unknown",
        "process_class": process_class(name, exe, cmdline, os_hint),
        "process_vendor": vendor,
        "exe_present": bool(exe),
        "target": str(finding.get("target") or ""),
        "target_org": org,
        "target_org_family": org_family(org),
        "target_major_provider": bool(intel.get("major_provider")),
        "target_country": intel.get("country") or "",
        "transport": transport_class(finding.get("port"), finding.get("protocol")),
        "port": finding.get("port"),
        "protocol": finding.get("protocol") or "",
        "direction": finding.get("direction") or "",
        "behavior": sorted(behavior_flags(finding)),
    }
    return axes


# ---------------------------------------------------------------------------
# Category assignment
# ---------------------------------------------------------------------------


def _in_owned(target, owned_networks):
    if not target or not owned_networks:
        return False
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        return False
    return any(ip in net for net in owned_networks)


def categorize(axes, finding, owned_networks):
    """Assign a structural category. Returns (category, confidence, rationale)."""
    pc = axes["process_class"]
    vendor = axes["process_vendor"]
    fam = axes["target_org_family"]
    transport = axes["transport"]
    behavior = set(axes["behavior"])
    target = axes["target"]

    # Single-purpose tools imply their transport even when the port was not
    # attributed in the evidence (udp/53 dig, http(s) package methods).
    if transport == "unattributed_transport":
        base = _norm_name(axes["process_name"])
        if base in ("dig", "nslookup", "host", "sd-resolve", "systemd-resolve"):
            transport = "dns"
        elif pc == "package_manager":
            transport = "web_tls"

    # 1. User-owned fleet infrastructure is the strongest structural signal:
    # traffic terminates on machines the operator administers.
    if _in_owned(target, owned_networks):
        return (
            "fleet_infrastructure",
            "high",
            f"destination {target} is inside an operator-owned network; traffic "
            f"from {axes['process_name']} terminates on administered infrastructure",
        )

    # 2. Security tooling chatter (fail2ban probes, the collector itself).
    if pc == "security_tooling":
        return (
            "security_tooling",
            "high",
            f"process {axes['process_name']} is security/monitoring tooling; "
            "outbound activity is part of defensive operations",
        )

    # 3. Windows legacy name-service leakage: System udp/137-139 toward public
    # space is a well-understood OS artifact of NetBIOS resolution fallback.
    if transport in ("legacy_netbios", "smb") and pc in ("os_service", "unattributed"):
        return (
            "legacy_name_service_noise",
            "high",
            f"{axes['protocol']}/{axes['port']} is legacy NetBIOS/SMB name-service "
            "traffic emitted by the Windows network stack; public leakage is a "
            "configuration artifact, not application intent",
        )

    # 4. Time synchronization. Dedicated time daemons count even when the
    # port is unattributed because the service is single-purpose.
    if transport == "ntp" or (pc == "os_service" and _norm_name(axes["process_name"]) in
                              ("chronyd", "systemd-timesyn", "ntpd", "systemd-timesyncd")):
        if pc == "os_service":
            why = (f"network time synchronization by {axes['process_name']}, "
                   "a single-purpose operating-system time service")
        else:
            why = ("udp/123 is single-purpose network time synchronization; "
                   f"process attribution is {axes['process_name']}")
        return ("os_time_sync", "high" if pc == "os_service" else "medium", why)

    # 4b. OS package management: distro update/download methods reaching
    # vendor mirrors or general mirror infrastructure over web ports.
    if pc == "package_manager" and transport in ("web_tls", "web_plain"):
        return (
            "os_package_management",
            "high",
            f"package manager {axes['process_name']} downloading from "
            f"{axes['target_org'] or 'mirror infrastructure'}; operating-system "
            "update/install behavior",
        )

    # 4c. DHCP / network auto-configuration.
    if transport == "dhcp" and pc == "os_service":
        return (
            "os_network_configuration",
            "high",
            f"dhcp network auto-configuration by {axes['process_name']}",
        )

    # 5. DNS resolution by OS services toward resolver infrastructure.
    if transport == "dns" and pc == "os_service":
        return (
            "os_dns_resolution",
            "high",
            f"dns resolution by {axes['process_name']}; resolver traffic is an "
            "operating-system service artifact",
        )

    # 6. Vendor-aligned application traffic: the process vendor's own (or
    # contracted) network infrastructure.
    if vendor and fam and fam in VENDOR_NETWORK_ALIGNMENT.get(vendor, set()):
        return (
            "vendor_aligned_service",
            "medium",
            f"process vendor '{vendor}' talking to aligned infrastructure "
            f"'{fam}' ({axes['target_org']}); consistent with the application's "
            "documented service architecture",
        )

    # 7. Vendor application on generic CDN/web delivery even when the family
    # cannot be aligned exactly (e.g. Epic on AWS CloudFront shares).
    if vendor and axes["target_major_provider"] and transport in ("web_tls", "web_plain"):
        return (
            "vendor_application_cdn",
            "medium",
            f"recognized '{vendor}' application using major CDN/cloud delivery "
            f"({axes['target_org']}) over web ports; typical content/API delivery",
        )

    # 8. OS platform service reaching vendor/cloud infrastructure over web or
    # dns ports: update, telemetry, and platform API traffic.
    if pc == "os_service" and transport in ("web_tls", "web_plain", "dns") and (
            vendor == "microsoft" or fam in ("microsoft", "akamai", "aws", "cloudflare", "fastly")):
        return (
            "os_platform_service",
            "medium",
            f"operating-system service {axes['process_name']} contacting platform "
            f"infrastructure ({axes['target_org']}); consistent with update/ISP/"
            "platform API behavior",
        )

    # 9. ISP access-network services: traffic terminating on the residential
    # ISP allocation itself (resolver, captive portal, speedtest).
    if fam.startswith("isp_") and transport in ("dns", "web_tls", "web_plain", "ntp"):
        return (
            "isp_access_network",
            "medium",
            f"destination is inside the subscriber ISP allocation "
            f"({axes['target_org']}); consistent with resolver/access-network services",
        )

    # 10. Admin tooling over standard resolution/web transports: operationally
    # explainable but intentionally kept visible because the same tooling is
    # dual-use.
    if pc in ("admin_tooling", "script_interpreter") and transport in (
            "web_tls", "web_plain", "dns"):
        return (
            "admin_operations_tooling",
            "low",
            f"{axes['process_name']} is admin/interpreter tooling reaching "
            f"{axes['target_org'] or axes['target']} over {transport}; often "
            "operator-driven, but the same shape is dual-use and stays "
            "review-visible",
        )

    # 10b. Vendor applications signaling on ephemeral destination ports —
    # typical of STUN/NAT traversal, voice/game signaling, or VPN tunnel
    # negotiation, but the same shape is used by C2, so it stays visible.
    if transport == "ephemeral" and vendor:
        return (
            "ephemeral_application_signaling",
            "low",
            f"'{vendor}' application {axes['process_name']} signaling toward an "
            f"ephemeral destination port on {axes['target_org'] or axes['target']}; "
            "consistent with NAT-traversal/real-time signaling, dual-use shape",
        )

    # 10c. Applications performing their own DNS resolution toward resolver
    # infrastructure (bypassing the system resolver is common in remote-access
    # and chat applications).
    if transport == "dns" and pc == "application":
        return (
            "application_dns_resolution",
            "low",
            f"application {axes['process_name']} performing dns resolution "
            f"toward {axes['target_org'] or axes['target']}; application-managed "
            "resolution bypasses the system resolver by design",
        )

    # 11. Generic CDN delivery for applications without vendor alignment.
    if axes["target_major_provider"] and transport in ("web_tls", "web_plain") and pc == "application":
        return (
            "cdn_content_delivery",
            "low",
            f"application {axes['process_name']} pulling content over web ports "
            f"from shared CDN infrastructure ({axes['target_org']})",
        )

    # 12. Unattributed transients: process identity missing and activity is
    # one-shot; structurally unverifiable within the window.
    if pc == "unattributed" and "rare_one_shot" in behavior:
        return (
            "unattributed_transient",
            "low",
            "process identity unavailable (typically exited before attribution) "
            "with one-shot activity; insufficient structure for a stronger category",
        )

    # 13. Interpreters without benign infrastructure context stay elevated.
    if pc == "script_interpreter":
        return (
            "interpreter_execution_review",
            "low",
            f"script interpreter {axes['process_name']} without benign "
            "infrastructure alignment; retained as manual-review material",
        )

    # 14. Database service ports deserve their own bucket even when benign.
    if transport == "database":
        return (
            "database_service_access",
            "low",
            f"database service port {axes['port']} access by "
            f"{axes['process_name']}; verify this is an intended client",
        )

    return (
        "uncategorized_residual",
        "none",
        "no structural rule matched; residual for taxonomy iteration",
    )


# ---------------------------------------------------------------------------
# Rule proposal generation
# ---------------------------------------------------------------------------


CATEGORY_RULE_CLASSIFICATION = {
    "fleet_infrastructure": ("management_sensitive", "do_not_block_management_endpoint", "high"),
    "security_tooling": ("operational_or_benign", "report_only", "medium"),
    "legacy_name_service_noise": ("operational_or_benign", "report_only", "medium"),
    "os_time_sync": ("operational_or_benign", "report_only", "high"),
    "os_package_management": ("operational_or_benign", "report_only", "high"),
    "os_network_configuration": ("operational_or_benign", "report_only", "high"),
    "os_dns_resolution": ("operational_or_benign", "report_only", "medium"),
    "vendor_aligned_service": ("operational_or_benign", "report_only", "low"),
    "vendor_application_cdn": ("telemetry_likely", "telemetry_policy_candidate", "low"),
    "os_platform_service": ("telemetry_likely", "telemetry_policy_candidate", "low"),
    "isp_access_network": ("operational_or_benign", "report_only", "low"),
    "cdn_content_delivery": ("telemetry_likely", "telemetry_policy_candidate", "low"),
}


def build_rule_proposals(groups, owned_cidrs, enabled):
    """Emit classification-config custom_rules proposals for high-volume groups."""
    proposals = []
    for key, g in sorted(groups.items(), key=lambda kv: -kv[1]["event_volume"]):
        cat = key[0]
        if cat not in CATEGORY_RULE_CLASSIFICATION:
            continue
        if g["event_volume"] < 3:
            continue
        cls, action, conf = CATEGORY_RULE_CLASSIFICATION[cat]
        match = {}
        proc_names = sorted({n for n in g["process_names"] if n and n != "unknown"})
        ports = sorted({p for p in g["ports"] if p is not None})
        if len(proc_names) == 1:
            match["process_regex"] = "^" + re.escape(proc_names[0]) + "$"
        elif proc_names:
            match["process_regex"] = "^(" + "|".join(
                re.escape(p) for p in proc_names[:6]) + ")$"
        if len(ports) == 1:
            match["port"] = ports[0]
        if cat == "fleet_infrastructure" and owned_cidrs:
            ipnets = []
            for t in g["targets"]:
                try:
                    ipnets.append(str(ipaddress.ip_address(t)))
                except ValueError:
                    pass
            if ipnets:
                match["target_regex"] = "^(" + "|".join(
                    re.escape(i).replace("\\.", "\\.") for i in sorted(set(ipnets))[:8]
                ) + ")$"
                match.pop("process_regex", None)
        if not match:
            continue
        proposals.append({
            "name": f"batch-{cat}-{len(proposals)+1}",
            "enabled": bool(enabled),
            "classification": cls,
            "action": action,
            "confidence": conf,
            "actionable": False,
            "match": match,
            "reason": (
                f"Batch-categorized structural group '{cat}' covering "
                f"{g['event_volume']} events across {len(g['machines'])} machine(s): "
                f"{g['rationale']}"
            ),
        })
    # Groups differing only in org family or transport often yield identical
    # match patterns; keep the highest-volume instance of each signature.
    deduped = {}
    for prop in proposals:
        # classification-config evaluates rules in order, so two proposals
        # with the same match pattern can never both fire; keep only the
        # first (highest-volume, since groups are sorted by volume).
        sig = json.dumps(prop["match"], sort_keys=True)
        if sig not in deduped:
            deduped[sig] = prop
    out = []
    for i, prop in enumerate(deduped.values(), 1):
        prop["name"] = re.sub(r"-\d+$", f"-{i}", prop["name"])
        out.append(prop)
    return out


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def machine_label(path):
    name = Path(path).name
    for suffix in ("-actionables.json", ".json"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return Path(path).stem


def detect_os_hint(report, findings):
    procs = " ".join(_norm_name(_proc_name(f)) for f in findings[:400])
    if ".exe" in procs or " svchost" in procs:
        return "windows"
    return "linux"


def load_report(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def run(inputs, owned_cidr_texts, classifications, out_json, out_md, emit_rules,
        emit_rules_enabled):
    owned_networks = []
    for text in owned_cidr_texts:
        try:
            owned_networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError as exc:
            print(f"warning: ignoring invalid owned CIDR '{text}': {exc}", file=sys.stderr)

    reports = []
    for item in inputs:
        p = Path(item)
        if p.is_dir():
            reports.extend(sorted(p.glob("*actionables*.json")))
        else:
            reports.append(p)

    all_assignments = []
    fleet_stats = defaultdict(Counter)
    groups = {}
    per_machine = {}

    for path in reports:
        label = machine_label(path)
        try:
            report = load_report(path)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"warning: cannot load {path}: {exc}", file=sys.stderr)
            continue
        findings = report.get("findings") or []
        os_hint = detect_os_hint(report, findings)
        targets = [f for f in findings if f.get("classification") in classifications]
        machine_counts = Counter()
        machine_events = Counter()
        machine_assignments = []

        for f in targets:
            axes = decompose(f, os_hint)
            category, confidence, rationale = categorize(axes, f, owned_networks)
            ev = f.get("event_count") or 1
            assignment = {
                "machine": label,
                "finding_key": f.get("finding_key"),
                "category": category,
                "category_confidence": confidence,
                "rationale": rationale,
                "event_count": ev,
                "severity": f.get("severity"),
                "risk_score": f.get("risk_score"),
                "process": axes["process_name"],
                "target": axes["target"],
                "port": axes["port"],
                "protocol": axes["protocol"],
                "direction": axes["direction"],
                "axes": axes,
                "first_ts": f.get("first_ts"),
                "last_ts": f.get("last_ts"),
            }
            machine_assignments.append(assignment)
            all_assignments.append(assignment)
            machine_counts[category] += 1
            machine_events[category] += ev
            fleet_stats[label][category] += 1

            gkey = (category, axes["process_name"], axes["target_org_family"],
                    axes["transport"])
            g = groups.setdefault(gkey, {
                "event_volume": 0, "rows": 0, "machines": set(),
                "process_names": set(), "ports": set(), "targets": set(),
                "rationale": rationale,
            })
            g["event_volume"] += ev
            g["rows"] += 1
            g["machines"].add(label)
            g["process_names"].add(axes["process_name"])
            if axes["port"] is not None:
                g["ports"].add(axes["port"])
            g["targets"].add(axes["target"])

        per_machine[label] = {
            "path": str(path),
            "os_hint": os_hint,
            "findings_total": len(findings),
            "reviewed_total": len(targets),
            "category_counts": dict(machine_counts),
            "category_events": dict(machine_events),
            "assignments": machine_assignments,
        }

    # ---- aggregate JSON ----
    category_totals = Counter()
    category_events = Counter()
    for a in all_assignments:
        category_totals[a["category"]] += 1
        category_events[a["category"]] += a["event_count"]

    out = {
        "generated_ts": dt.datetime.now(dt.timezone.utc).isoformat(),
        "tool": "batch_categorize.py",
        "input_reports": [str(p) for p in reports],
        "owned_networks": owned_cidr_texts,
        "classifications_input": sorted(classifications),
        "machines": {
            label: {k: v for k, v in m.items() if k != "assignments"}
            for label, m in per_machine.items()
        },
        "fleet": {
            "findings_categorized": len(all_assignments),
            "category_row_totals": dict(category_totals),
            "category_event_totals": dict(category_events),
        },
        "groups": [
            {
                "category": k[0], "process": k[1], "org_family": k[2],
                "transport": k[3], "event_volume": v["event_volume"],
                "rows": v["rows"], "machines": sorted(v["machines"]),
                "process_names": sorted(v["process_names"]),
                "ports": sorted(v["ports"]),
                "example_targets": sorted(v["targets"])[:6],
                "rationale": v["rationale"],
            }
            for k, v in sorted(groups.items(), key=lambda kv: -kv[1]["event_volume"])
        ],
        "assignments": all_assignments,
    }

    if emit_rules:
        serializable_groups = {}
        for k, v in groups.items():
            serializable_groups[k] = v
        proposals = build_rule_proposals(serializable_groups, owned_cidr_texts,
                                         emit_rules_enabled)
        out["rule_proposals"] = proposals
        Path(emit_rules).write_text(
            json.dumps({"custom_rules": proposals}, indent=2), encoding="utf-8")

    Path(out_json).write_text(json.dumps(out, indent=2), encoding="utf-8")

    # ---- markdown ----
    lines = []
    lines.append("# Batch structural categorization report")
    lines.append("")
    lines.append(f"Generated: {out['generated_ts']}")
    lines.append(f"Machines: {', '.join(sorted(per_machine)) or '(none)'}")
    lines.append(f"Findings categorized: {len(all_assignments)}")
    if owned_cidr_texts:
        lines.append(f"Operator-owned networks: {', '.join(owned_cidr_texts)}")
    lines.append("")
    lines.append("## Fleet category totals")
    lines.append("")
    lines.append("| category | rows | events |")
    lines.append("| --- | ---: | ---: |")
    for cat, rows in category_totals.most_common():
        lines.append(f"| {cat} | {rows} | {category_events[cat]} |")
    lines.append("")
    lines.append("## Per-machine breakdown")
    lines.append("")
    for label in sorted(per_machine):
        m = per_machine[label]
        lines.append(f"### {label} ({m['os_hint']})")
        lines.append("")
        lines.append(f"Reviewed findings: {m['reviewed_total']} of {m['findings_total']} total")
        lines.append("")
        lines.append("| category | rows | events |")
        lines.append("| --- | ---: | ---: |")
        for cat, rows in sorted(m["category_counts"].items(),
                                key=lambda kv: -m["category_events"][kv[0]]):
            lines.append(f"| {cat} | {rows} | {m['category_events'][cat]} |")
        lines.append("")
    lines.append("## Top structural groups")
    lines.append("")
    lines.append("| events | category | process | org family | transport | machines |")
    lines.append("| ---: | --- | --- | --- | --- | --- |")
    for g in out["groups"][:40]:
        lines.append(
            f"| {g['event_volume']} | {g['category']} | {g['process']} | "
            f"{g['org_family'] or '-'} | {g['transport']} | {', '.join(g['machines'])} |")
    lines.append("")
    residual = [a for a in all_assignments if a["category"] == "uncategorized_residual"]
    if residual:
        lines.append(f"## Uncategorized residuals ({len(residual)})")
        lines.append("")
        lines.append("These need taxonomy iteration:")
        lines.append("")
        for a in residual[:60]:
            axes = a["axes"]
            lines.append(
                f"- `{a['machine']}` **{a['process']}** → {a['target']}:{a['port']} "
                f"({axes['target_org'] or 'no-org'}; {axes['transport']}; "
                f"pc={axes['process_class']}; vendor={axes['process_vendor'] or '-'}; "
                f"events={a['event_count']})")
        if len(residual) > 60:
            lines.append(f"- ... and {len(residual) - 60} more in the JSON report")
        lines.append("")
    if emit_rules:
        lines.append(f"## Rule proposals")
        lines.append("")
        lines.append(f"Wrote {len(out.get('rule_proposals', []))} classification-config "
                     f"custom-rule proposals to `{emit_rules}` "
                     f"({'enabled' if emit_rules_enabled else 'disabled — review before enabling'}).")
        lines.append("")
    Path(out_md).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Batch structural categorization of SentinelDiff review findings")
    ap.add_argument("inputs", nargs="+",
                    help="actionables JSON files or directories containing them")
    ap.add_argument("--owned-cidr", action="append", default=[],
                    help="operator-owned network (IP or CIDR); repeatable. Traffic "
                         "terminating here is categorized as fleet infrastructure")
    ap.add_argument("--classifications", default="unknown_review",
                    help="comma-separated input classifications to categorize "
                         "(default unknown_review)")
    ap.add_argument("--out-json", default="batch-categorize-report.json")
    ap.add_argument("--out-md", default="batch-categorize-report.md")
    ap.add_argument("--emit-rules", default="",
                    help="optional path to write classification-config custom-rule proposals")
    ap.add_argument("--emit-rules-enabled", action="store_true",
                    help="emit rule proposals in enabled state (default: disabled)")
    args = ap.parse_args(argv)

    out = run(
        inputs=args.inputs,
        owned_cidr_texts=args.owned_cidr,
        classifications={c.strip() for c in args.classifications.split(",") if c.strip()},
        out_json=args.out_json,
        out_md=args.out_md,
        emit_rules=args.emit_rules,
        emit_rules_enabled=args.emit_rules_enabled,
    )
    fleet = out["fleet"]
    print(f"categorized {fleet['findings_categorized']} findings across "
          f"{len(out['machines'])} machine(s)")
    for cat, rows in sorted(fleet["category_row_totals"].items(),
                            key=lambda kv: -fleet["category_event_totals"][kv[0]]):
        print(f"  {cat:30s} rows={rows:5d} events={fleet['category_event_totals'][cat]}")
    print(f"json: {args.out_json}")
    print(f"markdown: {args.out_md}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
