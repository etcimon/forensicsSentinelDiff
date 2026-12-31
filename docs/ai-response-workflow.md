# Supervised AI investigation-to-firewall workflow

This document describes how an AI analyst or human operator should move from a SentinelDiff anomaly to a reversible firewall block without turning detection into uncontrolled autonomous enforcement.

## Core rule

SentinelDiff may **recommend** a firewall action. It must not apply one by default.

Every operation has two phases:

1. dry-run generation and evidence review;
2. explicit application with `--apply --confirm-policy` on Linux/Python or `-Apply -ConfirmPolicy` in PowerShell.

## Phase 1 — identify the event

Use SQLite directly or the investigation script.

```bash
python investigate.py --db logs/sentineldiff.sqlite --auto --json
```

Or target a specific event/destination/hash:

```bash
python investigate.py --db logs/sentineldiff.sqlite --event 123 --window-minutes 20 --json
python investigate.py --db logs/sentineldiff.sqlite --remote 203.0.113.10 --json
python investigate.py --db logs/sentineldiff.sqlite --exe-hash SHA256 --json
```

Review at minimum:

- process executable path and hash;
- parent process and command line;
- whether Sysmon/eBPF corroborates the exact network activity;
- whether the process network identity is newly installed or updated;
- whether the exact destination recurs;
- current `traffic_stats` separated upload/download evidence and `daily_traffic_context` historical rollup evidence, including sustained upload-dominant or recurring low-volume operational patterns;
- whether the destination is a dedicated host or shared CDN/cloud infrastructure;
- whether the event is truly outbound or an inbound peer incorrectly interpreted;
- whether blocking the destination could break mail, updates, backup, monitoring, or remote administration.

## Phase 1.5 — inspect packet-structure evidence when present

For new process/destination evidence, check whether the finding or nearby timeline has a `packet_structure_probe` row. In `latest-actionables.json` this is correlated as `finding.packet_probe`; the raw event remains in SQLite at `packet_probe.event_id`.

Interpretation order:

1. `capture_method`/`capture_timing`: Linux `linux_af_packet_ring` means the packet was already in the bounded pre-event ring; an on-demand probe means it is only a later matching packet; timeout is not exculpatory.
2. TCP/UDP header structure: ports, flags, sequence/acknowledgement shape, window, and TCP options.
3. Payload metadata: captured length, SHA-256, bounded hex/ASCII sample.
4. TLS/QUIC metadata: handshake type, extension IDs, SNI, or QUIC-like header form where parseable.

Do not treat a normal TLS ClientHello, CDN SNI, or particular TCP option set as malicious by itself. Use it to corroborate or contradict the process/destination explanation. Payload samples are sensitive evidence even though truncated.

Windows does not have the passive Linux ring. `packet_probe.py` exposes an explicit opt-in `pktmon` path, disabled by default because it uses machine-wide driver/filter state. It refuses to alter pre-existing pktmon filters; use it only as a supervised capture decision.

## Phase 2 — walk process/root-cause persistence evidence

For `malware_suspected`, `trojan_like`, or otherwise suspicious process-attributed activity, run or inspect the process walk before deciding that a network block is sufficient:

```bash
python process_walker.py scan --db logs/sentineldiff.sqlite --event 123
# or consume the routine-analysis actionable directly:
python process_walker.py scan --from-actionable logs/analysis/latest-actionables.json --index 0
```

Review the generated `process-walk-*.json` for parent/root-cause hypotheses, executable address evidence, embedded endpoint/persistence strings, and startup-trigger matches. If entries are present, cleaning is HijackThis-like and manual:

```bash
python process_walker.py clean --report logs/analysis/latest-process-walk.json --entry-id <entry-id>
```

The first command is a dry-run. Apply only explicit entries after preserving evidence and rollback material:

```bash
python process_walker.py clean --report logs/analysis/latest-process-walk.json --entry-id <entry-id> --apply --confirm-policy
```

`--stop-process` is never implied; use it only as a separate explicit decision. Shared cron/shell startup files are manual-edit review items.

## Phase 3 — generate candidates without blocking

Linux server example:

```bash
python3 /opt/anomaly-detection/sentineldiff/response/firewall_response.py candidates \
  --db /opt/anomaly-detection/sentineldiff/logs/sentineldiff.sqlite \
  --limit 50 --min-severity notice
```

Windows example:

```powershell
python C:\ProgramData\SentinelDiff\response\firewall_response.py candidates `
  --db C:\ProgramData\SentinelDiff\logs\sentineldiff.sqlite `
  --limit 50 --min-severity warning
```

The JSON output includes candidate fields:

- grouped/deduplicated target candidates rather than one rule per ephemeral peer event;
- `management_risk` and `recommended_action` safety annotations;
- for inbound events, the protected **local service port** as the suggested match port, while the observed remote ephemeral peer port is retained only as evidence;

- `target`;
- `port`;
- `protocol`;
- `direction`;
- process identity;
- original event id;
- a dry-run command;
- a reminder that application requires `--apply --confirm-policy`.

## Phase 4 — validate direction

Use `outbound` when the local process initiated a suspicious connection. This is the common Trojan/downloader case.

Use `inbound` when a remote origin is attacking or repeatedly probing a local service. Do not use inbound blocking for an ordinary outbound destination; it will not do what you expect.

Use `both` only when there is a specific reason. It increases collateral impact.

## Phase 5 — dry-run the exact block

Linux or Windows Python interface:

```bash
python response/firewall_response.py block \
  --target 203.0.113.10 \
  --direction outbound \
  --protocol tcp \
  --port 443 \
  --reason 'SentinelDiff event 123: unsigned downloader first contact'
```

The command prints the firewall operation but does not apply it.

Windows-native PowerShell interface:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File response\SentinelFirewall.ps1 block `
  -Target 203.0.113.10 -Direction outbound -Protocol tcp -Port 443 `
  -Reason 'SentinelDiff event 123: unsigned downloader first contact'
```

## Phase 6 — apply only after review

Linux, as root:

```bash
python3 /opt/anomaly-detection/sentineldiff/response/firewall_response.py block \
  --target 203.0.113.10 \
  --direction outbound \
  --protocol tcp \
  --port 443 \
  --reason 'SentinelDiff event 123 reviewed' \
  --apply --confirm-policy
```

Windows, elevated:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\SentinelDiff\response\SentinelFirewall.ps1 block `
  -Target 203.0.113.10 -Direction outbound -Protocol tcp -Port 443 `
  -Reason 'SentinelDiff event 123 reviewed' -Apply -ConfirmPolicy
```

Safety rails:

- private/loopback targets require explicit opt-in;
- multicast/unspecified/link-local targets require force;
- the current SSH management endpoint is refused unless forced;
- hostnames are deliberately not accepted for dynamic IP firewall rules.

## Phase 7 — verify the rule

Linux:

```bash
python3 /opt/anomaly-detection/sentineldiff/response/firewall_response.py list
nft list table inet sentineldiff
```

Windows:

```powershell
python response\firewall_response.py list
powershell -NoProfile -File C:\ProgramData\SentinelDiff\response\SentinelFirewall.ps1 list
```

Also verify application impact. If the target is shared infrastructure, prefer time-bounded operational review rather than assuming permanent blocking is correct.

## Phase 8 — rollback

Linux dry-run:

```bash
python3 /opt/anomaly-detection/sentineldiff/response/firewall_response.py unblock \
  --target 203.0.113.10 --direction outbound --protocol tcp --port 443
```

Linux apply:

```bash
python3 /opt/anomaly-detection/sentineldiff/response/firewall_response.py unblock \
  --target 203.0.113.10 --direction outbound --protocol tcp --port 443 --apply --confirm-policy
```

Windows elevated:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\SentinelDiff\response\SentinelFirewall.ps1 unblock `
  -Target 203.0.113.10 -Direction outbound -Protocol tcp -Port 443 -Apply -ConfirmPolicy
```

## FireHOL baseline role

Check Linux firewall capability:

```bash
sh /opt/anomaly-detection/sentineldiff/response/setup-linux-firehol.sh status
```

Attempt package installation only after review:

```bash
sh /opt/anomaly-detection/sentineldiff/response/setup-linux-firehol.sh install --apply
```

On Fedora 41, FireHOL is not packaged in the currently enabled repositories. Do not replace the active firewalld/nftables firewall with an unreviewed source installation as an incident-response shortcut. Use FireHOL, if deliberately packaged and reviewed, for static baseline policy; use the dedicated nftables table for incident-specific reversible blocks.

## Fleet-mirror evidence boundary

If PostgreSQL mirroring is enabled, central `sentineldiff.*` tables may be used for fleet triage because rows carry `computer_id`. Treat them as copies of device evidence, not proof of complete local context. Detailed packet probes, rotated JSONL lines, spool remnants, process walks, and response actions still require authorized privileged access to the originating computer. Do not expose mirror SQL results, computer UUIDs, hostnames, or API-key material in reports beyond what the reviewer needs; never query or disclose `sentineldiff.computers` key data. Analyst access should use read-only evidence roles, not ingest or bootstrap credentials.

## AI decision checklist

Before recommending `--apply`, an AI analysis should explicitly answer:

1. Is the event outbound, inbound, or ambiguous?
2. Is there Sysmon/eBPF corroboration?
3. Is the process identity new because of a legitimate update/installer?
4. Is the target dedicated to suspicious behavior or shared infrastructure?
5. Is the destination port/protocol specific enough to limit collateral damage?
6. Will the block affect SSH, RDP, DNS, mail, update, backup, monitoring, or the user's active session?
7. What is the exact rollback command?
8. Has the process/root-cause walk identified startup-trigger or deinitialization requirements?
9. Is there a time-bound review or expiration plan?
10. Has the reviewer consciously completed the AGENTS-policy confirmation required by `--confirm-policy`?

If any answer is unclear, output the dry-run and request human confirmation rather than applying enforcement.

### Windows simplewall/WFP backend

On Windows, `response/SentinelSimplewall.ps1` integrates with the Chocolatey `simplewall` package. simplewall programs the Windows Filtering Platform directly; it is not a UI or replacement object model for Defender Firewall rules. SentinelDiff configures simplewall in blacklist-oriented mode (`BlockOutboundConnections=false`, `BlockInboundConnections=false`, `UseStealthMode=false`, no boot-time filters) and inserts only `SentinelDiff-simplewall-*` custom block rules. This avoids simplewall's disruptive default-deny posture.

`firewall_response.py` automatically prefers simplewall when `C:\Program Files\simplewall\simplewall.exe` exists; use `--windows-backend defender` to retain the Defender Firewall backend. Operations remain dry-run unless `--apply`/`-Apply` is supplied, and each apply backs up `simplewall.ini`/`profile.xml` under `C:\ProgramData\SentinelDiff\logs\simplewall-backups`.

Example:

```powershell
python response\firewall_response.py block --target 203.0.113.10 --direction outbound --protocol tcp --port 443 --reason review
python response\firewall_response.py block --target 203.0.113.10 --direction outbound --protocol tcp --port 443 --apply --confirm-policy
python response\firewall_response.py unblock --target 203.0.113.10 --direction outbound --protocol tcp --port 443 --apply --confirm-policy
```

Important rollback limitation: simplewall intentionally does not provide a silent command-line uninstall of all filters. SentinelDiff can remove its own managed rules and reapply the profile; full simplewall filter removal must be performed interactively through simplewall's disable/uninstall confirmation.
## Manual routine analysis queue

Start a normal review with `routine_analysis.py` rather than scanning raw events manually:

```bash
python routine_analysis.py --db /path/to/sentineldiff.sqlite --hours 24
```

Review `latest-analysis.md` first, then open `latest-actionables.json`. Each actionable contains a few-sentence reason, classification/confidence, event IDs, process and parent evidence, backend corroboration state, packet-probe correlation where captured, a suggested SQL drill-down, an `investigate.py` command, a packet-probe command, a firewall dry-run command, and a rollback command.

The JSON report also carries `retention_aggregation`, a compact summary of pre-prune daily aggregate tables. Use it before assuming old low-detail evidence is gone: query `event_retention_daily`, `backend_event_retention_daily`, or `socket_retention_daily`, then use the preserved UTC day plus first/last timestamps to targeted-scan the same-date compressed `events-*.jsonl.gz` or backend spool archives. This is the intended low-disk drill-down path for packet-structure probes and exact backend evidence; see `AGENTS.md` for the full strategy.

The workflow remains manual: investigate first, review process/persistence evidence where relevant, run the dry-run second, and only then decide whether to repeat the command with `--apply --confirm-policy`. The analyzer never adds `--apply` itself. Runtime classification behavior belongs in `classification-config.json`, especially telemetry process/text hints and custom vendor rules. See `AGENTS-policy-runtime.md`.

The response helper can consume the report directly without copying command lines:

```bash
python response/firewall_response.py actionables --file logs/analysis/latest-actionables.json
python response/firewall_response.py from-actionable --file logs/analysis/latest-actionables.json --index 0
```

The second command is still a dry-run unless `--apply` is manually added. Any apply path requires `--confirm-policy`; the response helper refuses otherwise. Use `--unblock` for rollback after review. Management-sensitive or non-actionable findings require explicit `--force` and should normally be investigated rather than forced.
