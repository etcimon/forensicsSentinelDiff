# SentinelDiff runtime analysis and response policy

This policy governs the **manual human+AI runtime workflow**. It is intentionally simple: SentinelDiff collects and preserves evidence; `routine_analysis.py` organizes recent evidence into diveable findings; a human or supervised AI investigates; only a human explicitly applies a reversible firewall action.

## Non-negotiable operating model

1. **No autonomous blocking or cleaning.** Analysis scripts must never pass `--apply` / `-Apply` or otherwise enforce firewall, process-termination, persistence-removal, service-disable, task-disable, or file-quarantine changes. They may generate dry-run commands, cleaning plans, and rollback context only.
2. **Evidence before classification.** Labels such as `malware_suspected`, `trojan_like`, `suspicious`, and `telemetry_likely` are review classifications, not verdicts. Every finding must retain event IDs, process lineage, command line, endpoint, corroboration state, indicators, and rationale.
3. **Evidence database immutability.** Do not write analysis annotations into the evidence `sentineldiff.sqlite`. Store results in a separate analysis database under the analysis output directory.
4. **Diveable output.** Every actionable must link back to raw SQLite event IDs, an `investigate.py` command, relevant backend evidence, a process-walk command/report for root-cause review, a firewall dry-run command, and a rollback command. High-risk block candidates must additionally carry a completed read-only process-walk result or be downgraded to investigate-only.
5. **Explicit policy confirmation.** Applying any firewall or cleaning operation requires `--confirm-policy` in addition to `--apply`. The flag means the reviewer has inspected raw events, process/persistence evidence, impact, and rollback material. Cleaning additionally requires explicit HijackThis-style entry IDs; nothing is selected or removed in bulk automatically.
6. **Runtime classification is configuration-driven.** Update `classification-config.json` when telemetry/vendor behavior, local operational context, process-walk scope, or detection thresholds need refinement. Do not hard-code local exceptions in Python when a runtime rule or list can express them.
7. **Management lockout protection.** SSH, RDP, WinRM, current administrator source addresses, and inbound service ports are `management_sensitive` and must not be block candidates without an out-of-band recovery plan.
8. **Actions remain reversible.** Use documentation/test addresses for validation. For real actions, first run the generated dry-run, inspect the exact backend/cleaning operation, then manually repeat with `--apply --confirm-policy`; record rollback material before proceeding.
9. **Software evolution.** When new features are required, update the software and this policy together. A feature that changes classification, evidence semantics, actionability, persistence scanning, cleaning, storage, or response behavior is incomplete until docs and validation commands are updated.
10. **Packet evidence is bounded and contextual.** `packet_structure_probe` rows are single-packet diagnostic evidence, not full packet capture and not proof of intent. Treat payload hex/ASCII, TLS SNI, QUIC metadata, IP addresses, and header fields as sensitive forensic evidence. Do not classify solely from a TLS/QUIC header; correlate process provenance, destination ownership, novelty, recurrence, and user intent.
11. **Windows packet capture requires explicit consent.** The Windows `pktmon` path is machine-wide driver state. Automated use remains disabled unless `packet_probe.windows_pktmon_enabled` is deliberately set true; the probe must refuse to alter pre-existing pktmon filters. Linux ring capture must remain bounded by retention, packet count, scope, and payload length.
12. **Domain reputation is contextual, not enforcement.** Curated AdGuard-derived seeds and dynamically cached Blocklist Project categories discard the source list block/allow posture. Treat matches as investigation context requiring process, destination, recurrence, and user-intent correlation. They must never automatically block, and broad CDN/DNS infrastructure categories must not be treated as proof of benignness.
13. **Retention must remain conservative and auditable.** Storage/spool pruning may remove only configured low-value, inactive, or high-volume redundant rows/files after their retention interval. It must never silently remove warning/critical novelty evidence, driver-load evidence, unread spool tails, active spool files, or rows needed for current attribution. Retention passes must emit auditable counts; use dry-run mode when validating policy changes. compressed raw spool archives are short-retention evidence and must not be treated as complete long-term forensic preservation.

14. **Dovecot mail reconciliation is header-only operational evidence.** The Linux Dovecot monitor may read message headers in configured Maildirs solely to compare Message-ID, Date, Delivered-To, file location, size, and timing with journal evidence. Do not expand it to body/subject/content collection without explicit user approval. Treat `dovecot-monitor.json`, monitor state, and resulting events as sensitive mail-metadata evidence. Missing/tmp-only/date-mismatch events require operational investigation but are not automatically compromise evidence; sender-controlled or forged Date headers can legitimately trigger mismatches, especially for spam.
14. **Collection control is privileged and auditable.** The Windows tray may observe health and pause its own notifications, but it must not silently pause, stop, or alter evidence collection as an unprivileged process. Collector pause/resume/start/stop must go through the elevated control helper, write an auditable control/action record, and be visible as red/degraded tray state plus collector control events.

## Manual routine

Run this when reviewing a host, after alerting, or as part of a regular human/AI review session:

```bash
python routine_analysis.py \
  --db /path/to/sentineldiff.sqlite \
  --hours 24 \
  --classification-config /path/to/classification-config.json
```

On Windows the normal database is:

```powershell
python C:\ProgramData\SentinelDiff\routine_analysis.py `
  --db C:\ProgramData\SentinelDiff\logs\sentineldiff.sqlite `
  --classification-config C:\ProgramData\SentinelDiff\classification-config.json
```

On Linux the normal database is:

```bash
python3 /opt/anomaly-detection/sentineldiff/routine_analysis.py \
  --db /opt/anomaly-detection/sentineldiff/logs/sentineldiff.sqlite \
  --classification-config /opt/anomaly-detection/sentineldiff/classification-config.json
```

The command writes:

- `logs/analysis/latest-analysis.md` — human summary;
- `logs/analysis/latest-actionables.json` — full machine-readable evidence and commands;
- timestamped report copies;
- `logs/analysis/sentineldiff-analysis.sqlite` — separate analysis-results database.

No firewall, process-termination, or persistence-cleaning operation is applied.

## Human+AI review loop

1. Open `latest-analysis.md` for the short queue.
2. Open `latest-actionables.json` for full evidence.
3. Choose a finding and run its `commands.investigate` command. Reports generated by current versions contain the concrete database path; older reports may require replacing `{db}` manually.
4. Inspect:
   - parent and child process lineage;
   - command line and current working directory;
   - executable path, hash, signer/package ownership;
   - first-seen category history and sightings;
   - backend corroboration from Sysmon/eBPF;
   - `packet_probe` evidence when present: capture method/timing, TCP flags/options, payload length/hash/sample, TLS ClientHello/SNI, QUIC-like metadata, and the raw SQLite event ID;
   - destination ownership, PTR, TLS SNI where present, reputation, and traffic purpose;
   - current `traffic_stats` separated upload/download evidence plus `daily_traffic_context` from categorical daily rollups, including whether history is sustained, upload-dominant, or low-volume operational behavior;
   - `process.attribution` provenance for short-lived processes: exact flow evidence is stronger than PID/time process-create correlation, and both are attribution evidence rather than verdicts;
   - surrounding timeline events.
5. For `malware_suspected`, `trojan_like`, or `suspicious` candidates, inspect `finding.process_walk`. If automatic walking was unavailable, run `commands.process_walk` manually. Review:
   - executable format, hash, embedded URLs/IPs/domains/paths, and file/virtual addresses;
   - best-effort disassembly snippets when available;
   - parent/root-cause hypotheses;
   - startup-trigger matches and cleaning entries.
6. Decide one of:
   - ignore/benign;
   - keep monitoring;
   - classify as telemetry/vendor policy issue;
   - investigate further;
   - manually block network access;
   - manually clean one or more persistence triggers;
   - manually clean persistence and preserve additional forensic evidence.
7. If blocking is justified, run the finding's dry-run block command first. Alternatively feed the report into the response helper with `python response/firewall_response.py actionables --file logs/analysis/latest-actionables.json` and inspect `from-actionable --index N`. Only after reviewing the exact firewall operation, manually repeat with `--apply --confirm-policy` in an elevated/root shell.
8. If persistence cleaning is justified, run `process_walker.py clean` first **without** `--apply`, selecting explicit entry IDs from `process_walk.startup_entries`. Review the exact operations and rollback material. Only then repeat with `--apply --confirm-policy`; use `--stop-process` only when process termination is operationally safe and evidence has been preserved.
9. Record the decision and retain the matching unblock/rollback command and process-walk JSON report.

## Self-integrity evidence

SentinelDiff integrity baselines are schema-versioned and record, for each collector/analysis/response component:

- expected path;
- SHA-256;
- exact byte length;
- last-update nanosecond timestamp and normalized ISO timestamp.

`self_integrity_changed` means a component differs from the approved baseline. `self_integrity_malformed` is more specific: the baseline or current file metadata is missing/invalid, impossible, or internally inconsistent with normal modification semantics. Examples include changed content with unchanged size/mtime, changed metadata with unchanged content hash, malformed hashes/sizes, missing files, or future timestamps. Treat these events as possible tampering or incomplete deployment evidence and do not silently rewrite the baseline.

After an intentional software update, rebuild the baseline explicitly:

```bash
python sentineldiff.py --root /path/to/sentineldiff --integrity-baseline
```

The installers perform this as part of a deliberate update. Manual investigation must distinguish that intentional baseline rebuild from unexplained modification.

## Running-process integrity evidence

`process_integrity_scan` is a scan summary. `process_integrity_malformed` is evidence requiring review, not authority to terminate a process, reinstall a package, clean persistence, or block network access. Package digest mismatches can result from incomplete updates, package-manager database problems, local hotfixes, or tampering. Signature failures can result from catalog/chain problems or unsigned local software. Deleted executable and unusual memory-map findings can also be legitimate update/JIT artifacts. Known JIT anonymous-map suppression is only noise reduction within one scan; it is not a trust decision and does not suppress deleted, memfd, or volatile executable evidence.

Before treating a finding as malicious, manually verify package/update timing, canonical path and symlink target, hash/size/owner/mode, process restart state, parentage, service unit or persistence, user/group context, network evidence, and on Windows the Authenticode signer chain. On Linux, distinguish deleted package artifacts and JIT-generated code from memfd execution, volatile-path execution, or injection-like memory maps.

The collector does not read raw kernel memory or arbitrary process-memory content by default. Do not bypass that boundary without a separate controlled forensic acquisition plan.

`custom_instance_checksum_changed` means a custom/unowned executable changed hash across scans for the same process/path identity. Verify deployment/build timing manually. Kernel-module addition, removal, and metadata-change events require validation against kernel updates, driver reloads, and administrative actions; they never authorize automatic response.

## Windows tray and collection control

The Windows tray is a user-session status surface. It must remain useful when the collector is healthy and honest when collection is impaired:

- green: collector process and lightweight collector heartbeat active;
- yellow: collection active but a supporting input such as Sysmon backend telemetry is degraded;
- red: collection paused, stopped, or stalled.

Tray notifications are state-transition signals. They are not a substitute for SQLite/JSONL evidence and must not suppress or mutate evidence. “Pause tray notifications” affects only tray balloons; it must never pause collection.

Collector control operations are intentionally privileged:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\SentinelDiff\packaging\sentineldiff-control.ps1 -Action pause
powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\SentinelDiff\packaging\sentineldiff-control.ps1 -Action resume
powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\SentinelDiff\packaging\sentineldiff-control.ps1 -Action stop
powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\SentinelDiff\packaging\sentineldiff-control.ps1 -Action start
```

Use pause/stop only for deliberate maintenance or evidence-preservation workflow, and resume/start as soon as the reason is resolved. `collector_paused`, `collector_resumed`, missing process, stale collector heartbeat, backend heartbeat loss, and control-action audit rows are all evidence that must be considered during later forensic review.

The main collector wrapper is supervised and will restart unexpected child exits with bounded exponential backoff. Do not interpret a lone `child-exit` or `supervisor-restart` line as a compromise or as successful permanent shutdown. Correlate it with `logs/control-actions.jsonl`, `baseline/service-supervisor-control.json`, installer activity, and surrounding Sysmon process-create evidence. A deliberate stop must write `stop_requested=true` before task/process termination; a start must clear it before relaunching. Missing or malformed supervisor-control evidence, unexpected supervisor restarts, or child exits without matching administrative provenance are review-worthy operational anomalies.

## Process walking, startup triggers, and cleaning

`process_walker.py` is the HijackThis-style root-cause/persistence review component. It is read-only in scan mode and may be run directly:

```bash
python process_walker.py scan --db /path/to/sentineldiff.sqlite --event <event-id>
python process_walker.py scan --exe /path/to/program.exe --process-name program.exe
python process_walker.py scan --from-actionable logs/analysis/latest-actionables.json --index 0
```

The scan attempts to collect:

- live process metadata and parent-chain provenance;
- executable hash, size, PE/ELF format, and section/segment layout;
- embedded URLs, IPv4 addresses, domains, registry keys, paths, and command fragments;
- file offsets and best-effort virtual addresses for those strings;
- best-effort executable-reference/disassembly snippets when an objdump-compatible tool is available;
- startup-trigger locations and root-cause hypotheses;
- a manually selectable cleaning plan.

Windows persistence locations include Run/RunOnce/RunOnceEx values, Winlogon shell/userinit values, AppInit DLL configuration, Image File Execution Options debuggers, services, scheduled tasks, startup-folder files/shortcuts, WMI event consumers, and Active Setup stubs. Linux locations include systemd units/timers/paths/sockets, init.d scripts, cron files, rc.local, XDG autostart, shell startup files, and `ld.so.preload`. This is broad but not a guarantee against kernel/rootkit-hidden persistence.

Cleaning is deliberately HijackThis-like: entries are never selected automatically. First inspect a dry-run with explicit IDs:

```bash
python process_walker.py clean \
  --report logs/analysis/latest-process-walk.json \
  --entry-id <entry-id>
```

Apply only after evidence review, ideally elevated/root where required:

```bash
python process_walker.py clean \
  --report logs/analysis/latest-process-walk.json \
  --entry-id <entry-id> \
  --apply --confirm-policy
```

Use `--stop-process` only as a separate explicit decision. Shared files such as cron or shell startup files are marked manual-edit review rather than automatically rewritten. Reports preserve original values as rollback material.

Full decompilation is environment-dependent. The scanner always performs static string/address extraction; when available it uses objdump-compatible tooling or the optional `capstone` Python module (`python -m pip install --user capstone==5.0.6`) for bounded snippets. It must not execute the suspect binary. Treat output as evidence and hypotheses, not proof.

## Packet-structure probes

Linux prefers a bounded pre-event AF_PACKET ring. This is the strongest portable implementation because it can retain a packet that occurred before the collector finished processing the novelty event. Linux fallback probing captures only a subsequent matching packet. Windows `pktmon` is explicitly opt-in and produces decoded verbose/hex excerpts rather than identical structured JSON.

When reviewing `finding.packet_probe`:

1. Check `status`, `capture_method`, and `capture_timing` first. A ring capture is stronger timing evidence than an on-demand fallback; a timeout is absence of evidence, not evidence of absence.
2. Treat TCP flags/options as host/network-stack context, not maliciousness by themselves.
3. Use TLS SNI and QUIC indicators as protocol/destination hints. Validate them against the process and intended user activity; they can be forged or misleading and do not prove content.
4. Use payload hex/ASCII only as a bounded initial pivot. Do not expand capture scope without a separate privacy/evidence decision.
5. Preserve `packet_probe.event_id` and `raw_sql` for drill-down instead of copying large payload samples into reports or tickets.

## Runtime classification configuration

`classification-config.json` is re-read on every analysis run. It can configure:

- telemetry process and text hints;
- operational/benign process hints;
- script interpreters and system image names;
- common and management ports;
- heuristic weights and classification thresholds;
- classification-to-action mappings;
- which actions are considered actionable;
- the download/encoded-command regex;
- automatic process-walk enablement, per-run limit, timeout, target classifications, and which high-risk classes require a completed walk before remaining block candidates;
- custom runtime rules matching process, executable, command line, PTR, target, direction, protocol, port, or event names.

List semantics:

- setting `lists.<name>` replaces that list;
- `lists.extra_<name>` appends values;
- `lists.exclude_<name>` removes values.

Example custom telemetry rule:

```json
{
  "name": "example-vendor-telemetry",
  "enabled": true,
  "match": {
    "process_regex": "example-agent\.exe",
    "cmdline_regex": "telemetry|crash"
  },
  "classification": "telemetry_likely",
  "confidence": "medium",
  "action": "telemetry_policy_candidate",
  "actionable": true,
  "reason": "Example Agent explicitly enables vendor telemetry/crash reporting; matching traffic is a policy issue rather than a trojan indicator."
}
```

Use rules to encode local knowledge. Do not use them to assert malware without evidence; prefer explanatory text that future analysts can audit.

## Classification meanings

- `malware_suspected` — multiple strong independent host/network indicators. Still not a verdict; preserve evidence and investigate before action.
- `trojan_like` — behavior resembles trojan/download-cradle or covert remote access patterns, but evidence is insufficient for malware confirmation.
- `suspicious` — concrete risk indicators justify review; may be legitimate administration, development, update, or user activity.
- `telemetry_likely` — vendor telemetry/update/crash-reporting/product-service pattern. Blocking is a policy decision, not an incident-response conclusion.
- `operational_or_benign` — expected service/browser/local operational context.
- `management_sensitive` — management endpoint or service; blocking may lock out administrators.
- `unknown_review` — insufficient evidence for classification; available for drill-down but not a default action candidate.

## Validation expectations after software changes

At minimum run:

```bash
python -m py_compile sentineldiff.py routine_analysis.py investigate.py process_walker.py packet_probe.py response/firewall_response.py
python routine_analysis.py --db /path/to/sentineldiff.sqlite --hours 1 --limit 500
python process_walker.py scan --exe /path/to/harmless/test.exe --process-name test.exe
python packet_probe.py --host 203.0.113.10 --port 443 --protocol tcp --timeout 1
python -m json.tool config.json >/dev/null
python -m json.tool classification-config.json >/dev/null
```

For Windows PowerShell response changes, parse the scripts with `System.Management.Automation.Language.Parser`. For Linux deployment changes, run `sh -n` on shell scripts and verify services remain active after restart.

- Treat IP allocation ownership, GeoLite ASN/country, RDAP ranges, process privilege/sandbox role, and foreground/background window state as contextual attribution evidence, never as a standalone trust verdict or enforcement trigger.
