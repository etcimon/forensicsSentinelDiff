# SentinelDiff agent/development guide

This file is the operational contract for future AI or human development in this repository. Read it before editing collector, backend, installer, or firewall-response code.

## Project identity

SentinelDiff is a cross-platform categorical host/network anomaly-diff service. It is defensive forensic software. Its purpose is to detect, preserve, and investigate evidence of novel process/network behavior; it must not become an autonomous blocking or offensive-control system.

The main deployment targets are:

- Windows collector/service under `C:\ProgramData\SentinelDiff` with Sysmon backend telemetry;
- Linux collector/service under `/opt/anomaly-detection/sentineldiff` with optional bpftrace/eBPF backend telemetry;
- SQLite as the queryable system of record, with JSONL as portable forensic export.

## Safety constraints

1. **Never claim same-host kernel-backed telemetry is rootkit-proof.** Sysmon and eBPF are stronger evidence sources, but a compromised kernel may lie. Preserve the explicit tamper-evidence versus proof distinction.
2. **Do not weaken the host firewall, event logging, Sysmon, Defender, or service permissions to make installation easier.** Report the blocker instead.
3. **Firewall response must remain explicit and reversible.** Blocking operations require `--apply --confirm-policy` / `-Apply -ConfirmPolicy`; default behavior must be dry-run. Refuse loopback, multicast, unspecified, and current-management endpoints unless an explicit force flag is used.
4. **Do not auto-block solely from one anomaly score.** Candidate generation may be machine-readable, but a human or supervised AI workflow must review provenance, corroboration, scope, and rollback impact.
5. **Do not automate runtime blocking or cleaning.** `routine_analysis.py` creates review queues and commands only; enforcement and persistence cleaning remain manual human decisions. `process_walker.py clean` must never select entries automatically or apply without explicit entry IDs plus `--apply --confirm-policy`.
6. **Do not install unvetted source-built firewall software on production systems.** FireHOL is optional static policy tooling; native firewalld/nftables is preferred on Fedora. Dynamic response uses a dedicated nftables table or Windows Defender Firewall rules.
7. **Treat logs, SQLite, command lines, packet payload samples, TLS/QUIC metadata, spool files, and memory images as sensitive evidence.** Do not upload or expose them externally.
8. **Packet evidence must remain bounded.** Do not turn `packet_probe.py` or the Linux ring into full packet capture. Preserve single-packet/novelty scope, retention limits, scope filters, and payload truncation. Windows `pktmon` automation must remain opt-in and must refuse to alter pre-existing filters.
9. **Protect fleet-mirror identity material.** `baseline/computer-identity.json` contains the stable computer UUID and per-target pseudo-API keys. Do not print, commit, copy into reports, or expose it to analysts. PostgreSQL runtime ingest roles must remain write-function-only; do not grant direct table writes or read access to `sentineldiff.computers`.

## Architecture invariants

- Exact socket instances are evidence, not primary alerts.
- Behavioral categories are the primary novelty unit.
- `process_remote_ip_port` is the highest-value portable outbound category.
- Inbound peer categories must remain distinct from outbound process/destination categories.
- Loopback client connections are suppressed by default unless `track_loopback` is true.
- Elevated backend telemetry is backend-neutral JSONL spool input; do not hard-wire SQLite ingestion to Sysmon-only or bpftrace-only assumptions.
- Backend evidence is deduplicated but first occurrences must be preserved.
- Adaptive polling exists because kernel-backed telemetry and userland polling have different completeness/latency trade-offs.
- Self-integrity is tamper evidence, not a root of trust. Schema-2 baselines include SHA-256, exact byte length, and last-update consistency metadata; malformed consistency must be logged as possible tampering/update corruption rather than silently rebaselined.
- Linux packet evidence prefers a bounded pre-event AF_PACKET ring. On-demand probing is only a subsequent-packet fallback and must not be described as reconstruction of the original packet.
- SQLite remains the authoritative collector store. PostgreSQL is an optional fleet mirror: central rows must carry `computer_id`, ingest must flow through the PL/pgSQL batch function, and local collection must continue when a mirror is offline.

## Compact-retention and rotated-log investigation strategy

SQLite is deliberately compact. Do not treat absence of an old low-detail SQLite row as absence of evidence. The retention contract is:

1. `traffic_stats` detail is first rolled into `traffic_daily`; use that table for historical process/endpoint byte context.
2. Before low-severity `events`, aged `backend_events`, or inactive `sockets` rows are pruned, the collector writes compact daily aggregates:
   - `event_retention_daily` for low-severity event counts/categories;
   - `backend_event_retention_daily` for process-create/network-connect telemetry by process/hash/endpoint/direction;
   - `socket_retention_daily` for inactive exact socket state.
3. These aggregates preserve UTC `day`, `first_ts`/`last_ts` or `first_seen`/`last_seen`, row counts, first/last source row identifiers, and bounded samples. They intentionally omit bulky command lines, repeated JSON, and packet payload samples.
4. Exact verbose evidence remains time-ordered in JSONL exports. Event evidence is in `logs/events-YYYYMMDD.jsonl` while active and `logs/events-YYYYMMDD*.jsonl.gz` after rotation. Backend raw evidence may instead be in `spool/<producer>-YYYYMMDD.jsonl` or compressed spool archives, which normally expire sooner than event archives.
5. Repetitive low-disk `socket_instance_context` rows may never have been inserted into SQLite. That is intentional: exact sockets/traffic/backend rows carry the durable structure, and the full repetitive trace remains only in compressed event archives. Do not expect a separate pre-prune aggregate for rows that were never persisted.

When a manually triggered daily AI/coding-agent analysis needs detail behind an aggregate:

1. Query the aggregate table first and record `day`, `first_ts`, `last_ts`, process, endpoint, and any `backend_event_id`/object-key samples.
2. Select candidate archives by UTC date in the filename. Because JSONL is append-only, line order is normally chronological; scan lines and compare each object's `ts` against the aggregate first/last timestamps rather than brute-force loading whole archives.
3. Stream gzip files line-by-line (`gzip.open(..., 'rt')`); do not decompress entire archives into memory or into the repository. Record the archive name and line number when a matching object is found.
4. For packet structure, look for `packet_structure_probe` events in the selected event archives and correlate by timestamp, process, remote endpoint, category/id, or the probe's linked event evidence. Payload samples are bounded and sensitive.
5. For backend process creation/network connects, use `backend_event_id`, source record id, PID, process hash/name, endpoint, and timestamp. Check compressed spool archives in addition to event archives because not every backend row is a categorical event.
6. `routine_analysis.py` already decompresses rotated `events-*.jsonl.gz` files as deduplicated supplemental evidence unless `--no-rotated-log-ingest` is used. Prefer that path for the normal daily review; use direct archive scanning only for targeted drill-down outside the analysis window or beyond `--rotated-log-limit`.
7. Keep this distinction explicit in reports: SQLite aggregates prove volume/shape and time bounds; rotated JSONL supplies exact verbose evidence while retained; neither should be represented as complete packet capture.

Typical daily review:

```bash
python routine_analysis.py --db /opt/anomaly-detection/sentineldiff/logs/sentineldiff.sqlite --hours 24 --limit 5000
```

### Batch structural categorization of unknown_review

When the `unknown_review` population is large, do not review entries one at a
time. Pull each machine's `logs/analysis/latest-actionables.json` into a local
fleet directory and run `batch_categorize.py` over all of them in one pass:

```bash
python batch_categorize.py /path/to/fleet-reports     --owned-cidr <fleet-ip-or-cidr> [--owned-cidr ...]     --emit-rules batch-rule-proposals.json
```

The tool decomposes each review finding into structural axes (process class,
inferred vendor, target organization family, transport semantics, behavior
flags) and assigns a compositional category with rationale. Read the markdown
report's `uncategorized_residual` section first: residuals are the iteration
queue — extend the taxonomy in `batch_categorize.py` rather than hand-waving
them away. High-level interpretation guidance:

- `unattributed_transient` and low-confidence dual-use categories
  (`admin_operations_tooling`, `ephemeral_application_signaling`,
  `interpreter_execution_review`) stay review-visible by design; categorization
  is structural understanding, not a benign verdict.
- `--emit-rules` proposals are written disabled. Only adopt them into
  `classification-config.json` after manually verifying the underlying evidence
  for the group, and prefer target/process-anchored rules over port-only ones.
- Always pass `--owned-cidr` for every operator/fleet address so
  fleet-internal management traffic is categorized `fleet_infrastructure`
  (management-sensitive) instead of reviewed as hostile.

### svchost and service-aware interpretation

- Never treat bare `svchost.exe` traffic as a single principal. Check
  `service_primary`/`service_names` in the embedded process evidence first;
  use `traffic_report.py`'s svchost breakdown section for the aggregated view.
- Attribution quality is explicit: `exact` (single-service PID or `-s` flag),
  `(-k group)` group-only, `{a,b}` shared candidate set. Quote the quality in
  assessments and never collapse a candidate set into one service.
- `BITS`, `DoSvc`, and `wuauserv` dominate most svchost volume (Windows update
  pipeline, including DoSvc peer-to-peer on port 80 to ISP-local addresses);
  verify service identity before treating large svchost transfers as
  anomalous.
- When analyzing a copied database on a machine other than the live host,
  live SCM backfill is impossible; rely on capture-time cmdline/annotation
  evidence in row JSON.

Useful aggregate-first queries:

```sql
SELECT day,event,severity,row_count,first_ts,last_ts,json
FROM event_retention_daily
WHERE day>=date('now','-7 day') ORDER BY row_count DESC;

SELECT day,event_type,process_name,exe_sha256,remote_host,remote_port,direction,
       row_count,first_ts,last_ts,json
FROM backend_event_retention_daily
WHERE day>=date('now','-7 day') ORDER BY row_count DESC;

SELECT day,process_name,remote_host,remote_port,protocol,direction,row_count,
       first_seen,last_seen,json
FROM socket_retention_daily
WHERE day>=date('now','-7 day') ORDER BY row_count DESC;
```

## PostgreSQL fleet-mirror operations

PostgreSQL mirroring is optional and disabled by default. Do not enable it merely because the code exists; the operator must deliberately configure one or more targets and provide bootstrap/ingest credentials. When enabled:

1. SQLite triggers append insert/update/delete row images to `mirror_outbox`.
2. One worker per target applies rows in parallel through `sentineldiff.apply_mirror_batch` using the stable UUID `computer_id` and that target's generated API key.
3. Mirrored tables are the evidence/traffic/retention purpose tables, with `computer_id` added in PostgreSQL. Routine-analysis reports include only that UUID for correlation and must never include target API keys.
4. First enablement backfills existing rows as idempotent upserts. Low-disk pruning deletes are mirrored as deletes; aggregate tables remain the compact long-term representation.
5. The shared outbox is cleaned only after all configured targets catch up. An offline target therefore grows local backlog rather than silently losing mirror data.
6. PostgreSQL bootstrap requires a privileged provisioning account. Runtime ingest uses a least-privilege role with execute only on `apply_mirror_batch`; `PUBLIC` execute is revoked from both PostgreSQL functions. Optional analyst roles are read-only on evidence tables and must not read `sentineldiff.computers`.
7. Prefer `env:NAME` password references and TLS (`sslmode=require` or stronger) for remote targets. Treat bootstrap credentials as deployment secrets.

Validation workflow for localhost/staging:

```bash
python postgres_mirror.py --root <isolated-or-device-root> --validate
python postgres_mirror.py --root <isolated-or-device-root> --target <target-name> --validate
```

The validator compares row counts and canonical order-independent content digests for all mirrored tables. Do not claim parity merely because a worker checkpoint advanced. If validation fails, inspect `logs/postgres-mirror.jsonl`, `mirror_target_state`, `mirror_outbox`, and central `sentineldiff.mirror_errors` without printing secrets.

## Important files

- `sentineldiff.py` — collector, categorizer, adaptive polling, SQLite ingestion, spool ingestion, integrity checks;
- `db_backend.py` — purpose-oriented database backend contracts and backend-selection validation;
- `postgres_mirror.py` — optional multi-target PostgreSQL CDC mirror, computer identity/key bootstrap, PL/pgSQL schema/functions, backfill, cleanup, and parity validator;
- `investigate.py` — evidence-first SQLite investigation/report generator;
- `routine_analysis.py` and `classification-config.json` — manual human+AI analysis queue, runtime classification/process-walk policy, diveable actionables, policy-compliance checks, and separate analysis-results SQLite output;
- `process_integrity.py` - passive running-process package/signature and safe memory-map integrity validation;
- `process_walker.py` — read-only process/root-cause walker, PE/ELF string and address evidence extractor, startup-trigger locator, and HijackThis-style manually selected persistence cleaner;
- `packet_probe.py` — bounded single-packet Linux AF_PACKET parser/probe and explicit opt-in Windows pktmon helper for TCP/UDP/TLS/QUIC structure evidence;
- `windows_sysmon_bridge.py` — Sysmon Event Log to JSONL spool producer;
- `packaging/linux-ebpf-bridge.py` and `packaging/sentineldiff-ebpf.bt` — Linux eBPF producer;
- `packaging/install-windows-service.ps1` and `packaging/install-windows-sysmon-backend.ps1` — elevated Windows installation;
- `packaging/install-linux.sh` — Linux `/opt` installation/update;
- `response/firewall_response.py` — cross-platform dry-run-first firewall response interface;
- `response/SentinelFirewall.ps1` — Windows Defender Firewall response helper;
- `response/setup-linux-firehol.sh` — Linux FireHOL/static-policy helper and capability diagnostics;
- `docs/architecture.md` — architectural details and design rationale;
- `docs/ai-response-workflow.md` — supervised AI investigation-to-firewall workflow.

## Build and verification commands

Python syntax checks:

```bash
python -m py_compile sentineldiff.py investigate.py routine_analysis.py process_walker.py packet_probe.py process_integrity.py traffic_review.py windows_sysmon_bridge.py response/firewall_response.py db_backend.py postgres_mirror.py sqlite_query_log.py
```

PowerShell syntax checks on Windows:

```powershell
$tokens=$null; $errors=$null
[void][System.Management.Automation.Language.Parser]::ParseFile('response\SentinelFirewall.ps1',[ref]$tokens,[ref]$errors)
$errors
```

Shell syntax check:

```bash
sh -n response/setup-linux-firehol.sh
```

Portable collector smoke test in a disposable root:

```bash
python sentineldiff.py --root testfinal --write-baseline --once --debug
```

Investigation smoke test:

```bash
python investigate.py --db logs/sentineldiff.sqlite --auto
python investigate.py --db logs/sentineldiff.sqlite --auto --json
python routine_analysis.py --db logs/sentineldiff.sqlite --hours 1 --limit 500
python process_walker.py scan --db logs/sentineldiff.sqlite --event <id>
python packet_probe.py --host 203.0.113.10 --port 443 --protocol tcp --timeout 1
python sentineldiff.py --root <isolated-test-root> --rotate-logs
python -m json.tool config.json >/dev/null
python -m json.tool classification-config.json >/dev/null
```

Firewall dry-run smoke tests:

```bash
python response/firewall_response.py candidates --db logs/sentineldiff.sqlite --limit 10
python response/firewall_response.py block --target 192.0.2.1 --direction outbound --protocol tcp --port 443
```

Windows executable rebuild:

```powershell
pyinstaller --noconfirm --clean sentineldiff.spec
pyinstaller --noconfirm --clean --onefile --name sentineldiff-sysmon-bridge windows_sysmon_bridge.py
```

Linux deployment to the existing server is normally:

```bash
tar --exclude='packaging/build' --exclude='packaging/dist' --exclude='response/__pycache__' -czf /tmp/sentineldiff-deploy.tgz sentineldiff.py investigate.py routine_analysis.py analysis_retention.py sqlite_query_log.py process_walker.py packet_probe.py traffic_stats.py traffic_review.py process_privilege.py process_integrity.py dovecot_monitor.py ip_intel.py local_ipdb.py window_activity.py classification-config.json AGENTS-policy-runtime.md windows_sysmon_bridge.py config.json README.md AGENTS.md docs response packaging
scp /tmp/sentineldiff-deploy.tgz ovh_cloud:/tmp/
ssh ovh_cloud 'rm -rf /tmp/sdinstall && mkdir /tmp/sdinstall && tar -xzf /tmp/sentineldiff-deploy.tgz -C /tmp/sdinstall && sh /tmp/sdinstall/packaging/install-linux.sh /tmp/sdinstall /opt/anomaly-detection/sentineldiff'
```

## Windows service-specific lessons

- SYSTEM scheduled tasks must use settings equivalent to `AllowStartIfOnBatteries`, `DontStopIfGoingOnBatteries`, and `StartWhenAvailable`; otherwise a laptop on battery can remain `Queued` indefinitely.
- PowerShell wrappers under `C:\ProgramData\SentinelDiff\packaging` set a writable temporary directory and capture child process output. Do not bypass them without equivalent diagnostics.
- The Sysmon bridge must query newest records first (`wevtutil /rd:true`). Without that flag it repeatedly reads the oldest records and never catches up.
- When replacing a running executable, stop the service/task process first; Windows file locking can otherwise leave a stale binary active.
- Rebaseline integrity only after an intentional executable/script replacement.
- The tray is a user-session observer (`packaging/sentineldiff-tray.ps1`), not the SYSTEM collector. Validate it with `-TestStatus` before interactive GUI testing; Windows PowerShell 5.1 scripts must remain ASCII-only because UTF-8 punctuation can be misparsed without a BOM.
- Collector pause/resume must flow through `packaging/sentineldiff-control.ps1` and `baseline/collector-control.json`, not through ordinary config edits. The baseline control directory is intended to be administrator/SYSTEM-writable and user-readable; do not weaken that boundary.
- `NotifyIcon.Text` is limited to 63 characters on the Windows Forms path used here; keep tray tooltip summaries short and put details in balloon/menu text.

## Linux/eBPF-specific lessons

- Missing kernel-header warnings from bpftrace are not necessarily fatal if probes attach and events appear.
- Unspecified destinations such as `0.0.0.0` or `::` are backend artifacts in this design and should not be ingested as network evidence.
- IPv6 output must be canonicalized and parsed separately from IPv4.
- Short-lived process metadata may be incomplete if the process exits before enrichment; preserve PID/name/backend timestamp even when executable/hash enrichment is impossible.

## Change expectations

When editing detection or response code:

1. preserve JSON/SQLite compatibility or document migration explicitly;
2. add a dry-run or disposable-root validation path;
3. verify syntax and a smoke test before deployment;
4. update `README.md` and the relevant file under `docs/` when behavior or operations change;
5. do not silently drop events purely because they are repetitive—dedupe storage volume, not first-time evidence;
6. keep response actions reversible and auditable.

## SQLite query optimization lessons (evidence-driven)

- Before trusting ANY tuning conclusion, verify post-deployment evidence per fingerprint:
  the 2026-12-12 deployment eliminated the retention-scan stalls entirely (3 entries/1.2s
  post-deploy vs 828s prior window) — but exposed the next bottleneck shape: WRITE operations
  (backend_events executemany batches up to 512 rows, 500-row retention delete chunks).
  SQLite has a single writer; write latency cannot parallelize, only amortize.
- The default SQLite page cache (~2MB) thrashes on hundred-MB evidence DBs because each row
  insert updates every index B-tree at random page positions. PRAGMA cache_size=-131072
  (128MB), temp_store=MEMORY, wal_autocheckpoint=4000 are standing write-path tuning.
- Redundant single-column indexes are pure write amplification when a composite index shares
  their leading column (idx_backend_pid dropped; covered by idx_backend_attr_pid_ts).

## Process attribution lessons (evidence-driven)

- pid-only attribution across process generations produces impossible composites — the
  recurring fake-masquerade false positive (system process name + userland exe + unrelated
  cmdline, observed twice in production). Root cause: agentic workloads spawn dense
  short-lived processes, pids recycle within seconds, and process_create capture has gaps.
  The lookup MUST trim to the newest contiguous coherent generation (firm exe/sha256
  identity, breaking at first contradiction) and record generation_conflicts_trimmed in
  attribution metadata. Identity-empty rows are fillers, never contradictions.
- When reviewing malware_suspected entries on a machine running agentic tooling, check the
  cmdline against the exe FIRST: a mismatch means attribution collision, not masquerade.



- The slow-query log normalizes string literals to `?` — do not conclude queries use
  bound parameters from log text alone; verify against source before designing indexes.
- Expression indexes (e.g. `coalesce(process_name,'')`) match ONLY literal-constant
  expressions in queries; a parameter inside the expression silently forces full scans.
- ANALYZE is not optional on multi-hundred-MB evidence DBs: production ran with zero
  sqlite_stat1, leaving the planner cost-blind. The collector refreshes it at most daily
  (sd_meta watermark); cost measured under 1s.
- Multi-second outliers in the slow log are dominated by in-connection serialization
  behind write batches, not scan cost — indexing removes scan cost but the queueing
  component is architectural; do not chase it with more indexes.
- Before optimizing anything from the slow log, aggregate entries per fingerprint PER DAY:
  fixed offenders persist as victims-of-record (point selects queueing behind the monster
  they were waiting on). The 2026-12-08/09 weak/strong self-join (up to 1h per execution)
  inflated every concurrent query's apparent cost; entries after its fix date are the live queue.
- Retention pruning scans amplify as undeletable residue accumulates: a ts-only index forces
  every prune chunk to re-wade the permanent warning/critical/novel rows. Force the composite
  (severity,ts) index so the scan probes only the prunable severity class; observe plan shape
  with EXPLAIN QUERY PLAN, not just execution time on a freshly pruned table.
- Never use count(*) for zero/nonzero tests in hot paths — a SELECT 1 ... LIMIT 1 existence
  probe is O(index probe) vs O(table); production measured 6.3ms vs 0.08ms uncontended.
- date() or coalesce() expressions in retention DELETEs defeat index use and add per-row
  function cost; ISO-8601 timestamps compare lexicographically with identical semantics
  (guard the null-null case explicitly: date('') is NULL-kept, '' < day is deleted).

## Daily summary review strategy

After routine analysis, run `daily_summary.py` against the same database. Interpretation rules:

- The **master table** is the review queue, sorted by transparent significance weights.
  Investigate top-down; do not treat low entries as benign verdicts.
- **volatile_temp** process images are the strongest malware-consistent signal in the
  image section; `user_writable` images are mostly legitimate Windows user software and
  are weighted accordingly — check signer status before spending time on them.
- Beaconing candidates with cv < 0.1 and sub-2-minute periods are the highest-value
  review items; cross-check the endpoint in `batch_categorize` output before alarm.
- Firewall/persistence diffs are empty on first run (baseline establishment) — this is
  correct, not a malfunction. From the second run onward, *any* new inbound-allow rule
  or new persistence entry deserves explanation.
- The composite `listener_firewall_correlation` finding (weight 55) is the closest
  analog to a HijackThis red flag: a program that both opens an external listener and
  acquires a firewall allowance in the same window.
- `self_integrity_changed` entries are expected after collector redeployments; verify
  timestamps against deployment history rather than treating them as intrusions.
- Unsigned binaries are evidence, not verdicts: MSYS/OpenSSH/PostgreSQL ship unsigned
  on Windows legitimately. Weight changes when unsigned combines with volatile paths,
  system-principal execution, or exfil-shaped traffic.
- On Linux remotes run with sudo (state db writes next to root-owned logs); firewall,
  persistence and signature sections are Windows-specific and report empty there by design.

## Windows Update diagnostic (wu_diag)

`wu_diag.py` runs automatically as the Windows-specific follow-through at the end of
`routine_analysis.py` (after BITS/DoSvc service-attributed traffic categorization) and is
embedded in reports as `windows_update_diag`; it is also standalone (`python wu_diag.py --db ...`).
Interpretation rules:

- The diagnostic is an invariant checker, not a verdict engine: payloads in
  `SoftwareDistribution\Download` must be Authenticode-valid, BITS must only reach Microsoft
  update infrastructure or contracted CDNs, security-category updates must carry resolvable KB
  articles, and Delivery Optimization P2P must be default-off. Deviations carry `ai_hint` fields —
  read them before concluding anything.
- `bits_unrecognized_endpoint` on DoSvc toward ISP-adjacent addresses usually means Delivery
  Optimization internet peering, not abuse; corroborate with `delivery_optimization` state. On
  BITS proper it is the classic abuse shape and deserves ownership verification.
- P2P enforcement is attempted automatically on detect (`DODownloadMode=0`) but requires
  elevation — `action: denied` in the report means the run was unprivileged; apply the emitted
  `reg add` command manually or run elevated.
- Size outliers are only significant when provenance is unverified; signed outliers are
  informational cross-run comparison material stored in `wu-diag-state.sqlite`.
- Linux remotes skip this section by design (`supported: false`).
- Disable with `--no-wu-diag`; skip live KB validation with `--no-online-kb`; disable P2P
  enforcement with `--no-p2p-enforce`.

## Platform supply-chain diagnostics (wu_diag / pkg_diag)

The same conceptual diagnosis basis, instantiated per platform root-of-trust model, runs at the
end of `routine_analysis.py` after traffic categorization and is embedded as `windows_update_diag`:

- **Windows** (`wu_diag.py`): Authenticode is the root of trust — payloads must be signed,
  BITS/DoSvc traffic must stay within Microsoft update infrastructure, KB identifiers must
  resolve to mentioning articles, Delivery Optimization P2P defaults off on detect.
- **Linux** (`pkg_diag.py`): the signed repository metadata chain is the root of trust (deb)
  or per-package signatures (rpm, verified with `rpm -K`). Download-helper traffic (apt methods
  literally named `http`/`https`, dnf/yum) must terminate only at hosts in the configured
  repository set. The repository configuration itself is snapshotted and diffed — silent
  changes re-root all future package trust. `dpkg.log` is the ledger: removal of security
  tooling (weight 50) is a classic anti-forensic shape.
- Interpretation mirrors wu_diag: deviations are evidence with `ai_hint` fields, not verdicts.
  `repo_config_new` entries on first run are baseline establishment. `pkg_traffic_outside_repo_set`
  requires checking mirror redirection chains before treating as interception.
- Note: repo extraction resolves hostnames literally — mirror domains that redirect to CDN edges
  will show as non-aligned until the host set accounts for them; treat initial non-aligned entries
  as calibration material. Run with sudo on remotes for state-db write access.

## Raw socket capture (AF_INET/PF_INET SOCK_RAW)

The collector reads `/proc/net/raw` and `/proc/net/raw6` directly (psutil does not expose
SOCK_RAW) and integrates rows into the standard socket pipeline with `protocol: raw`,
`direction: raw`, `raw_socket: true`, full process enrichment, and category candidates
`raw_socket_usage` (weight 95) / `process_raw_socket` (weight 80) — raw sockets are treated
as inherently potentially harmful because they are the software-layer protocol manipulation
primitive: packet crafting, spoofing, ICMP covert channels, and sniffing all require them,
and they need elevated privileges (CAP_NET_RAW/root) to open. Interpretation rules:

- Legitimate raw-socket users exist: ping/mtr/ntpdate/hping3/dhcpcd-type network tooling and
  the collector's own packet-probe machinery. Verify the binary identity and signer before
  any verdict — the capability is what is flagged, not intent.
- Unknown or unsigned binaries holding raw sockets, especially in volatile paths, are the
  high-priority review shape; the process walker machinery treats these like other
  suspicious classifications.
- Linux-implemented; Windows raw sockets are rare since XP SP2 and have no clean stdlib
  enumeration path — documented gap, not silent absence.

## Raw socket capture — two-layer optimal architecture (implemented)

**Linux** — event-driven primary + reconciliation polling:
- eBPF tracepoint on sys_enter_socket filters AF_INET/AF_INET6 SOCK_RAW in-kernel (type masked
  with 0xf — SOCK_CLOEXEC/SOCK_NONBLOCK flags are ORd into the type field and unmasked comparison
  is a silent evasion hole), emitting raw_socket_create backend events with pid/comm/ip-protocol
  attribution in real time. This captures transient sockets that open/craft/close inside one scan
  interval — invisible to any polling design.
- /proc/net/raw polling remains as the reconciliation layer for pre-existing sockets, now
  change-gated: the expensive /proc/*/fd inode walk only runs when the content hash changes.
- Validated end-to-end on ovh_cloud: test ICMP raw socket captured as backend event within seconds.

**Windows** — capability-chain detection (no supported raw-endpoint enumeration exists on Win10+;
the AFD ioctl path is undocumented and rejected):
- driver-load events already capture npcap.sys/npf.sys installation;
- daily_summary capture_capability section scans process memory maps for wpcap.dll/Packet.dll/
  npcap.dll — the per-process attribution analog, no packet capture duplication;
- residual Winsock SOCK_RAW gap is documented, small, and platform-crippled since XP SP2.

Interpretation: raw_socket_create events are capability evidence, weight-95 categorized. Legitimate
users (ping/mtr/hping/monitoring) exist — verify binary identity before any verdict.

## Windows kernel/driver-level privilege scanning (daily_summary kernel_level section)

Elevates raw-capability detection below user mode across three documented surfaces:

- **kernel driver inventory+diff**: all type=1 SCM services snapshotted daily; NEW kernel drivers
  weighted high (W_DRIVER+W_NOVEL), network-capable ones (npcap/windivert/wfp/ndis/tap/vpn hints)
  weighted higher. First run is baseline — diffs appear from second run.
- **adapter filter bindings**: Get-NetAdapterBinding shows ACTIVE interception — a bound filter is
  live kernel packet interception, not just installed capability. npcap/vpn bindings are typically
  legitimate; verify owner for anything else.
- **token privilege scan** (pure ctypes OpenProcessToken/GetTokenInformation): processes holding
  SeLoadDriver/SeTcb/SeDebug privileges, cross-referenced with network activity. SeLoadDriver is the
  literal kernel-escalation privilege. NOTE: every elevated interactive process (admin terminals,
  mmc, Taskmgr) holds these — the network-active correlation is the significance discriminator,
  not mere possession.
- WinDivert added to capture-module scanning alongside npcap/wpcap dlls.

## sd-kernel-events — native kernel-privileged event producer (Windows)

 (C++/MSVC, source in packaging/sd-kernel-events.cpp, build via
packaging/build-kernel-events.bat) runs as a SYSTEM scheduled task **SentinelDiff Kernel Events**
(boot trigger, restart-on-failure 1min x999). It emits JSONL backend events into the collector
spool: kernel_endpoint_observed (owner-pid TCP/UDP table diffing at 3s cadence — catches
short-lived connections the Python scan misses) and wfp_net_event (kernel filter-layer events,
requires auditpol activation of Filtering Platform subcategories to populate).

OPERATIONAL TRAP — battery power: schtasks-created tasks default to "no start on batteries /
stop on battery". On a laptop on battery the task silently never runs regardless of correct
registration. The deployed XML registration explicitly sets DisallowStartIfOnBatteries=false and
StopIfGoingOnBatteries=false — preserve this if recreating the task. Diagnosis order for
"task exists but nothing runs": battery status FIRST, then quoting, then exe behavior.

PRE-INITIALIZATION DETECTION (startup reconciliation): on startup the utility emits
kernel_driver_baseline events for all network-capable drivers already loaded (SCM enumeration,
pre_existing:true) instead of silently seeding state — closing the blind spot for activity that
predates monitoring. Ingestion categorization: capture-capability names (npcap/npf/windivert/
winpcap) become prestart_capture_driver findings (weight 105); inbox drivers (ndis family etc.)
are informational baseline categories (weight 15) — novelty-gated so restarts are silent.
kernel_endpoint_observed events share the network_connect socket-processing pipeline (same
dedupe, same categorization). DELIBERATE DESIGN REJECTIONS: destroying foreign sockets to force
detectable recreation fails because (a) selective destruction requires the same enumeration that
is impossible on Win10+, making it indiscriminate disruption, (b) Windows has no socket-creation
telemetry so recreation would be invisible anyway, (c) observer-effect violation — the sensor
becomes an attacker. Kernel-memory pool scanning for raw endpoints (Volatility technique) is
offline-forensics-only: live access requires a signed driver, tcpip.sys layout churns per build,
and silent blindness is worse than a documented gap. The correct pre-start detection surface is
persistent capability artifacts (loaded drivers/modules persist exactly as long as the socket
does), not forced recreation.

---

# Detailed technical reference

The sections below are the detailed explanatory framework that was originally
the project README. They describe subsystem internals, configuration keys,
retention contracts, and operational detail. They are reference material,
not operating rules — the operating contract is the sections above this divider.

### Evidence architecture

SentinelDiff deliberately separates five evidence layers:

1. **Portable socket/process polling**
   - Uses `psutil` on Windows and Linux.
   - Attributes sockets to PID, process name, executable path, command line, user, parent, creation time, and executable SHA-256 where accessible.
   - Adds best-effort execution context: Linux UID/GID/group membership or Windows user/token elevation, service-sandbox role, and Windows foreground/background window state. Window titles are deliberately not collected.
   - Enriches endpoints with IP version/scope and PTR lookup where available.

2. **Behavioral categories**
   - `process_network_identity`: executable name/path/hash first seen using the network;
   - `process_remote_ip_port`: first-seen outbound process-to-destination pair — the highest-value portable indicator for one-off Trojan-like queries;
   - `inbound_process_peer_ip_port` / `inbound_peer_ip_port`: first-seen client/peer behavior toward a local service, kept distinct from outbound detection;
   - `unattributed_remote_ip_port`: remote activity where process attribution is unavailable or the process exited;
   - `remote_ip_port`: first-seen destination endpoint independent of process;
   - `process_listener_endpoint`, `listener_endpoint`, `process_listener_port`: listener granularity;
   - `process_transport_direction`: first observed outbound protocol use by an executable;
   - `process_udp_bind_port`, `udp_bind_port`, `process_udp_profile`: UDP behavior with ephemeral-port noise suppression;
   - `kernel_module`: first-seen or removed Linux kernel module;
   - `process_image_identity`: process execution images learned from elevated backends;
   - `driver_image`: driver load events learned from elevated backends.

3. **Elevated backend events**
   - **Windows:** Microsoft-signed Sysmon is the preferred kernel-backed telemetry source. SentinelDiff consumes Event IDs 1 (process create), 3 (network connect), and 6 (driver load) through a small spool bridge.
   - **Linux:** bpftrace/eBPF syscall tracepoints are the preferred low-latency source. The supplied producer traces IPv4 `connect` and UDP-oriented `sendto` syscalls.
   - Backend events are written as JSONL spool files under `spool/` and ingested into SQLite. The spool boundary is intentionally backend-neutral so auditd, ETW, eBPF, or a future signed driver can use the same schema.

4. **Bounded packet-structure evidence**
   - Linux runs a short-retention AF_PACKET ring for public-novelty endpoints and selects one already-captured matching packet when a category first occurs.
   - The selected packet is decoded into Ethernet/IP/TCP/UDP header fields, TCP options, bounded payload metadata/hex/ASCII, TLS record/ClientHello details such as SNI where present, and QUIC-like UDP header indicators.
   - Linux can fall back to a one-packet on-demand AF_PACKET probe. Windows uses the built-in `pktmon` driver only as an explicit opt-in/manual capture path because it is machine-wide and cannot provide the same passive in-process ring.

5. **Independent cross-checks**
   - Linux kernel-module enumeration and optional `/opt/anomaly-detection/bin/kernel-audit` integration;
   - Linux `ss`/netlink socket row counts;
   - Windows `netstat -ano` socket row counts;
   - SentinelDiff executable/script/config/response-component integrity checks using SHA-256 plus byte length and last-update metadata consistency;
   - routine running-process integrity validation using package-manager digests on Linux or Authenticode on Windows, plus safe memory-map anomaly evidence.

### Running-process integrity validation

`process_integrity.py` performs a passive scan every `process_integrity.interval_seconds` (default 900 seconds), bounded by `process_integrity.max_processes` (default 512).

Linux uses distribution package provenance where available. RPM systems use `rpm -qf --dump` to obtain the owning package, expected size, and exact packaged file digest, normally SHA-256; the canonical executable digest is compared with that record. `rpm -Vf` output is filtered to the exact executable so unrelated configuration-file drift does not create false executable alerts. dpkg systems use `dpkg -S` plus available `/var/lib/dpkg/info/*.md5sums`, explicitly treated as weaker legacy MD5 evidence. Unowned executables are counted but are not automatically malicious.

Windows has no equivalent authoritative package checksum inventory for arbitrary executables, so package equivalence is deliberately skipped. Authenticode status and signer subject/issuer/thumbprint are validated instead. Unsigned software is counted as provenance context, not reported as malformed by itself; invalid signature states remain malformed evidence.

Memory validation is limited to safe userland-visible artifacts. Linux `/proc/<pid>/exe` and `/proc/<pid>/maps` can identify deleted executables, executable memfd mappings, executable mappings in volatile/user-writable locations, and repeated anonymous executable mappings. SentinelDiff does not read raw kernel memory or arbitrary process-memory contents by default; that boundary belongs to controlled offline memory acquisition and tools such as Volatility or drgn.

Events are `process_integrity_scan`, `process_integrity_malformed`, and `process_integrity_error`. Finding fingerprints exclude PID, so warning recurrences are summarized rather than repeated every interval. A manual scan can be forced with:

```bash
python sentineldiff.py --root /path/to/sentineldiff --process-integrity-scan
```

Configuration keys include `enabled`, `interval_seconds`, `max_processes`, `scan_all_processes`, `linux_package_validation_enabled`, `windows_signature_validation_enabled`, `memory_map_validation_enabled`, `memory_map_jit_process_patterns`, `raw_memory_scan_enabled` (reserved/off), and `max_findings_per_scan`. Known JIT runtimes in `memory_map_jit_process_patterns` have repeated anonymous executable-map noise suppressed within a scan, while deleted, memfd, and volatile executable evidence remains active.

Custom-instance checksum tracking records SHA-256 values for unowned executables and configurable runtime roots/processes such as `/opt`, `/usr/local`, `pm2`, `node`, `bun`, and `deno`. A changed checksum for the same process/path identity creates manual-review evidence; it does not imply malware by itself because rebuilds and deployments intentionally change hashes. Linux package-manager priority is configurable (`rpm`/`dnf`/`dpkg`/`apt`; apt currently uses dpkg metadata and dnf/yum use the RPM database). Windows Chocolatey layout metadata can be collected, but Chocolatey does not reliably provide installed executable digests, so custom checksum tracking is the integrity mechanism there.

Kernel-module snapshots include additions, removals, and metadata changes such as size, dependencies, state, srcversion, and version. Routine analysis summarizes `kernel_module_*` events for manual validation. Reverse DNS lookups are bounded and parallelized using the `reverse_dns` configuration.

These layers are tamper-evident, not rootkit-proof. A compromised kernel can lie to any same-host consumer. The correct defensive strategy is independent telemetry, integrity evidence, timing correlation, and offline memory comparison — not a claim of invulnerability.

### Linux Dovecot mail-delivery reconciliation

On Linux, when `dovecot.service` is active, the collector maintenance worker can run an optional Dovecot/Postfix/SpamAssassin reconciliation monitor. On first use it creates `dovecot-monitor.json` in the SentinelDiff root. The generated configuration is derived from `doveconf -n`, passwd/virtual Maildir locations, Postfix `mydestination`/`virtual_alias_maps`, recent journal recipients, and detected SpamAssassin service state. Review that file before treating coverage as complete; aliases or nonstandard SQL/LDAP userdb layouts may require manual entries.

Each account records the canonical `email`, optional `recipient_addresses`, system user, inbox `maildir`/`inbox_path`, and spam/Junk mailbox and path. The monitor reads bounded recent journal entries for Dovecot, Postfix, OpenDKIM, and SpamAssassin. It correlates Postfix queue IDs, OpenDKIM validation results, SpamAssassin `spamd` processing/result lines by Message-ID, SpamAssassin pipe handoffs and reinjected queue IDs, Dovecot LMTP `stored mail into mailbox` records, and Postfix LMTP `Saved` confirmations. Message-ID is the primary reinjection key; when the original message has no Message-ID and reinjection generates one, a conservative unique sender/time pickup fallback links the queues rather than reporting a false missing-file warning. A handoff to SpamAssassin creates a pending delivery expectation even if reinjection or final LMTP evidence never appears, so a pipeline failure can be detected rather than silently absent.

Maildir validation is deliberately header-only. A visible candidate in `new` or `cur` must normally have the same `Message-ID` as the journal record and a parseable `Date` header within `date_header_tolerance_seconds` (default +/-300 seconds) of the journal delivery time. File mtime proximity, the LMTP PID embedded in the Maildir filename, `Delivered-To`, and size plausibility are supporting evidence. Files found only in `tmp` are treated as incomplete recording evidence. The monitor never needs the message body or subject for validation.

Spam filtering is cross-checked as well. Auto-discovery records the Dovecot special-use Junk mailbox where available and validates `fileinto action: stored mail into mailbox 'Junk'` deliveries under the corresponding Maildir folder such as `.Junk`. If SpamAssassin classifies a message as spam but Dovecot records it outside the configured spam mailbox, `dovecot_spam_folder_mismatch` is emitted.

Warning events include `dovecot_message_file_missing`, `dovecot_message_file_tmp_only`, `dovecot_message_date_mismatch`, `dovecot_spam_folder_mismatch`, and `dovecot_message_validation_timeout`. Successful validations are debug events unless `log_successful_matches` is enabled. A missing file means journal evidence says the message should have been delivered, but no visible `new`/`cur` file with matching Message-ID and plausible Date header was found; this is exactly the class of failure that can make inbound mail invisible to IMAP/POP clients. File presence does not prove Dovecot index health or end-to-end client visibility, and sender-controlled/forged Date headers can cause date-mismatch warnings even when the correct file exists.

Manual diagnostics:

```bash
python3 /opt/anomaly-detection/sentineldiff/sentineldiff.py \n  --root /opt/anomaly-detection/sentineldiff --dovecot-monitor-scan
python3 /opt/anomaly-detection/sentineldiff/sentineldiff.py \n  --root /opt/anomaly-detection/sentineldiff --dovecot-monitor-setup
```

The monitor is Linux-only and runs only while Dovecot is active. Its state is `baseline/dovecot-monitor-state.json`; operational settings are in `dovecot-monitor.json`, not the main network-integrity baseline.

### Backend spool schema

Files under `spool/*.jsonl` contain one JSON object per line. Important forms:

```json
{
  "source": "windows-sysmon",
  "event_type": "network_connect",
  "ts": "UTC ISO timestamp",
  "backend_event_id": "stable backend id",
  "pid": 1234,
  "process": {
    "pid": 1234,
    "name": "example.exe",
    "exe": "C:/path/example.exe",
    "exe_sha256": "64 lowercase hex chars",
    "username": "user",
    "parent": {"pid": 1000, "exe": "parent.exe"}
  },
  "socket": {
    "protocol": "tcp",
    "source_ip": "10.0.0.2",
    "source_port": 51000,
    "destination_ip": "203.0.113.10",
    "destination_port": 443,
    "destination_hostname": "optional"
  }
}
```

Other supported event types:

- `process_create` with a `process` object;
- `driver_load` with a `driver` object;
- `heartbeat` for backend liveness.

The ingestion layer stores backend rows even when they represent recurrent behavior. If the behavior is already categorized, the backend row receives the matching category id without creating a duplicate alert.

### Adaptive polling and verbosity

Polling is novelty-driven and backend-aware:

- **elevated**: warning/critical novelty recently observed — fast polling and exact socket-context logging;
- **watch**: notice-level novelty recently observed — fast polling and temporary exact-context logging;
- **normal**: no recent novelty — moderate polling;
- **quiet**: no novelty for a configured quiet period — slower polling, especially when a healthy backend carries short-lived connection capture.

Default configuration:

```json
{
  "interval_seconds": 2.0,
  "deep_interval_seconds": 300,
  "log_closed": false,
  "log_exact_socket_new": false,
  "novelty_threshold": 35,
  "ephemeral_port_start": 32768,
  "track_ephemeral_udp": false,
  "adaptive_polling": true,
  "base_interval_backend_seconds": 3.0,
  "base_interval_no_backend_seconds": 1.5,
  "quiet_interval_backend_seconds": 6.0,
  "quiet_interval_no_backend_seconds": 3.0,
  "watch_window_seconds": 60,
  "elevated_window_seconds": 180,
  "elevated_interval_seconds": 0.75,
  "quiet_after_seconds": 300,
  "backend_stale_seconds": 45,
  "backend_learning_seconds": 300,
  "backend_event_dedupe_seconds": 60,
  "track_loopback": false
}
```

Rationale:

- With a healthy kernel-backed backend, polling does not need to be maximal because short-lived connections are captured close to the syscall/kernel event.
- Without a backend, polling remains more aggressive because polling is the only network telemetry source.
- After novelty, exact socket context is temporarily valuable for forensic reconstruction, so verbosity increases automatically.
- Exact socket context is otherwise suppressed to avoid browser/ephemeral noise.
- Loopback client connections are suppressed by default because host-internal IPC otherwise dominates Sysmon/eBPF volume; loopback listeners remain categorized. Set `track_loopback` true if local IPC behavior is in scope.
- Repeated backend network evidence for the same process/destination is deduplicated in SQLite for `backend_event_dedupe_seconds`; first occurrences are always preserved.

Polling can still miss sub-interval connections when no elevated backend is present. Guaranteed one-off capture requires kernel/event-tracing telemetry.

### Packet-structure novelty evidence

`packet_probe.py` and the Linux in-service packet ring exist because a polling/backend event can describe *that* a new process/destination occurred but not the wire shape of the first packet. On Linux, SentinelDiff keeps a bounded in-memory AF_PACKET ring (default: 2048 packets, 60 seconds, public-scope endpoints only) and, when a qualifying category first occurs, selects one matching packet already captured before the event was processed. Preference is given to TLS/QUIC or payload-bearing packets over a bare SYN so the single retained packet is maximally diagnostic.

Logged packet detail is intentionally bounded:

- Ethernet/IP version, addresses, TTL/hop limit, protocol, fragmentation fields;
- TCP ports, sequence/acknowledgement numbers, flags, window, checksum, data offset, and parsed options such as MSS/SACK/timestamps/window scale;
- UDP ports/length/checksum;
- payload length, SHA-256, truncated hex/ASCII sample (default maximum 256 bytes);
- TLS record/handshake type and ClientHello extension/SNI evidence where parseable;
- QUIC-like long/short header indicators for UDP where parseable.

Events are written as `packet_structure_probe` in SQLite/JSONL and correlated back to the process/category in `routine_analysis.py`. The raw event ID is retained for deeper SQL drill-down. This is not full packet capture: only one selected packet per qualifying novelty is logged, payload is truncated, and the ring expires quickly. Treat even these bounded samples as sensitive forensic evidence.

Linux fallback mode can launch `packet_probe.py` for one subsequent packet if the ring did not contain a match. The original packet cannot be reconstructed retroactively in that fallback. Windows does not have an equivalent portable userland ring; `packet_probe.py` therefore exposes an explicit opt-in `pktmon` path. Automated pktmon use is disabled by default (`packet_probe.windows_pktmon_enabled=false`) because pktmon is a machine-wide driver/interface and filter state must not be altered casually. When enabled, it refuses to run if pre-existing pktmon filters are present and returns decoded verbose/hex excerpts rather than pretending to be a passive ring.

Relevant configuration:

```json
"packet_probe": {
  "enabled": true,
  "linux_enabled": true,
  "windows_pktmon_enabled": false,
  "timeout_seconds": 8.0,
  "max_payload_bytes": 256,
  "max_concurrent": 2,
  "scopes": ["public"],
  "ring_enabled": true,
  "ring_max_packets": 2048,
  "ring_retention_seconds": 60,
  "trigger_kinds": ["process_network_identity", "process_remote_ip_port", "unattributed_remote_ip_port"],
  "directions": ["outbound"]
}
```

The default trigger set deliberately excludes generic inbound peer novelty. Public Internet scanners otherwise create high-volume, low-value packet evidence on servers. Include `inbound_process_peer_ip_port` or the `inbound` direction only when investigating a specific service exposure.
```

### Outputs

#### JSONL forensic export

```text
logs/events-YYYYMMDD.jsonl
logs/events-YYYYMMDD-<rotation-ts>.jsonl.gz
logs/sentineldiff.log
logs/sentineldiff-<rotation-ts>.log.gz
logs/sqlite-slow-queries.jsonl
logs/sqlite-slow-queries-<rotation-ts>.jsonl.gz
```

`log_rotation` compresses rotated event logs with gzip. Date-based event files rotate after UTC day rollover; active collector-owned logs also rotate when they exceed `log_rotation.max_file_bytes` (default 8 MiB). Rotation renames the active file first so subsequent writes create a fresh file, compresses the rotated copy, and expires matching compressed archives after `log_rotation.retention_days` (default 30). Backend producers now write UTC date-sharded spool files such as `spool/windows-sysmon-YYYYMMDD.jsonl` or `spool/linux-ebpf-YYYYMMDD.jsonl`. Once a shard or legacy spool file is fully consumed and inactive, the maintenance worker compresses it to `*.jsonl.gz`; unread tails are never archived or deleted. Compressed spool archives expire after `spool_retention.archive_retention_days` (default 7). A forced pass can be run with `python sentineldiff.py --root <root> --maintain-spool`; ordinary collector-log rotation remains available with `--rotate-logs`.

Collector and routine-analysis SQLite statements exceeding `sqlite_slow_queries.threshold_ms` (default 250 ms) are written to `sqlite-slow-queries.jsonl` beside the database. Entries include duration, operation, thread, rowcount where available, normalized SQL, a stable SQL fingerprint, and a suppression count; bind parameters and quoted literal values are not recorded. Repeated slow instances of the same statement are suppressed for `sqlite_slow_queries.suppress_seconds` (default 60) so diagnostics do not amplify a hot-path regression. Routine analysis accepts `--slow-sqlite-ms` and `--no-slow-sqlite-log` for run-specific control. The file participates in the ordinary size-based compressed log rotation.

#### SQLite system of record

```text
logs/sentineldiff.sqlite
```

Tables:

- `events`: categorical events and diagnostic events, with full JSON, category id/kind, score, severity, timestamp;
- `categories`: first-seen behavioral categories, descriptor JSON, first/last seen, sightings, trusted flag;
- `sockets`: exact socket instances currently or previously observed;
- `traffic_stats`: per-flow separated upload/download payload-byte counters (`bytes_up`, `bytes_down`), measurement provenance, samples, first/last-seen timestamps, and full JSON;
- `traffic_daily`: categorical daily rollups by UTC day, process identity, protocol, remote endpoint/port, direction, and measurement source;
- `traffic_rollup_state`: per-flow rollup checkpoints used to avoid double-counting cumulative counters if a flow is observed again after detail truncation;
- `backend_events`: elevated/backend evidence, including source, type, PID, process, remote endpoint, category correlation, and original JSON;
- `event_retention_daily`: compact pre-prune rollups of low-severity event rows, preserving counts, category/kind, first/last timestamps and row IDs, and bounded object-key samples;
- `backend_event_retention_daily`: compact pre-prune rollups of backend process/network telemetry by day, source, type, process/hash, endpoint, protocol, direction, and category;
- `socket_retention_daily`: compact pre-prune rollups of inactive exact sockets by day, process/hash, endpoint, protocol, status, and direction.

`traffic_stats` is indexed for investigation by remote endpoint/protocol/direction, process hash/name, PID, and last-seen time. Windows uses elevated IPHLPAPI per-TCP-connection EStats, enabled from a fast TCP scan, polling, and Sysmon-backend connect ingestion. Linux uses bpftrace syscall-result accounting from the eBPF bridge for covered `read`/`write`/`sendto`/`sendmsg`/`recvfrom`/`recvmsg` paths. Both are payload-byte measurements, not packet/header totals. They are cumulative since collection was enabled or the backend started, are not strict analysis-window totals, and uncovered kernel/zero-copy paths are never inferred as zero. Very short-lived Windows connections can still be missed if they finish before the backend/polling path enables EStats; absence of a row must be treated as unmeasured, not as zero transfer.

Short-lived process attribution is repaired rather than being left permanently as `unknown`. Backend process-create/network metadata is retained in a bounded per-PID cache, live PID cache entries are checked against process start time to reduce PID-reuse mistakes, and measured rows are backfilled using the strongest available evidence: first an exact backend network PID/endpoint/local-flow match, then a lower-confidence process-create time correlation when the process started within `short_lived_attribution.process_create_max_age_seconds` and the PID was not visibly reused during the flow. Rows record `process.attribution.source` and `confidence`. Weak duplicate rows for the same measured flow are merged by maximum byte counters rather than summed, because duplicates represent the same connection measurement; canonical flow keys and rollup checkpoints are migrated. Run a manual repair pass with `python sentineldiff.py --root <root> --backfill-traffic-attribution`. The feature is controlled by the `short_lived_attribution` configuration block.

Collector write coalescing reduces SQLite churn without changing the meaning of the cumulative counters. Because platform byte counters are cumulative, intermediate identical or fast-changing samples can be skipped safely: changed flows are persisted at most about every `performance.traffic_write_min_interval_seconds` (default 10 seconds), unchanged flows at least every `performance.traffic_unchanged_write_interval_seconds` (default 5 minutes), first observations are written immediately, and final closed-flow reads bypass coalescing. As a result `last_seen` and `sample_count` are persistence cadence approximations, not per-poll liveness proof. The heartbeat JSON exposes `traffic_write_stats.writes` and `traffic_write_stats.coalesced` for validation.

High-volume SQLite evidence work is also batched/offloaded: low-severity JSONL events are still written synchronously for forensic ordering, but their SQLite copies are inserted by a bounded background batch writer; backend-event spool rows are read in bounded chunks and inserted in bounded batched transactions; category sighting touches are coalesced; and log rotation, traffic rollups, attribution backfill, storage pruning, spool compression, process-integrity scans, and kernel/socket deep checks run in a serialized maintenance worker instead of the socket-polling heartbeat path. Warning/critical events remain synchronous SQLite writes. The full socket-state snapshot is kept in memory while the collector runs and is written when socket membership changes or at `performance.state_snapshot_interval_seconds`; a small `baseline/collector-heartbeat.json` file is the fresh liveness signal used by the tray.

`sha256_file` and the process-integrity digest path use read-only memory mapping for files of at least 1 MiB where supported, reducing repeated read syscalls during executable/package hashing. Process-integrity scans also cache digests and Windows Authenticode results by path/device/inode/size/mtime to avoid rehashing unchanged executables every scan; this is a performance optimization for userland tamper evidence, not a substitute for a fresh hash during high-assurance forensic acquisition. Memory mapping is deliberately not used for live append-only logs or spool files because their contents are unstable and those files are already read incrementally through offsets.

Storage retention is conservative and auditable. `storage_retention` prunes only bounded batches of low-value rows: trace/debug SQLite events after `low_severity_event_hours` (default 24), backend process-create rows after `backend_process_create_hours` (default 48), backend network-connect rows after `backend_network_connect_hours` (default 72), inactive exact-socket rows after `inactive_socket_days` (default 7), and inactive traffic detail rows older than `low_traffic_inactive_days` only when total measured bytes are below `low_traffic_lru_bytes` (default 64 KiB). Warning/critical/novelty events and driver-load backend rows are preserved. Before eligible event, backend, and socket rows are deleted, `storage_retention.aggregate_before_prune` (default true) writes compact daily aggregates preserving counts, process/endpoint/category dimensions, first/last timestamps and row IDs, and bounded non-secret samples; those aggregates are retained for `aggregate_retention_days` (default 90). Traffic detail is rolled into `traffic_daily` before traffic pruning. Normal passes use time-ordered index scans and bounded `DELETE` rowcounts directly rather than repeating unbounded pre-delete `count(*)` scans; each table's batch is committed in smaller `storage_retention.delete_chunk_rows` chunks (default 500) so retention does not hold the collector write lock through one large transaction. Exact candidate counts are calculated only in dry-run mode. Each pass emits a `storage_retention_prune` audit event with per-table deletion and aggregation counts. Set `storage_retention.dry_run` true to report counts without deletion, or run `python sentineldiff.py --root <root> --storage-prune` manually. Raw JSONL evidence may still exist in rotated logs or compressed spool archives subject to their shorter retention policies. In low-disk mode repetitive `socket_instance_context` rows are not duplicated into SQLite at all: their full verbose evidence remains in compressed event archives, while durable compact structure is preserved through exact socket rows, traffic rollups, backend telemetry aggregates, and the pre-prune socket aggregate rather than a second repetitive trace index.

After `traffic_stats.detail_retention_hours` (default 24), inactive measured detail rows are aggregated into `traffic_daily` and removed from the detail table. Rollups retain separated `bytes_up`/`bytes_down`, flow/sample/detail counts, endpoint scope, service category, process category, measurement source, first/last-seen timestamps, and bounded source-flow metadata. `traffic_daily` is indexed by day, remote endpoint/protocol/direction, process identity, remote/process combination, and service/scope/day. Rollup rows are retained for `traffic_stats.daily_retention_days` (default 30). Because source counters are cumulative platform measurements, daily totals are attributed to the UTC `last_seen` day and are historical behavioral context, not exact per-day wire usage. A forced maintenance pass can be run with `python sentineldiff.py --root <root> --traffic-rollup`.

#### Optional PostgreSQL fleet mirror

PostgreSQL mirroring is disabled by default. SQLite remains the authoritative low-latency collector store and local routine-analysis database; PostgreSQL is an optional central mirror for fleet analysis, not a replacement for privileged on-device collection or routine analysis. The implemented backend selection is explicit:

```json
"database": {
  "collector_backend": "sqlite",
  "fleet_mirror_backend": "postgresql"
}
```

When `postgresql_mirrors.enabled` is true, SQLite capture triggers append row images for inserts, updates, and deletes to `mirror_outbox`. One worker per configured target applies batches in parallel, so the `targets` array is not limited to one PostgreSQL server. A target may use a different host, database, port, or ingest role. On first enablement an idempotent snapshot/backfill of existing mirrored rows is enqueued synchronously during collector startup, before collector writer threads and ongoing CDC rows. Cleanup removes an outbox row only after every configured target has acknowledged it, so an offline target does not cause another target's backlog to be discarded.

Mirrored purpose tables are `events`, `categories`, `sockets`, `backend_events`, `traffic_stats`, `traffic_daily`, and the three retention aggregate tables. PostgreSQL rows contain a `computer_id` UUID in addition to the SQLite columns, allowing fleet queries to distinguish identically numbered host-local row IDs. Low-disk pruning deletes are mirrored as deletes; aggregate rows therefore remain the long-lived compact representation in both stores.

Computer identity and target credentials are generated on first launch and stored in `baseline/computer-identity.json`:

- `computer_id` is stable for the installation;
- each target receives an independent pseudo-API key;
- the file is chmod 600 where supported and must not be committed or exposed;
- deleting the file creates a new fleet identity, so preserve it across upgrades.

The PostgreSQL schema is named `sentineldiff`. Its write path is PL/pgSQL:

- `sentineldiff.enroll_computer(uuid,text,text)` is owner/bootstrap-only;
- `sentineldiff.apply_mirror_batch(uuid,text,jsonb)` is the only write function granted to the ingest role;
- keys are compared as SHA-256 digests inside the SECURITY DEFINER function;
- the ingest role has schema usage and execute permission, but no direct table SELECT/INSERT/UPDATE/DELETE grants;
- PostgreSQL `PUBLIC` execute permission is explicitly revoked from both functions;
- an optional analyst role can be granted read-only access to mirror tables and `sentineldiff.computer_fleet`, but not `sentineldiff.computers` key material.

The bootstrap connection must therefore be an owner/superuser-equivalent provisioning account. Runtime connections should use the least-privilege ingest account. When SentinelDiff creates a new dedicated database it removes public CONNECT and grants CONNECT only to the configured ingest/analyst roles; pre-existing shared databases are not re-scoped because other applications may depend on their grants. Use TLS (`sslmode=require` or stronger) for remote databases. Passwords can be supplied indirectly as `env:VARIABLE_NAME` in `password`, `setup_password`, and `analyst_password` fields so deployment copies of `config.json` do not need to contain reusable secrets. Linux systemd units read optional secrets from `/opt/anomaly-detection/sentineldiff/postgres-mirror.env` (mode 600); Windows service secrets should be machine/service environment variables rather than user-only variables.

Example target (`target_id` is optional but keeps checkpoints stable if display names change):

```json
{
  "name": "central-eu",
  "target_id": "central-eu-prod",
  "enabled": true,
  "host": "pg-central.example.internal",
  "port": 5432,
  "dbname": "sentineldiff_fleet",
  "user": "sentineldiff_ingest",
  "password": "env:SENTINELDIFF_PG_INGEST_PASSWORD",
  "setup_user": "sentineldiff_bootstrap",
  "setup_password": "env:SENTINELDIFF_PG_SETUP_PASSWORD",
  "analyst_user": "sentineldiff_analyst",
  "analyst_password": "env:SENTINELDIFF_PG_ANALYST_PASSWORD",
  "sslmode": "require"
}
```

Tuning keys include `batch_rows`, `idle_sleep_seconds`, `error_sleep_seconds`, `outbox_cleanup_seconds`, `backfill_existing`, and `backfill_batch_rows`. The Python client dependency is optional because mirroring is disabled by default. For non-Windows script deployments install it with:

```bash
python3 -m pip install -r requirements-optional.txt
```

The frozen Windows executable bundles the dependency. Mirror operational events are written to `logs/postgres-mirror.jsonl`; target checkpoints and errors are exposed in collector status/heartbeat without exposing passwords or API keys. Individually malformed batch rows are quarantined centrally in `sentineldiff.mirror_errors` rather than indefinitely blocking later rows.

After workers report caught up, exact table parity for the local computer can be validated against a target using row-count and order-independent content digests:

```bash
python postgres_mirror.py --root /path/to/sentineldiff --validate
python postgres_mirror.py --root /path/to/sentineldiff --target central-eu --validate
```

The validation command uses the configured target credentials, compares all nine mirrored tables for the local `computer_id`, and exits non-zero if row counts or canonical row content differ. It requires read access, so use a bootstrap/analyst-capable target configuration rather than the least-privilege ingest-only account when validating from a separate host.

Fleet queries should normally filter or group by `computer_id`, for example:

```sql
SELECT c.hostname,e.computer_id,e.ts,e.event,e.severity,e.primary_category
FROM sentineldiff.events e
JOIN sentineldiff.computer_fleet c USING(computer_id)
WHERE e.ts > now() - interval '24 hours'
ORDER BY e.ts DESC
LIMIT 200;
```

Routine-analysis JSON/Markdown reports include the non-secret `computer_id` when a mirror identity exists, making local review output easy to correlate with fleet rows. API keys are never copied into reports. Local detailed investigation still requires access to the originating device: SQLite row IDs are host-local, rotated compressed JSONL/spool archives remain on the device, and packet or process evidence is intentionally not fully centralized beyond the mirrored table rows.

Useful direct queries:

```sql
-- Newest categorical events
SELECT ts,event,severity,novelty_score,primary_kind,primary_category,object_key
FROM events WHERE event LIKE 'novel%' ORDER BY id DESC LIMIT 50;

-- First-seen untrusted categories
SELECT kind,first_seen,last_seen,sightings,descriptor
FROM categories WHERE trusted=0 ORDER BY first_seen DESC;

-- Most significant new process network identities
SELECT json_extract(json,'$.socket.process.exe') AS exe,
       json_extract(json,'$.socket.process.exe_sha256') AS sha256,
       ts,severity
FROM events WHERE event='novel_network_process' ORDER BY id DESC;

-- Public destinations first contacted by a process
SELECT json_extract(json,'$.socket.process.name') AS process,
       json_extract(json,'$.socket.remote') AS remote,
       ts
FROM events WHERE primary_kind='process_remote_ip_port' ORDER BY id DESC;

-- Kernel/backend evidence correlated to a category
SELECT ts,source,event_type,pid,process_name,remote,category_key
FROM backend_events ORDER BY id DESC LIMIT 100;

-- Backend event-volume by source/type
SELECT source,event_type,count(*) AS count
FROM backend_events GROUP BY source,event_type;

-- Per-flow upload/download byte evidence for one process/destination
SELECT process_name,remote_host,remote_port,protocol,direction,
       bytes_up,bytes_down,bytes_up+bytes_down AS total_bytes,
       measurement_source,measurement_scope,first_seen,last_seen,sample_count
FROM traffic_stats
WHERE process_name=? AND remote_host=? AND remote_port=?
ORDER BY last_seen DESC;

-- Largest measured download flows still present in detail retention
SELECT process_name,remote_host,remote_port,bytes_up,bytes_down,
       bytes_up+bytes_down AS total_bytes,measurement_source
FROM traffic_stats ORDER BY bytes_down DESC LIMIT 25;

-- Daily categorical traffic history for one process/destination
SELECT day,process_name,remote_host,remote_port,protocol,direction,
       bytes_up,bytes_down,total_bytes,flow_count,service_category,
       process_category,detail_rows_truncated
FROM traffic_daily
WHERE process_name=? AND remote_host=? AND remote_port=?
ORDER BY day DESC;

-- Largest retained daily upload-heavy categories
SELECT day,process_name,remote_host,remote_port,bytes_up,bytes_down,
       total_bytes,service_category,process_category
FROM traffic_daily ORDER BY bytes_up DESC LIMIT 25;
```

Backend heartbeats are deliberately not inserted as high-volume SQLite rows. Current liveness is maintained in `baseline/backend-health.json` and reflected in adaptive polling state.

### SQLite investigation script

`investigate.py` traces an event backward and sideways through categories, exact sockets, backend evidence, and time-correlated events.

Examples:

```bash
# Investigate the latest warning/critical event
python investigate.py --db logs/sentineldiff.sqlite --auto

# Investigate a specific event id
python investigate.py --db logs/sentineldiff.sqlite --event 123 --window-minutes 15

# Investigate by destination or executable hash
python investigate.py --db logs/sentineldiff.sqlite --remote 203.0.113.10
python investigate.py --db logs/sentineldiff.sqlite --exe-hash <sha256>

# Machine-readable output for AI forensics
python investigate.py --db logs/sentineldiff.sqlite --event 123 --json
```

The report includes:

- target event and category identity;
- process executable/hash/parent lineage;
- backend corroboration for the same PID/process/destination;
- first/last-seen category history;
- repeated exact socket instances and top destinations;
- same-process events;
- nearby warning/notice/trace timeline;
- explicit interpretation hints, separated from raw evidence.

The script does not claim a root cause solely from one event. It reconstructs the evidence chain needed to identify launch provenance, destination novelty, recurrence, and backend corroboration.

### Process walking and HijackThis-style cleaning review

`process_walker.py` performs a targeted, read-only root-cause walk for a process, event, or actionable finding:

```bash
python process_walker.py scan --db logs/sentineldiff.sqlite --event 123
python process_walker.py scan --exe /path/to/program.exe --process-name program.exe
python process_walker.py scan --from-actionable logs/analysis/latest-actionables.json --index 0
```

The scan combines:

- live process and parent-chain metadata where available;
- executable hash and PE/ELF section/segment mapping;
- embedded URLs, IP addresses, domains, registry keys, paths, and command fragments with file offsets and best-effort virtual addresses;
- best-effort objdump snippets around executable reference addresses when an objdump-compatible tool exists;
- startup-trigger discovery and root-cause hypotheses;
- a manually selectable persistence-cleaning plan.

Windows startup/persistence surfaces include Run/RunOnce/RunOnceEx registry values, Winlogon shell/userinit, AppInit DLLs, Image File Execution Options debuggers, services, scheduled tasks, startup folders, WMI event consumers, and Active Setup stubs. Linux surfaces include systemd units/timers/paths/sockets, init.d, cron, rc.local, XDG autostart, shell startup files, and `ld.so.preload`.

Cleaning is intentionally HijackThis-like: no entries are selected automatically, and the default is a dry-run. Example:

```bash
python process_walker.py clean --report logs/analysis/latest-process-walk.json --entry-id <entry-id>
```

Only after reviewing the operation and rollback material should a human apply an explicitly selected entry:

```bash
python process_walker.py clean --report logs/analysis/latest-process-walk.json --entry-id <entry-id> --apply --confirm-policy
```

`--stop-process` is a separate explicit option and is never implied. Shared cron/shell startup files are marked for manual-edit review rather than automatic rewriting. Static extraction/disassembly is evidence for root-cause analysis, not a malware verdict; full decompilation requires external decompiler tooling and the scanner never executes the suspect binary.

For Windows hosts without objdump, install the optional lightweight disassembly module with `python -m pip install --user capstone==5.0.6`; Linux distributions normally provide `objdump` through binutils. The scanner remains functional without either.

### Windows deployment

Build the portable executables:

```powershell
pyinstaller --noconfirm --clean --onefile --name sentineldiff --hidden-import psutil --collect-submodules psutil sentineldiff.py
pyinstaller --noconfirm --clean --onefile --name sentineldiff-sysmon-bridge windows_sysmon_bridge.py
```

Elevated installation:

```powershell
packaging\install-windows-service.ps1 -WithSysmonBackend -InstallTray
```

This installs:

- `C:\ProgramData\SentinelDiff\sentineldiff.exe` as the SYSTEM `SentinelDiff` startup task;
- Sysmon64 with `packaging/sysmon-sentinel.xml`;
- `sentineldiff-sysmon-bridge.exe` as the SYSTEM `SentinelDiffSysmonBridge` startup task.

Manual debugging:

```powershell
C:\ProgramData\SentinelDiff\sentineldiff.exe --root C:\ProgramData\SentinelDiff --once --debug
C:\ProgramData\SentinelDiff\sentineldiff.exe --root C:\ProgramData\SentinelDiff --stats
C:\ProgramData\SentinelDiff\sentineldiff.exe --root C:\ProgramData\SentinelDiff --dump-novel 20
python investigate.py --db C:\ProgramData\SentinelDiff\logs\sentineldiff.sqlite --auto
```

#### Windows user-session tray

The SYSTEM service cannot own a notification-area icon, so Windows uses a separate unprivileged user-session helper:

```text
packaging\sentineldiff-tray.ps1
packaging\install-windows-tray.ps1
packaging\sentineldiff-control.ps1
```

`-InstallTray` creates a per-current-user Startup shortcut. It can also be installed or repaired later without changing the service:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\SentinelDiff\packaging\install-windows-tray.ps1 -Root C:\ProgramData\SentinelDiff -Start
```

The tray draws its own small radar-style status icon rather than using a stock Windows icon:

- green: collector process and lightweight heartbeat are active;
- yellow: collection is active but a supporting input is degraded, such as a stale Sysmon backend heartbeat;
- red: collection is paused, stopped, or stalled.

It emits state-transition notifications when monitoring becomes active, degraded, paused, stopped, or stalled. The menu includes opening the log/report folders, viewing the newest JSONL events, viewing the service wrapper log, viewing the latest analysis report, running routine analysis, opening the installation folder, copying the status summary, pausing tray notifications, and exiting the tray.

Collector pause/stop/start are intentionally separated from the unprivileged tray. Menu entries launch `sentineldiff-control.ps1` through UAC. `pause`/`resume` writes `baseline\collector-control.json`; the SYSTEM collector observes it within one polling/control cycle and logs `collector_paused` or `collector_resumed`. `stop`/`start` controls the `SentinelDiff` scheduled task and the service supervisor state in `baseline\service-supervisor-control.json`: stop writes `stop_requested=true` before terminating the task, while start clears it before relaunching. Control actions are audited in `logs\control-actions.jsonl`, and the installer restricts the baseline control directory so ordinary users retain read access but cannot silently pause or suppress collection by writing control files.

Tray diagnostic mode:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\SentinelDiff\packaging\sentineldiff-tray.ps1 -TestStatus
```

### Linux deployment

Install or update under `/opt` while preserving baseline/logs/spool:

```bash
sudo sh packaging/install-linux.sh /path/to/source /opt/anomaly-detection/sentineldiff
```

Services:

- `sentineldiff.service` — categorical collector/ingester;
- `sentineldiff-ebpf.service` — optional bpftrace syscall producer.

The eBPF producer requires bpftrace and kernel tracepoint support. If it cannot attach, SentinelDiff continues operating in portable polling mode and backend heartbeats will indicate the producer failure.

### Integrity and rootkit limitations

SentinelDiff records SHA-256, exact byte length, and last-update metadata for its collector executable/script, analysis/response scripts, packet probe, and runtime configuration. Unexpected changes are critical integrity events. Internally inconsistent combinations — for example the same hash with changed size/mtime, or changed content without a metadata change — are logged as `self_integrity_malformed` with `tampering_possible=true` because they can indicate replacement, metadata manipulation, clock corruption, or an incomplete update. Intentional updates must be followed by an explicit `--integrity-baseline` rebuild through the installer/manual update procedure. Sysmon is Microsoft-signed and bpftrace uses kernel tracepoints, so both are stronger than pure userland polling. However:

- a rootkit already controlling the kernel may alter, filter, or forge telemetry;
- same-host integrity checks are evidence, not proof;
- backend heartbeat absence is itself suspicious but not conclusive;
- memory-image comparison with exact kernel symbols remains the higher-assurance validation path.

For high-assurance investigation, preserve the SQLite database, JSONL logs, spool files, relevant memory image, package/installer evidence, and volatile process/network state before remediation.

Logs may contain command lines and infrastructure details. Treat SQLite, JSONL, and spool files as sensitive forensic evidence.
### Supervised firewall response

SentinelDiff includes dry-run-first response tooling under `response/`. It can turn investigated SQLite evidence into candidate firewall actions, but it does not autonomously block network activity.

- `response/firewall_response.py` — cross-platform candidate generation, status, block, unblock, and rollback helper;
- `response/setup-linux-firehol.sh` — Linux FireHOL/static-policy capability helper;
- `response/SentinelFirewall.ps1` — Windows Defender Firewall response helper;
- `docs/ai-response-workflow.md` — supervised AI/human decision workflow;
- `docs/architecture.md` — detailed architecture and trust-boundary documentation.

Generate candidates without blocking:

```bash
python response/firewall_response.py candidates --db logs/sentineldiff.sqlite --limit 50
```

Dry-run an outbound destination block:

```bash
python response/firewall_response.py block --target 203.0.113.10 --direction outbound --protocol tcp --port 443
```

Apply only after review, using `--apply --confirm-policy` on Linux/Python or `-Apply -ConfirmPolicy` in PowerShell. Dynamic Linux enforcement uses a dedicated `inet sentineldiff` nftables table whose base policy is accept; only explicit reviewed drop rules alter traffic. Windows enforcement uses removable Windows Defender Firewall rules prefixed `SentinelDiff-`.

FireHOL is treated as optional static baseline firewall tooling, not as the dynamic incident-response mechanism. Fedora 41 does not package FireHOL in the server's enabled repositories, so the native nftables backend is preferred there.

### Windows operations and troubleshooting

The Windows installers register two SYSTEM startup tasks:

- `SentinelDiff` — main categorical collector;
- `SentinelDiffSysmonBridge` — Sysmon Event Log to JSONL spool producer.

Both are launched through small PowerShell wrappers under `C:\ProgramData\SentinelDiff\packaging`. The wrappers set a writable SYSTEM temporary directory and append launcher/child errors to:

```text
C:\ProgramData\SentinelDiff\logs\sentineldiff-service-wrapper.log
C:\ProgramData\SentinelDiff\logs\windows-sysmon-bridge-wrapper.log
```

The main collector wrapper is supervised: if `sentineldiff.exe` exits unexpectedly, it records `child-exit` and restarts it with exponential backoff from 2 seconds up to a 60-second ceiling, resetting the backoff after five minutes of continuous runtime. `supervisor-restart` lines are therefore resilience evidence, not proof of a crash loop by themselves. Deliberate maintenance stops write `baseline\service-supervisor-control.json`; when `stop_requested=true` the wrapper logs `supervisor-stop-requested` and exits instead of restarting the child. Installer stops use a bounded expiry so a failed update cannot leave a permanent hidden suppression. The Sysmon bridge wrapper is currently a simpler launcher and does not yet use the same restart loop.

The tasks are explicitly configured with `AllowStartIfOnBatteries`, `DontStopIfGoingOnBatteries`, and `StartWhenAvailable`. Without those settings a laptop on battery can leave the tasks indefinitely `Queued` even though installation reports success.

Useful checks:

```powershell
Get-Content C:\ProgramData\SentinelDiff\spool\windows-sysmon-$(Get-Date -AsUTC -Format yyyyMMdd).jsonl -Tail 10
Get-Content C:\ProgramData\SentinelDiff\logs\windows-sysmon-bridge.log -Tail 20
Get-Content C:\ProgramData\SentinelDiff\logs\windows-sysmon-bridge-wrapper.log -Tail 20
C:\ProgramData\SentinelDiff\sentineldiff.exe --root C:\ProgramData\SentinelDiff --stats
```

The compiled bridge queries Sysmon with `wevtutil /rd:true /c:500` so it reads the newest records first. It intentionally initializes at the current newest record instead of backfilling the whole event log, then appends subsequent process, network, and driver events to the current UTC date-sharded spool file.

#### Windows simplewall/WFP backend

On Windows, `response/SentinelSimplewall.ps1` integrates with the Chocolatey `simplewall` package. simplewall programs the Windows Filtering Platform directly; it is not a UI or replacement object model for Defender Firewall rules. SentinelDiff configures simplewall in blacklist-oriented mode (`BlockOutboundConnections=false`, `BlockInboundConnections=false`, `UseStealthMode=false`, no boot-time filters) and inserts only `SentinelDiff-simplewall-*` custom block rules. This avoids simplewall's disruptive default-deny posture.

`firewall_response.py` automatically prefers simplewall when `C:\Program Files\simplewall\simplewall.exe` exists; use `--windows-backend defender` to retain the Defender Firewall backend. Operations remain dry-run unless `--apply`/`-Apply` is supplied, and each apply backs up `simplewall.ini`/`profile.xml` under `C:\ProgramData\SentinelDiff\logs\simplewall-backups`.

Example:

```powershell
python response\firewall_response.py block --target 203.0.113.10 --direction outbound --protocol tcp --port 443 --reason review
python response\firewall_response.py block --target 203.0.113.10 --direction outbound --protocol tcp --port 443 --apply --confirm-policy
python response\firewall_response.py unblock --target 203.0.113.10 --direction outbound --protocol tcp --port 443 --apply --confirm-policy
```

Important rollback limitation: simplewall intentionally does not provide a silent command-line uninstall of all filters. SentinelDiff can remove its own managed rules and reapply the profile; full simplewall filter removal must be performed interactively through simplewall's disable/uninstall confirmation.

### Manual AI-assisted routine analysis

Run the diveable review queue manually:

```bash
python routine_analysis.py --db /path/to/sentineldiff.sqlite --hours 24
```

It writes `logs/analysis/latest-analysis.md`, `logs/analysis/latest-actionables.json`, timestamped reports, and a separate `sentineldiff-analysis.sqlite` results database. It classifies findings as `malware_suspected`, `trojan_like`, `suspicious`, `telemetry_likely`, `operational_or_benign`, `management_sensitive`, or `unknown_review`; labels are review aids rather than verdicts. Every actionable includes a short evidence-based rationale, policy-compliance state, investigation command, process-walk/cleaning command, dry-run firewall command, and rollback command.

During analysis it also decompresses `events-*.jsonl.gz` rotated archives within the selected time window. SQLite remains authoritative: archive rows already present in SQLite are counted as coverage validation and are not duplicated, while missing rows are ingested as supplemental evidence with negative synthetic IDs and archive/line provenance. Use `--no-rotated-log-ingest` to disable that fallback or `--rotated-log-limit` to bound it.

No automatic blocking or cleaning is performed. Runtime telemetry/vendor classification and process-walk scope are controlled by `classification-config.json`, which is re-read on every run. The required human+AI operating procedure is in `AGENTS-policy-runtime.md`. Actionables can be reviewed or manually fed into the response helper with `python response/firewall_response.py actionables --file logs/analysis/latest-actionables.json` and `from-actionable --index N`; `--apply` is never added automatically and enforcement requires `--confirm-policy`.

`classification-config.json` also contains `domain_categorization`. Curated seed categories extrapolated from the supplied AdGuard-style rules classify common Microsoft/vendor telemetry, update/product services, advertising/tracking, external DNS/DoH resolvers, CDN/DNS infrastructure, adult/piracy content, and finance/gambling-oriented services. The original `@@` allow and `||` block posture is deliberately discarded: these are evidence categories only. Blocklist Project AdGuard lists are dynamically cached under `logs/domain-cache/` and imported into `domain-intel.sqlite`; use `--refresh-domain-cache` to force update and `--no-domain-cache` to disable a run. Matches use PTR, backend destination hostnames, or observed TLS SNI when available. They never apply firewall actions.

`classification-config.json` also contains `ip_intelligence`. Analysis enriches public endpoints with offline GeoLite2 ASN/country data when the MMDB files are present, plus a local IPtoASN routed-range SQLite database (`logs/ip2asn.sqlite`). GeoLite supplies country/city context; the local IPtoASN data supplies routed range, ASN, operator/company, and country evidence without per-IP remote queries. RDAP is disabled by default and remains only as a manually re-enabled fallback/cache format for authoritative registry allocation details. These are attribution evidence, not trust verdicts: CDN and cloud ranges are shared infrastructure. Use `--refresh-ip-cache` to refresh local/remote IP intelligence, `--ip-rdap-limit` to bound optional live lookups when RDAP is re-enabled, and `--no-ip-intel` to disable the layer. If `MAXMIND_LICENSE_KEY` or `GEOIPUPDATE_LICENSE_KEY` is present, the official MaxMind download endpoint is used. Otherwise the configured public GeoLite mirror can initialize the read-only MMDB files; SentinelDiff does not redistribute them in the repository. This product includes GeoLite2 data created by MaxMind, available from [maxmind.com](https://www.maxmind.com).

Process context is also part of classification. Windows User32 enumeration marks a connection `active_foreground`, `application_foreground`, `backgrounded`, `mixed_active_and_backgrounded`, or `no_visible_window` without collecting window titles. Linux/Windows user and group identity is reduced to a privilege class such as `sandboxed_service_account`, `main_user_context`, `superuser_kernel_capable`, or `system_kernel_capable`. Service accounts such as `nginx`/`www-data`, PostgreSQL/MySQL/MariaDB, mail, and DNS service identities receive roles such as `webserver`, `database_server`, `mail_server`, or `dns_server`. Those roles help classify expected service traffic as operational when no stronger hostile indicator exists. Conversely, a risky temporary/script/unattributed process running with elevated, SYSTEM, or root impact receives additional scrutiny because its access scope can include broad user files or kernel/system-wide state. A backgrounded browser/service connection is contextual evidence, not proof of malice; ordinary browsers and updaters often communicate while no window is active.

### Daily activity summary (`daily_summary.py`)

Post-routine operator review that merges live-system interrogation with database
evidence and snapshot diffing — a HijackThis-style audit, evidence-first and
read-only:

```
python daily_summary.py --db logs/sentineldiff.sqlite     --out-md daily-summary.md --out-json daily-summary.json
```

Sections (all opportunistically merged into one significance-sorted master table):

- **firewall** — full snapshot of the Windows firewall rule store read directly
  from the registry (`...\FirewallPolicy\FirewallRules`), diffed against the
  previous run: newly added / changed / removed rules, weighted by direction,
  action, and the path-trust of the target program. First run establishes the
  baseline; diffs appear from the second run on.
- **persistence** — Run/RunOnce keys, services, scheduled tasks diffed day over
  day, each new entry flagged with binary path-trust and Authenticode status.
- **signature_audit** — batch Authenticode verification of every executable seen
  network-active in the window (plus persistence-referenced binaries), cached in
  the state db so repeat runs are cheap.
- **malware_patterns** — novel process images in volatile/user-writable paths,
  driver loads with signature status, integrity findings, and novel *external*
  listeners (loopback IPC listener churn is dropped as noise; repeated image
  rows for one binary collapse into a single finding).
- **correlations** — composite findings, currently `new external listener` +
  `new inbound firewall allow` on the same port (weight 55).
- **beaconing** — periodic-contact heuristic over per-flow first-seen spacing:
  coefficient of variation < 0.35 with >= 8 flows and small mean transfer.
- **exfil** — upload-heavy endpoint ratios (>= 80% upload) excluding known
  upload-shaped applications.
- **tracking** — telemetry-shaped sustained small-flow contact.
- **system_permission** — SYSTEM/root network principals with service attribution.

Weights are transparent constants in the source (`W_*`); the master table sorts
by them descending. State lives in `<db parent>/analysis/daily-summary-state.sqlite`
(snapshots + signature cache). `--no-live` skips live interrogation for offline
or cross-machine analysis of a copied database. Linux collectors run the
database-evidence sections only (firewall/persistence/signature surfaces are
Windows-specific and degrade gracefully). On Linux remotes, run with sudo if
the state db cannot be created next to root-owned logs.

### Batch structural categorization of review findings

`batch_categorize.py` is a read-only fleet-level post-processor for the
actionables JSON reports produced by `routine_analysis.py`. It is designed for
the large `unknown_review` population: rather than reviewing entries one at a
time, it decomposes every finding into structural axes — process class
(`os_service`, `package_manager`, `admin_tooling`, `script_interpreter`,
`security_tooling`, `application`, `unattributed`), inferred process vendor,
target organization family (GeoLite/IPtoASN allocation owner), transport
semantics (`web_tls`, `dns`, `ntp`, `dhcp`, `legacy_netbios`, `database`,
`ephemeral`, `uncommon_service`), and behavior flags — then assigns a
compositional category with a machine-readable rationale:

- `fleet_infrastructure` — traffic terminating inside operator-owned networks
  passed with `--owned-cidr` (management-sensitive, never blockable);
- `security_tooling` — fail2ban/collector defensive operations;
- `legacy_name_service_noise` — Windows NetBIOS udp/137-139 leakage, an OS
  configuration artifact rather than application intent;
- `os_time_sync`, `os_dns_resolution`, `os_network_configuration`,
  `os_package_management` — single-purpose OS service traffic, including apt
  download methods literally named `http`/`https` and `dnf`/mirror traffic;
- `vendor_aligned_service` / `vendor_application_cdn` — a recognized
  application vendor talking to its own or contracted CDN infrastructure;
- `os_platform_service`, `isp_access_network`, `cdn_content_delivery` —
  platform, access-network, and shared-delivery traffic;
- `admin_operations_tooling`, `ephemeral_application_signaling`,
  `interpreter_execution_review`, `database_service_access` — dual-use shapes
  that stay deliberately review-visible even when probably operator-driven;
- `unattributed_transient` — exited/unattributable one-shot processes;
- `uncategorized_residual` — whatever the taxonomy cannot yet explain; these
  rows are the iteration queue for extending the taxonomy.

Usage:

```bash
# collect per-machine reports, then categorize the fleet in one pass
python batch_categorize.py /path/to/report-dir     --owned-cidr 203.0.113.10/32 --owned-cidr 198.51.100.0/24     --out-json batch-categorize-report.json     --out-md batch-categorize-report.md     --emit-rules batch-rule-proposals.json
```

Inputs may be individual `*-actionables.json` files or directories containing
them; each file is labeled by filename as the machine identity. Outputs are a
per-finding JSON assignment list (category, confidence, rationale, axis
values) and a markdown report with fleet totals, per-machine breakdowns, top
structural groups, and the residual iteration queue. `--emit-rules` writes
classification-config `custom_rules` proposals in the existing runtime schema,
anchored and deduplicated by match pattern. Proposals are written **disabled**
unless `--emit-rules-enabled` is passed: they are review material for
`classification-config.json`, never auto-adopted, and the tool performs no
enforcement and no collector/database mutation of any kind.

### Batch traffic reporting and svchost service breakdown

`traffic_report.py` is a read-only batch reporter that runs a fixed battery of
SQL queries against one or more `sentineldiff.sqlite` databases (repeatable
`--db label=path`) and emits significance-sorted markdown/JSON:

```bash
python traffic_report.py     --db windows-local=C:/ProgramData/SentinelDiff/logs/sentineldiff.sqlite     --db ovh_cloud=pulled-ovh_cloud.sqlite --top 12
```

Sections: day-over-day traffic increases/decreases per shape (latest
`traffic_daily` rollup vs previous day and trailing baseline, loopback
excluded, ordered by a transparent log-magnitude significance score), ceased
shapes, new endpoints inside the novelty window (bytes-ordered), current top
talkers, IP churn per (process, port) with /16 dispersion samples, and
uncommon-port traffic by volume.

#### svchost service attribution

Windows `svchost.exe` is a shared service host, so process-level attribution
alone cannot distinguish BITS, Delivery Optimization, Windows Update, DNS
Client, or any other co-hosted service. SentinelDiff resolves this in two
layers:

1. **Capture time (collector)**: `service_resolver.py` enumerates the Service
   Control Manager read-only through `advapi32!EnumServicesStatusExW` (pure
   ctypes, no WMI subprocess, no pywin32) and annotates the process metadata
   embedded in socket/event/traffic JSON with `service_names`,
   `service_display`, `service_primary`, `service_count`, and
   `service_attribution` (`exact` for single-service PIDs,
   `shared_host_candidate_set` for genuinely shared hosts — never a silent
   guess). The mapping is TTL-cached and refreshes automatically; on
   non-Windows platforms it degrades to a no-op.
2. **Reporting time (`traffic_report.py` svchost section)**: labels compete
   on evidence quality rather than recency — collector annotation and exact
   `-s <service>` cmdline flags (both capture-time) outrank live SCM
   re-resolution, which in turn outranks group-only `-k` evidence. Dead or
   recycled PIDs therefore keep their capture-time attribution, while
   still-running PIDs are backfilled live. Multi-service hosts render as
   `svchost.exe{BFE,mpssvc}` candidate sets, never as a single invented
   service.

Observed structural consequence: the dominant svchost volume on a typical
Windows host decomposes into the Windows update pipeline — `svchost.exe[BITS]`
against CDN edges, `svchost.exe[DoSvc]` against Fastly plus ISP-local
peer-to-peer endpoints on port 80, and `svchost.exe[wuauserv]` control
traffic — which is categorically different from the unlabeled `svchost.exe`
blob the volume first appears as.
