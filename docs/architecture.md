# SentinelDiff architecture

## Design goal

SentinelDiff answers a narrower and more useful question than a conventional socket logger:

> Has this host, process, destination, listener, image, or kernel object exhibited this kind of behavior before?

It is intentionally a **categorical diff engine**. Exact sockets are evidence, while categories are the alert/novelty unit. This avoids the failure mode where ordinary browser ephemeral-port churn hides a small number of genuinely new behaviors.

## High-level pipeline

```text
+-------------------+       +-------------------+       +--------------------+
| portable polling  |       | elevated backend  |       | integrity/deep     |
| psutil sockets    |       | Sysmon/eBPF spool |       | module/crosschecks |
+---------+---------+       +---------+---------+       +---------+----------+
          |                           |                           |
          v                           v                           v
+-------------------------------------------------------------------------+
| normalization and attribution                                           |
| process image/hash/parent, direction inference, endpoint canonicalization|
+-------------------------------------------------------------------------+
          |                           |
          v                           v
+-------------------+       +-------------------+
| category engine   |       | exact socket table |
| first-seen kinds  |       | evidence instances |
+---------+---------+       +---------+---------+
          |                           |
          v                           v
+-------------------------------------------------------------------------+
| SQLite system of record + JSONL forensic export                         |
+-------------------------------------------------------------------------+
          |
          v
+-------------------+       +-------------------+       +--------------------+
| investigate.py    |------>| routine_analysis   |------>| supervised response|
| evidence tracing  |       | process walker     |       | confirm+firewall   |
+-------------------+       +-------------------+       +--------------------+
                                      |
                                      v
                            +--------------------+
                            | manual persistence |
                            | cleaning review    |
                            +--------------------+
```

## Evidence layers

### 1. Portable polling

`psutil` provides cross-platform socket/process attribution. It records:

- protocol, local/remote endpoint, status, PID;
- process name, executable, command line, user, creation time;
- best-effort privilege/sandbox context (UID/GID/groups or Windows token/user class) and Windows foreground/background window state without collecting titles;
- parent lineage where available;
- executable SHA-256 where readable;
- IP version/scope and reverse DNS enrichment as context.

Polling is portable but incomplete for very short-lived connections. It remains valuable because it is independent of the backend and cross-checks backend visibility.

### Dovecot mail-delivery reconciliation

`dovecot_monitor.py` is a Linux maintenance-worker monitor rather than a network backend. When Dovecot is active it auto-creates `dovecot-monitor.json` from `doveconf`, passwd or `/var/vmail/<domain>/<user>/Maildir` layouts, Postfix alias resolution, recent recipient evidence, and detected SpamAssassin state. Runtime state is separate in `baseline/dovecot-monitor-state.json`.

The monitor correlates bounded journal windows across Postfix, Dovecot, OpenDKIM, and SpamAssassin. Message-ID is the primary reinjection key because a SpamAssassin pipe handoff normally terminates one Postfix queue ID and creates another. For messages that originally lack a Message-ID, Postfix/SpamAssassin reinjection can generate a new one; in that case the monitor uses a conservative single-candidate fallback that links a Postfix `pickup` queue to the SpamAssassin handoff only when sender and a +/-5 second pickup/handoff window uniquely match. Postfix LMTP `Saved` confirmations and Dovecot LMTP `stored mail` records create final delivery evidence; SpamAssassin handoffs create earlier expectations so reinjection failure is visible.

File validation is header-only and does not read the body or subject: exact Message-ID is required for a high-confidence match, and the parsed Date header must be within `date_header_tolerance_seconds` (default +/-300 seconds) of the journal delivery reference when `require_date_header_match` is true. LMTP PID filename components, mtime proximity, Delivered-To, and size plausibility are secondary evidence. Only `new` and `cur` count as client-visible completed Maildir files; `tmp` candidates produce incomplete-recording evidence. The monitor validates both INBOX and the configured Junk/Spam folder, including Dovecot `fileinto` records, but it does not prove index correctness or actual IMAP client behavior.

### 2. Elevated backend spool

Backends write JSONL objects into `spool/`:

- Windows: Sysmon Event IDs 1, 3, and 6 through `windows_sysmon_bridge.py`;
- Linux: bpftrace syscall tracepoints through `linux-ebpf-bridge.py` and `sentineldiff-ebpf.bt`.

The spool is a trust and decoupling boundary. SentinelDiff does not need to understand Windows Event Log or bpftrace internals at ingestion time; it consumes a backend-neutral schema.

This design permits future backends such as auditd, ETW, a signed endpoint sensor, or offline memory-derived events without changing the investigation model.

### Windows tray/control boundary

Windows collection runs as SYSTEM, while notification-area icons must live in an interactive user session. The tray is therefore a separate unprivileged observer (`packaging/sentineldiff-tray.ps1`), not part of the collection trust boundary. It infers health from:

- the presence of `sentineldiff.exe` processes;
- freshness of `baseline/state.json`;
- presence and freshness of `baseline/backend-health.json`;
- Sysmon service state where the compiled Sysmon bridge is installed;
- `baseline/collector-control.json` pause state.

The tray's radar-style icon is generated locally at runtime. Green means active collection, yellow means degraded supporting evidence input, and red means paused/stopped/stalled collection. Balloon/state notifications are emitted on transitions rather than continuously repeated.

Pause/stop/start is intentionally not a direct unprivileged tray operation. The tray invokes `packaging/sentineldiff-control.ps1` through UAC. Pause/resume writes `baseline/collector-control.json`; the SYSTEM collector checks it in its service loop and records `collector_paused` or `collector_resumed`. Stop/start controls the scheduled task. The installer restricts the baseline control directory to SYSTEM/administrator write access with user read access, and control actions are audited in `logs/control-actions.jsonl`. A tray compromise or exit therefore does not silently stop evidence collection.

The main collector task is additionally supervised by `packaging/sentineldiff-service-wrapper.ps1`. The wrapper restarts an exited collector with exponential backoff (default 2 seconds doubling to a 60-second ceiling, reset after five minutes of continuous runtime) so a crash or external child termination does not permanently disable collection. Deliberate stop/start uses the separate protected `baseline/service-supervisor-control.json` control file: stop writes `stop_requested=true` before stopping the task, and start clears it before launching the task. The wrapper records `child-start`, `child-exit`, `supervisor-restart`, and `supervisor-stop-requested` provenance in `logs/sentineldiff-service-wrapper.log`; the control helper records the operator/action/reason in `logs/control-actions.jsonl`. Installer-driven stops use a bounded expiry so a failed update cannot leave an invisible permanent supervisor suppression in place.

### 3. Categories

Categories persist across restarts in SQLite. Important kinds:

- `process_network_identity`;
- `process_remote_ip_port`;
- `remote_ip_port`;
- `unattributed_remote_ip_port`;
- `inbound_process_peer_ip_port`;
- `inbound_peer_ip_port`;
- `process_listener_endpoint`;
- `listener_endpoint`;
- `process_listener_port`;
- `process_transport_direction`;
- `process_udp_bind_port` and related UDP categories;
- `process_image_identity`;
- `driver_image_identity`;
- `kernel_module`.

The most important outbound category is normally `process_remote_ip_port`: it connects executable identity to a destination and port. A first-seen destination alone may be noisy; a first-seen process-to-destination pair is much stronger.

### 4. Exact socket instances

Exact sockets remain in the `sockets` table and selected trace events. They answer:

- did the same destination recur?
- did the same local ephemeral pattern exist?
- was the connection observed once or repeatedly?
- does polling corroborate backend evidence?

Exact socket context is elevated/watch-mode verbosity because always logging it creates substantial noise.

### 5. Cross-checks and integrity

The service records SHA-256, exact byte length, and last-update metadata for the collector plus analysis, process-walk, packet-probe, configuration, and firewall-response components. Linux can use `/opt/anomaly-detection/bin/kernel-audit` where available and both platforms compare independent socket/module counts. These checks are tamper evidence rather than proof. Missing components, malformed baseline schema, impossible future timestamps, hash/size/mtime inconsistency, unexpected content changes, backend heartbeat absence, or disagreement between independent enumeration paths are evidence requiring investigation. `self_integrity_malformed` is used when metadata and content consistency do not fit a normal file-update shape; intentional updates require an explicit `--integrity-baseline` rebuild.

### Running-process package/signature and memory-map integrity

The routine process-integrity layer is evidence-oriented rather than a trusted measurement. Linux uses package-manager provenance where available. On RPM distributions, `rpm -qf --dump` exposes the owning package, expected file size, and packaged file digest for the canonical executable path; SentinelDiff compares the current digest and size with those records and filters `rpm -Vf` output to the target file so unrelated configuration-file drift is not misreported as executable tampering. On dpkg systems it uses `dpkg -S` and available `md5sums` metadata, explicitly marked as weak legacy MD5 evidence. Unowned executables are counted rather than treated as automatically hostile.

Windows has no equivalent authoritative package checksum inventory for arbitrary executables, so package equivalence is skipped and Authenticode status plus signer metadata is used. Signature state is provenance evidence only; unsigned executables are counted as context rather than malformed findings, while invalid signature states remain malformed evidence.

Linux memory validation uses safe `/proc/<pid>/exe` and `/proc/<pid>/maps` evidence: deleted/replaced executables, executable memfd mappings, executable mappings in volatile/user-writable locations, and repeated anonymous executable mappings. These signals can indicate updates, JIT/runtime behavior, unpacking, or injection depending on context. SentinelDiff does not perform raw live-kernel-memory reads or arbitrary process-memory content scans by default. Such access is privileged, sensitive, non-portable, and potentially destabilizing; deep raw-memory comparison belongs to controlled offline acquisition and tools such as Volatility or drgn. Existing `/proc/modules` comparison and optional `kernel-audit` remain independent cross-check evidence, not proof.

Memory-map evidence is intentionally metadata-only. Repeated anonymous executable mappings for configurable known JIT runtimes (`memory_map_jit_process_patterns`, default node/Next.js/PM2/Bun/Deno/Java) are suppressed as scan noise; deleted executable mappings, executable memfd use, and volatile executable mappings remain findings because they have different forensic meaning.

Scan output enters the normal SQLite/JSONL stream as `process_integrity_scan`, `process_integrity_malformed`, or `process_integrity_error`. Persistent finding fingerprints exclude PID so warning recurrences are summarized rather than repeated. A manual pass is available through `--process-integrity-scan`.

## Packet-structure novelty evidence

Polling and syscall/backend events establish process/destination novelty, but they normally do not preserve the wire structure of the first packet. SentinelDiff therefore has a bounded packet-evidence layer whose unit is **one selected packet per qualifying novelty**, not full packet capture.

### Linux pre-event ring

On Linux the collector starts an in-process AF_PACKET ring when `packet_probe.ring_enabled` is true. The ring:

- requires root/CAP_NET_RAW, which the systemd service already has;
- keeps only TCP/UDP packets whose endpoints match configured scopes (default `public`);
- retains at most `ring_max_packets` packets for `ring_retention_seconds` (defaults 2048/60);
- truncates payload samples to `max_payload_bytes` (default 256);
- is memory-only and expires quickly.

When a qualifying first-seen process/destination occurs, SentinelDiff searches the ring backward and selects one matching packet. It prefers TLS/QUIC or payload-bearing packets over bare TCP SYNs because a ClientHello or initial application packet is usually more diagnostic. Default triggers are outbound process/destination novelty kinds; generic inbound Internet scanner novelty is excluded because it otherwise creates high-volume, low-value captures on public servers. The event uses `capture_method=linux_af_packet_ring` and `capture_timing=pre_event_bounded_ring`. This design closes the practical race where a short HTTP/TLS exchange finishes before a post-event capture can be started.

### Linux on-demand fallback

If the ring has no matching packet, `packet_probe.py` can capture one subsequent matching packet. That fallback is explicitly not reconstruction of the original packet; timeout rows retain that limitation.

### Windows boundary

Windows has no portable userland equivalent to AF_PACKET. Raw sockets do not provide the same passive capture capability. The implementation therefore exposes a `pktmon` backend as an explicit opt-in/manual path. Automated use is disabled by default because pktmon is machine-wide driver state. When enabled, the probe refuses to alter pre-existing filters, captures briefly, stops capture, converts the ETL with verbose/hex decoding, and removes only the probe-created filter state. It is useful for deeper supervised inspection but is not represented as a passive pre-event ring.

A future high-fidelity Windows implementation should use a deliberately installed packet-capture driver such as Npcap or a signed endpoint sensor with a ring/callback architecture. That is a separate trust/installation decision, not something SentinelDiff should silently bootstrap.

### Parsed evidence

The parser preserves enough structure for later AI/human drill-down:

- Ethernet and IPv4/IPv6 header fields;
- TCP sequence/acknowledgement numbers, flags, window, checksum, data offset, and parsed options;
- UDP header fields;
- payload length/hash plus bounded hex/ASCII sample;
- TLS record type/version/length, handshake type, extension IDs, and ClientHello SNI where parseable;
- QUIC-like UDP header form/type/connection IDs where parseable.

`packet_structure_probe` rows are stored in SQLite/JSONL and correlated into `routine_analysis.py` findings by process, endpoint, direction, protocol, and port. Full payload capture remains out of scope; even bounded samples are sensitive evidence.

## Domain-intelligence categorization

Routine analysis additionally has an IP-allocation intelligence layer. GeoLite2 City MMDB data is used offline when present; a local public-domain IPtoASN SQLite database supplies routed ranges, ASN/operator/company, and country without per-IP remote requests. RDAP is disabled by default but can be manually re-enabled for authoritative registry allocation details and is cached in `ip-intel.sqlite`. Lookup order is cache first, offline MMDB for every public target, then a bounded number of high-ranked live RDAP requests. GeoLite and RDAP can disagree for anycast or reassigned space, so both remain attribution evidence rather than truth. Vendor/organization alignment can reclassify otherwise unclear traffic only when no stronger hostile host indicator exists. Major cloud/CDN ownership alone is never treated as proof of benignness.

Process activity and privilege context are complementary classification inputs. Windows uses User32 visible top-level window ownership to decide whether the exact process or another process of the same application is foreground-active; titles are privacy-sensitive and are not recorded. Connections are marked active, backgrounded, mixed, or no-visible-window. Linux and Windows service identity is mapped into broad impact classes: service sandbox, main-user file access, elevated/superuser, or SYSTEM/kernel-capable. Web/database/mail/DNS service accounts can be operational categories; elevated risky processes receive additional scrutiny because their impact scope is broader. These signals improve unknown-review triage but are not malware verdicts.

Routine analysis has a domain-evidence layer in addition to process heuristics. It combines:

1. curated seed categories extrapolated from the supplied AdGuard-style rules; and
2. dynamically cached Blocklist Project AdGuard-format lists under `logs/domain-cache/`.

The parser intentionally treats `@@` exceptions and `||` block entries alike because SentinelDiff is not inheriting the source list enforcement posture. Entries are normalized into domain/category rows in `domain-intel.sqlite`, with suffix matching so a listed parent can match a subdomain. Matches are looked up through PTR names, backend destination hostnames, or observed TLS SNI. Security-list hits can raise a finding to suspicious review status; advertising/tracking hits normally inform telemetry-policy review; CDN/DNS infrastructure is retained as context rather than proof of benignness. The cache is refreshed according to `domain_categorization.cache_hours` or `--refresh-domain-cache`, and network/cache failures fall back to the last cached copy without failing analysis.

## Direction inference and loopback handling

Outbound Trojan-like detection depends on direction correctness. A server socket connected to a remote ephemeral client must not be treated as an outbound process destination merely because the local service initiated no connection. SentinelDiff uses explicit backend direction where present and falls back to endpoint/port/status heuristics.

Loopback client connections are suppressed by default because Windows and Linux generate large amounts of legitimate local IPC. Loopback listeners remain security-relevant and are still categorized. Set `track_loopback` true only when local IPC behavior is explicitly in scope.

Unspecified destinations such as `0.0.0.0` and `::` produced by backend artifacts are filtered before ingestion.

## Adaptive polling

Modes:

- **elevated** — recent warning/critical novelty; fast polling and exact context;
- **watch** — recent notice-level novelty; faster polling and temporary exact context;
- **normal** — baseline operation;
- **quiet** — no novelty for a period; slower polling when backend heartbeats are healthy.

This is not merely performance optimization. It adjusts evidence granularity in proportion to novelty: exact socket context is most useful immediately after a categorical first.

## SQLite model

Tables:

- `events` — categorical/novelty/service/diagnostic events;
- `categories` — persistent first-seen behavioral categories;
- `sockets` — exact socket instances;
- `traffic_stats` — separated per-flow upload/download payload-byte counters with measurement provenance;
- `traffic_daily` — categorical UTC-day rollups after detail retention expires;
- `traffic_rollup_state` — cumulative-counter checkpoints preventing rollup double-counting;
- `backend_events` — elevated backend evidence;
- `event_retention_daily` — compact daily pre-prune rollups of low-severity events;
- `backend_event_retention_daily` — compact daily pre-prune rollups of backend process/network telemetry;
- `socket_retention_daily` — compact daily pre-prune rollups of inactive exact sockets.

`traffic_stats` is indexed by remote endpoint/protocol/direction, process hash/name, PID, and last-seen timestamp. Windows rows come from elevated per-connection IPHLPAPI TCP EStats, enabled from a fast TCP scan, polling, and Sysmon-backend connect ingestion, and use `bytes_up` for host-transmitted payload bytes plus `bytes_down` for host-received payload bytes. Linux rows come from the bpftrace bridge, which correlates syscall return byte counts back to the process/destination learned at `connect`/`sendto` time. These counters deliberately exclude packet/transport headers. They are cumulative since measurement began, not strict report-window totals; missing or unsupported paths remain unmeasured rather than being reported as zero. In particular, very short-lived Windows connections can finish before EStats is enabled and therefore remain unmeasured.

Because a process can exit before portable polling resolves it, the collector maintains a bounded backend process-attribution cache and periodically repairs measured `unknown` rows. Exact network backend events are matched by PID, protocol, local tuple, and remote tuple; when no network event was retained (for example because backend-event deduplication suppressed a repeated connection), a process-create event within the configured short time window can be used as lower-confidence evidence if PID reuse did not overlap the visible flow. Attribution provenance is stored in `process.attribution`. The same repair path canonicalizes weak/strong flow identities and merges duplicate measurements using maximum counters, never addition, so improving attribution does not inflate transfer totals. Composite backend indexes support these PID/endpoint/time lookups.

The collector periodically truncates inactive measured flow detail after `traffic_stats.detail_retention_hours` into `traffic_daily`. The daily table is indexed by day, remote endpoint/protocol/direction, process identity, process/remote combination, and service/scope/day. Rows are keyed by UTC day plus a stable category key derived from process identity, protocol, destination, port, direction, and measurement source. They preserve separated upload/download counters, flow/sample/detail counts, endpoint scope, service category, process category, and bounded source-flow metadata. Routine analysis uses these rows as historical behavioral context when detail rows have been truncated. Sustained or high-volume upload-dominant history for script/unknown process categories can elevate an otherwise unknown finding to a suspicious review candidate; recurring low-volume operational/service history can reclassify only an otherwise unknown finding as operational or telemetry review context. It never clears an existing suspicious/malware classification and never applies enforcement.

### Disk-I/O and heartbeat contention control

The polling heartbeat is kept narrow. Socket state is maintained in memory while the process runs; `baseline/state.json` is rewritten when socket membership changes or at `performance.state_snapshot_interval_seconds` rather than being read and rewritten every polling cycle. A small `baseline/collector-heartbeat.json` is the liveness file for operator tooling. Backend-health reads are cached for approximately one second.

SQLite writes are reduced in three ways. First, cumulative traffic measurements are coalesced: first observations and final closed-flow reads are written immediately, changed rows are normally persisted no more often than `performance.traffic_write_min_interval_seconds`, and unchanged rows are refreshed at `performance.traffic_unchanged_write_interval_seconds`. This loses no byte totals because the source counters are cumulative, although `last_seen`/`sample_count` become persistence cadence approximations. Second, low-severity event rows are inserted into SQLite by a bounded background batch writer after their synchronous JSONL export; warning/critical rows remain synchronous. Third, backend spool rows are read in bounded chunks and use bounded batched transactions, and category sighting metadata uses batched transactions.

Maintenance that can block on compression, hashing, subprocesses, or large SQLite transactions is serialized in a dedicated worker rather than the socket-polling path. This includes process-integrity scans, deep kernel/socket checks, attribution backfill, traffic rollup, log rotation, storage pruning, and spool compression. The worker is deliberately serialized because all SQLite writers share one database lock; parallel maintenance would amplify rather than reduce contention.

Read-only executable/package hashing uses memory mapping for files of at least 1 MiB where supported, and process-integrity scans cache unchanged file digests and Windows Authenticode results by path/device/inode/size/mtime. That metadata cache deliberately trades some theoretical metadata-evasion strength for a large reduction in repeated scan I/O; use a fresh controlled forensic acquisition when high-assurance hashing is required. SentinelDiff does not memory-map active JSONL/spool files: those files are append-only and unstable, and incremental offset reads are already the lower-risk mechanism.

`storage_retention` implements bounded, auditable low-value retention. It does not prune warning/critical novelty evidence or driver-load backend events. Eligible rows are limited to trace/debug SQLite events, aged process-create/network-connect backend rows, long-inactive exact sockets, and long-inactive measured traffic rows below a low-byte LRU threshold. Eligible event/backend/socket rows are aggregated before deletion into compact daily retention tables keyed by process, endpoint, category, and time; the aggregates preserve counts, first/last timestamps and row IDs, and bounded samples while omitting bulky command lines, payload samples, and repeated JSON. Measured traffic detail is rolled into `traffic_daily` before traffic pruning. Candidate selection is pinned to the time-ordered retention indexes and normal passes derive audit counts from bounded `DELETE` rowcounts, avoiding repeated full pre-delete `count(*)` scans on large event tables. Deletes are committed in smaller chunks (default 500 rows) up to the per-table batch limit so long retention transactions do not starve collector writes. Exact candidate counts are still available in `dry_run` mode for non-destructive validation. Every pass emits `storage_retention_prune` counts. In low-disk mode repetitive `socket_instance_context` rows may be kept out of SQLite entirely; their exact verbose evidence remains in compressed event archives, while durable structure is preserved through exact socket rows, traffic rollups, backend telemetry, and socket retention aggregates rather than a second repetitive trace index. Deleted SQLite space is reused by SQLite but the main database file is not vacuumed online, avoiding a large blocking copy.

JSONL remains an append-only export useful for disaster recovery and external analysis, but SQLite is the investigation interface. Collector-owned logs rotate into gzip archives: date-sharded event files rotate after UTC day rollover or when they exceed `log_rotation.max_file_bytes`, while flat collector logs rotate only on size. Rotation uses rename-then-compress so active writers can recreate the original path. Matching archives expire after `log_rotation.retention_days`. Backend producers write UTC date-sharded spool files. The serialized maintenance worker compresses a spool file only after the collector offset shows the complete file consumed and the file is inactive/currently superseded; unread tails are never archived. Compressed spool archives expire after `spool_retention.archive_retention_days` (default 7), making raw high-volume backend evidence a shorter-retention layer than the categorical SQLite records. Routine analysis can decompress rotated `events-*.jsonl.gz` files as deduplicated supplemental evidence; SQLite rows remain authoritative and duplicated archive lines become coverage validation rather than duplicate findings.

## Optional PostgreSQL fleet mirror

The database layer is separated by purpose rather than by pretending one SQL dialect is optimal everywhere. `db_backend.py` defines the contracts:

- `CollectorEvidenceBackend` — the authoritative low-latency on-host evidence store, currently implemented by `SQLiteSink` with SQLite-specific schema, indexes, upserts, retention, and transactions;
- `FleetMirrorBackend` — asynchronous central evidence mirroring, implemented by `postgres_mirror.PostgresMirrorManager` for PostgreSQL;
- endpoint metadata records purpose, dialect, location, and computer identity so operational status does not expose secrets.

This is a deliberate mirroring architecture, not a direct replacement of SQLite. Portable polling and elevated-backend ingestion need a local embedded write path that continues during network outages. PostgreSQL receives copies for fleet analysis and can be unreachable without stopping collection. The explicit configuration selection is `database.collector_backend=sqlite` and `database.fleet_mirror_backend=postgresql`; unsupported combinations fail fast rather than silently changing evidence durability semantics.

When enabled, SQLite triggers capture insert/update/delete row images for the mirrored purpose tables into `mirror_outbox`. One worker per target independently checkpoints and applies rows, so multiple PostgreSQL servers/databases can be mirrors in parallel. The shared outbox is removed only after every configured target has caught up. First enablement enqueues an idempotent snapshot of existing rows. Since the outbox is shared fan-out state, the initial snapshot is performed once synchronously during collector startup before evidence writer threads start. Adding a later target can create a new idempotent snapshot on the next restart, but upserts use stable natural keys and do not duplicate rows.

PostgreSQL table names match the SQLite purpose tables and add `computer_id`. This distinguishes host-local SQLite integer IDs across a fleet. PostgreSQL JSON columns are `jsonb`, integer-like columns are `bigint`, and mirror DDL adds missing columns idempotently for upgrades. Mirrored deletes preserve the low-disk retention contract: raw rows pruned locally disappear from the mirror, while compact daily aggregate tables remain centralized.

The PostgreSQL write implementation is PL/pgSQL inside `sentineldiff.apply_mirror_batch`. The collector does not receive direct table writes. Provisioning creates or updates a least-privilege ingest role with schema usage plus execute on that function only. `sentineldiff.enroll_computer` and `apply_mirror_batch` have PostgreSQL `PUBLIC` execute explicitly revoked; enrollment remains owner/bootstrap-only. API keys are generated per target on first launch, stored only in the device's protected `baseline/computer-identity.json`, and compared in PostgreSQL as SHA-256 digests. A wrong key or revoked computer cannot apply rows. Row-level decode/type failures are quarantined in central `sentineldiff.mirror_errors` while valid rows in the same batch continue, preventing one malformed row from permanently blocking the mirror. Because the function is `SECURITY DEFINER`, it can write owner tables while still constraining the caller to the batch interface and the authenticated `computer_id`.

An optional analyst role receives SELECT on mirrored evidence tables and `computer_fleet`, but not on `sentineldiff.computers` key material. This supports fleet-wide post-routine analysis without giving analysts device-management or ingest privileges. Routine-analysis reports include only the non-secret computer UUID when present, so local manual reports can be correlated with central rows without exposing target API keys. Detailed investigation remains a privileged local-device operation because rotated compressed JSONL/spool evidence and full process/packet context are not completely centralized.

Passwords may be supplied as `env:VARIABLE` references. Linux systemd reads optional `postgres-mirror.env` beside the deployment root; Windows service secrets must be machine/service environment variables. Remote deployments should use TLS. Bootstrap credentials are required only for schema/role provisioning; runtime workers use the ingest role. When the provisioning path creates a new database, public CONNECT is revoked and only configured mirror roles receive CONNECT; existing/shared databases are intentionally left unchanged. The Python client dependency is optional and pinned in `requirements-optional.txt`; the frozen Windows executable bundles it.

Exact parity can be checked after workers catch up:

```bash
python postgres_mirror.py --root /path/to/sentineldiff --validate
```

The validator compares all mirrored tables for the local computer using row counts and order-independent canonical row digests. This is stronger than merely checking checkpoint progress and is intended for localhost or staging validation before fleet rollout.

## Investigation model

`investigate.py` does not jump from anomaly to verdict. It reconstructs:

1. target event and primary category;
2. process image/hash/parent lineage;
3. backend corroboration by PID/process/destination/time;
4. first/last-seen category history;
5. recurrence through exact sockets;
6. same-process events;
7. surrounding timeline;
8. clearly separated interpretation hints.

The correct output is evidence plus hypotheses, not automated attribution.

## Process walking and persistence cleaning architecture

`process_walker.py` is the targeted host-artifact analysis layer beneath suspicious network findings. It answers a different question from `investigate.py`: not only *what happened around this network event?* but *what launched this process, where is the executable evidence, and what would restart it after termination?*

Scan mode is read-only and combines:

1. process provenance: PID, image, command line, parent chain, user, timing;
2. executable analysis: SHA-256, PE/ELF structure, printable/UTF-16 strings, URLs, IPs, domains, registry keys, paths, command fragments;
3. address evidence: file offsets mapped to best-effort image virtual addresses through PE sections or ELF load segments;
4. bounded disassembly evidence where an objdump-compatible tool or the optional Python `capstone` module is available;
5. persistence discovery: startup locations whose content references the process image/name;
6. root-cause hypotheses and a manually selectable cleaning plan.

This is not a full decompiler and not a sandbox. For Windows systems without binutils, `python -m pip install --user capstone==5.0.6` enables bounded local disassembly snippets; Linux normally provides `objdump` through binutils. It never executes the suspect binary. Static strings and addresses are evidence for review; a complete decompilation workflow can consume the same report using Ghidra/rizin/other tooling where installed.

Windows startup surfaces include Run/RunOnce/RunOnceEx, Winlogon shell/userinit, AppInit DLLs, IFEO debuggers, services, scheduled tasks, startup folders, WMI event consumers, and Active Setup stubs. Linux surfaces include systemd units/timers/paths/sockets, init.d, cron, rc.local, XDG autostart, shell startup files, and `ld.so.preload`.

Cleaning is HijackThis-like by design:

```text
scan report
  -> human/AI selects explicit entry IDs
  -> clean dry-run shows exact operation and rollback context
  -> --apply --confirm-policy executes only selected entries
  -> audit record written to quarantine/cleaning-audit.jsonl
```

No automatic bulk fixing exists. Process termination (`--stop-process`) is an independent explicit choice. Shared files such as cron or shell startup files are manual-edit review items rather than automatically rewritten files.

## Firewall response architecture

Firewall response is downstream of investigation, not part of the collector loop.

```text
SQLite event
  -> investigate.py evidence reconstruction
  -> firewall_response.py candidates
  -> human/supervised AI review
  -> dry-run firewall command
  -> explicit --apply --confirm-policy / -Apply -ConfirmPolicy
  -> auditable reversible rule
```

Linux dynamic response uses a dedicated nftables table:

```text
inet sentineldiff
  input  hook, policy accept
  output hook, policy accept
```

Only explicit drop rules are inserted. The table's default policy is accept, so table creation alone does not alter traffic.

Candidate generation is deliberately conservative. Inbound candidates use the observed local service port rather than the remote ephemeral peer port, repeated peer events are grouped, and management-critical targets such as the current SSH client or SSH/RDP service exposure are annotated `do_not_block_management_endpoint` rather than treated as ordinary block candidates.

Windows response uses Windows Defender Firewall rules prefixed with:

```text
SentinelDiff-
```

The deterministic rule name includes direction and a digest of target/protocol/port so rollback removes the intended rule rather than broad patterns.

## Why FireHOL is not the dynamic backend

FireHOL is a static firewall-policy generator. It is appropriate for a reviewed baseline firewall configuration, but rebuilding an entire host firewall for every anomaly candidate is operationally risky and can lock out remote management. Fedora 41 also does not package FireHOL in the enabled repositories on the current server.

The correct separation is:

- FireHOL, if deliberately installed and reviewed: static policy baseline;
- native nftables/firewalld: dynamic Linux enforcement;
- Windows Defender Firewall: dynamic Windows enforcement.

`response/setup-linux-firehol.sh` therefore provides capability diagnostics and guarded installation support, while `response/firewall_response.py` performs reversible dynamic blocks.

## Trust boundaries

- The collector trusts neither polling nor backend evidence absolutely; correlation is stronger than either alone.
- SQLite is evidence, not a root of trust.
- Firewall candidates are recommendations, not verdicts.
- Remote management endpoints are protected by default because an incorrect outbound/inbound block can lock out the operator.
- DNS names are not directly blocked by dynamic scripts. DNS is mutable and may be shared infrastructure; candidates use resolved/observed IP evidence. Blocking a domain requires a deliberate proxy/DNS-layer decision outside this tool.

## Security and privacy

Logs may contain:

- command lines and parent lineage;
- local/remote infrastructure layout;
- executable hashes and paths;
- user names;
- timing data that can reveal behavior.

Treat SQLite, spool, JSONL, firewall audit logs, and memory images as sensitive forensic evidence.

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
## Manual runtime analysis layer

`routine_analysis.py` is the simple human+AI review process. It reads the evidence SQLite database, groups recent rows by process/destination/direction/protocol/service port, classifies the resulting groups, and writes a small actionable review queue plus a complete diveable JSON/Markdown work product. It does not apply firewall actions and does not mutate the evidence database.

Outputs:

- `logs/analysis/latest-analysis.md` for human review;
- `logs/analysis/latest-actionables.json` for complete evidence, rationale, policy-compliance state, separated upload/download transfer-byte evidence, investigation commands, process-walk/cleaning commands, packet-probe commands/correlation, dry-run block commands, and rollback commands;
- timestamped report copies;
- `logs/analysis/sentineldiff-analysis.sqlite`, a separate analysis-results database so the original evidence database remains unchanged.

`classification-config.json` is re-read on every run. It controls telemetry/vendor hints, operational process hints, common/management ports, scoring weights, classification thresholds, action mappings, process-walk scope, the download/encoded-command regex, and custom runtime rules. This allows local telemetry behavior and response policy to evolve without editing the Python analyzer.

Classification labels are evidentiary review labels, not verdicts: `malware_suspected`, `trojan_like`, `suspicious`, `telemetry_likely`, `operational_or_benign`, `management_sensitive`, and `unknown_review`. The required operating policy is documented in `AGENTS-policy-runtime.md`. High-risk block candidates are programmatically downgraded unless their policy checks pass, including a completed read-only process walk; applying response actions requires `--confirm-policy`.

