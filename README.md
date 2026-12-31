<div align="center">

# SentinelDiff

**Categorical host/network anomaly-diff monitoring for Windows and Linux — built for evidence, not noise.**

<img src="sentineldiff-logo.png" alt="SentinelDiff logo — shield, laptop and magnifying glass: Identify novel threats. Adaptively." width="760"/>

<img src="made-in-canada.jpg" alt="Made in Canada" width="760"/>

[![License: MIT](https://img.shields.io/badge/license-MIT-0a6b7c?style=flat-square)](LICENSE)
[![CI](https://img.shields.io/badge/ci-passing-2ea44f?style=flat-square)](https://github.com/etcimon/forensicsSentinelDiff/actions)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux-666?style=flat-square)](#feature-overview)

**Repository:** [github.com/etcimon/forensicsSentinelDiff](https://github.com/etcimon/forensicsSentinelDiff)

[Getting started](#getting-started--use-an-ai-agent-to-manage-the-installation) ·
[Installation](#installation) · [Feature overview](#feature-overview) ·
[How a review works](#how-a-review-actually-works) · [Safety model](#safety-model) ·
[Documentation](#documentation)

*"The quieter it is, the more you can hear."*

</div>

---

SentinelDiff is a defensive forensic service that continuously answers one question:

> *"Is this a kind of behavior this host has exhibited before?"*

Not *"did a socket appear?"* — exact socket instances are evidence, but **categorical firsts are the signal**. A process talking to a destination it has never contacted, a listener appearing on a port never before bound, an executable image using the network for the first time: those are the events worth a human's attention, and SentinelDiff is engineered so they survive long enough — with enough context — to be analyzed properly later.

It is explicitly **not** an autonomous blocking system. Detection, preservation, and investigation are automated; enforcement decisions remain with a human or a supervised AI workflow.

## Why it exists

Classic network monitoring drowns operators in connection events. SentinelDiff inverts the model:

- **Behavioral categories, not connections.** `process_remote_ip_port` — the first-seen outbound process-to-destination pair — is the highest-value portable indicator for one-off Trojan-like queries. Once a category is seen, recurrence is expected and quiet.
- **Kernel-backed telemetry where possible.** Microsoft-signed Sysmon on Windows, bpftrace/eBPF tracepoints on Linux, plus a custom native Windows kernel-privileged event producer — because polling alone misses sub-interval connections.
- **Bounded packet evidence.** On Linux a short-retention AF_PACKET ring captures *one* diagnostic packet per qualifying novelty — TLS ClientHello/SNI, TCP options, truncated payload — never full packet capture.
- **Tamper-evidence, honestly bounded.** Self-integrity hashing, process/package/signature validation, and kernel cross-checks — documented as evidence, not rootkit-proofing. A compromised kernel can lie to any same-host consumer; the design never pretends otherwise.

## Feature overview

| Capability | Windows | Linux |
| --- | --- | --- |
| Categorical novelty detection (process/endpoint/listener/transport) | ✓ | ✓ |
| Kernel-backed connect/process/driver telemetry | Sysmon + native `sd-kernel-events` producer | bpftrace/eBPF |
| Per-flow upload/download byte measurement | IPHLPAPI EStats | eBPF syscall accounting |
| Bounded single-packet structure evidence | opt-in `pktmon` path | passive AF_PACKET ring |
| Running-process integrity (Authenticode / package digests / memory maps) | ✓ | ✓ |
| Startup-reconciliation of pre-monitoring state (drivers, endpoints) | ✓ | — |
| SQLite system of record + JSONL forensic export | ✓ | ✓ |
| Optional PostgreSQL fleet mirror (least-privilege ingest) | ✓ | ✓ |
| HijackThis-style manual persistence review | ✓ | ✓ |
| Daily audit summary (firewall diff, persistence diff, open-port exposure, beaconing/exfil heuristics) | full | db-evidence sections |
| System-tray status monitor | ✓ | — |
| Dovecot/Postfix/SpamAssassin mail-delivery reconciliation | — | ✓ |

## How a review actually works

The operating cadence is a daily human+AI review loop:

```bash
# 1. Routine analysis — builds the diveable review queue (classifications are
#    review aids, not verdicts: malware_suspected, trojan_like, telemetry_likely,
#    operational_or_benign, unknown_review, ...)
python routine_analysis.py --db logs/sentineldiff.sqlite --hours 24

# 2. Daily summary — HijackThis-style audit: firewall-rule diffs, persistence
#    diffs, signature audit, open-port exposure classification, correlations
python daily_summary.py --db logs/sentineldiff.sqlite

# 3. Bulk-triage large unknown populations structurally instead of one at a time
python batch_categorize.py /path/to/reports --owned-cidr <your-fleet-ip>

# 4. Drill into anything that survives triage
python investigate.py --db logs/sentineldiff.sqlite --auto
python process_walker.py scan --db logs/sentineldiff.sqlite --event <id>
```

Every actionable carries its own evidence chain, investigation commands, dry-run firewall commands, and rollback commands. Enforcement — when justified — is explicit, reversible, and never automatic:

```bash
python response/firewall_response.py block --target 203.0.113.10 --direction outbound --dry-run   # default
#   ... only after human review:
python response/firewall_response.py block --target 203.0.113.10 --direction outbound --apply --confirm-policy
```

## Getting started — use an AI agent to manage the installation

SentinelDiff is designed to be installed and converged **by an agentic coding
assistant — grok-build or devin — not by hand**. The installation is an iterative
loop, not a one-shot procedure: install, study the host through the system's own
evidence, adapt source and configuration for computer-specific purposes, reinstall,
repeat. An AI agent works the loop orders of magnitude faster than a human because
the loop's raw material is exactly what agents are good at: reading large evidence
volumes, batch-triaging hundreds of review findings, walking processes, and editing
the Python source for machine-specific behavior.

The full methodology lives in **`AGENTS-install.md`** — point your agent at it and
it will know what to do. In brief:

1. **Install** with the platform installer below (idempotent force-copy;
   learned state persists across reinstalls).
2. **Study** — within the first day, run the large-pass review:
   `routine_analysis.py` for classified findings, `batch_categorize.py` to
   compress the (initially large) `unknown_review` mass structurally, and
   `process_walker.py` for read-only deep-walks of whatever survives triage.
3. **Adapt** — most findings resolve to low threat through understanding;
   convert each resolution into permanent taxonomy (classification rules,
   config tuning, occasionally host-specific source improvement).
4. **Reinstall** — the installer is the update path; repeat until convergence:
   a quiet review queue, honest self-noise accounting, and a low-profile secure
   background service.

Expect the first week to be adaptation-heavy and steady state to be cheap —
corrections compound permanently.

## Installation

### Windows

```powershell
pyinstaller --noconfirm --clean --onefile --name sentineldiff --hidden-import psutil --collect-submodules psutil sentineldiff.py
pyinstaller --noconfirm --clean --onefile --name sentineldiff-sysmon-bridge windows_sysmon_bridge.py

# elevated — installs the SYSTEM collector task, Sysmon backend, and tray
packaging\install-windows-service.ps1 -WithSysmonBackend -InstallTray
```

This registers the `SentinelDiff` and `SentinelDiffSysmonBridge` SYSTEM startup tasks under `C:\ProgramData\SentinelDiff`, plus a per-user tray monitor (green/yellow/red collector health, launch control via UAC-separated helpers).

### Linux

```bash
sudo sh packaging/install-linux.sh /path/to/source /opt/anomaly-detection/sentineldiff
```

Installs `sentineldiff.service` (collector) and optional `sentineldiff-ebpf.service` (bpftrace producer). If eBPF cannot attach, the collector continues in portable polling mode and the degradation is visible in backend heartbeats.

### Verify a deployment

```powershell
C:\ProgramData\SentinelDiff\sentineldiff.exe --root C:\ProgramData\SentinelDiff --once --debug   # Windows smoke
python sentineldiff.py --root testfinal --write-baseline --once --debug                          # portable smoke
python investigate.py --db logs/sentineldiff.sqlite --auto                                       # evidence chain
```

## Architecture at a glance

Five deliberately separated evidence layers:

1. **Portable socket/process polling** (psutil) — attribution, context, endpoint enrichment
2. **Behavioral categories** — the novelty unit; recurrence is silent by design
3. **Elevated backend events** — Sysmon/eBPF/kernel-producer JSONL spool, backend-neutral by contract
4. **Bounded packet-structure evidence** — one packet per novelty, truncated, sensitive
5. **Independent cross-checks** — kernel-module enumeration, socket-count reconciliation, self-integrity, process integrity

Storage follows a compact-retention contract: SQLite is deliberately small; before low-value rows are pruned they roll into daily aggregate tables, and verbose evidence lives in compressed rotated JSONL archives. Aggregates prove volume and time bounds; archives supply exact detail; neither pretends to be full packet capture.

## Repository layout

```
sentineldiff.py            collector: categorizer, adaptive polling, SQLite ingestion, integrity
routine_analysis.py        manual human+AI review queue and classification engine
daily_summary.py           daily audit: firewall/persistence diffs, exposure, heuristics
investigate.py             evidence-first single-event investigation
process_walker.py          read-only root-cause walker + manually-selected persistence cleaner
batch_categorize.py        fleet-level structural triage of review backlogs
traffic_review.py          batch traffic reporting incl. svchost service breakdown
windows_sysmon_bridge.py   Sysmon Event Log -> JSONL spool producer
postgres_mirror.py         optional multi-target PostgreSQL CDC fleet mirror
packet_probe.py            bounded single-packet structure evidence
response/                  dry-run-first supervised firewall response (nftables / Defender / simplewall)
packaging/                 installers, systemd units, Sysmon config, sd-kernel-events C++ source
docs/                      architecture and supervised-workflow documentation
AGENTS.md                  operational contract + full technical reference (read this before contributing)
```

## Safety model

- **No autonomous blocking or cleaning.** Candidate generation is machine-readable; enforcement requires explicit `--apply --confirm-policy` after review.
- **Dry-run first, always reversible.** Every response action ships with its rollback command.
- **Evidence is sensitive.** Logs, SQLite, spool, packet samples, and command lines are forensic evidence — treat accordingly, never upload externally.
- **Tamper-evidence ≠ rootkit-proof.** Same-host telemetry can be subverted by a compromised kernel; high-assurance validation is offline memory comparison. The codebase documents its own limitations rather than hiding them.

## Documentation

- **`AGENTS-install.md`** — the installation methodology: the iterative install-improve loop, host-study passes, convergence to a low-profile background service
- **`AGENTS.md`** — the operational contract for contributors (human or AI) plus the complete technical reference: evidence architecture internals, configuration keys, retention contracts, PostgreSQL mirror operations, platform-specific lessons learned
- **`docs/architecture.md`** — architectural detail and trust boundaries
- **`docs/ai-response-workflow.md`** — the supervised investigation-to-firewall workflow
- **`AGENTS-policy-runtime.md`** — runtime analysis operating procedure
- **[`docs/on-agentic-sourced-novel-threat-detection.pdf`](docs/on-agentic-sourced-novel-threat-detection.pdf)** — the philosophical thesis: why categorical, agent-analyzed, per-host novelty detection supersedes definition-file security

## License note

This product includes GeoLite2 data created by MaxMind, available from [maxmind.com](https://www.maxmind.com) (used offline when present; not redistributed in this repository).
