# SentinelDiff installation methodology — the iterative install-improve loop

This file is the installation-side operating contract. Read it before installing,
reinstalling, upgrading, or adapting SentinelDiff to a new machine. It complements
`AGENTS.md` (the development/evidence contract) — this document governs how the
software *arrives and converges* on a host; that one governs how it *operates*.

## 0. The central fact: installation is a loop, not an event

**A SentinelDiff installation will often be re-installed, repeatedly, while the
Python source is being improved for computer-specific purposes.** This is the
normal operating mode, not a failure mode. The correct mental model:

```
install ──► study the host through its own evidence ──► adapt source/config
   ▲                                                         │
   └──────────── reinstall (same path, force-copy) ◄─────────┘
                loop until the host's noise floor is understood
```

Each pass through the loop should leave the installation quieter, more accurate,
and more host-specific than the last. Convergence — not completion — is the goal:
a mature install is one where the daily review queue is small *because the
taxonomy and configuration have absorbed the host's actual behavior*, not because
detection has been weakened.

### Why the loop is structural, not accidental

1. **The installer is already idempotent force-copy.** `install-windows-service.ps1`
   overwrites `sentineldiff.exe`, sources, and config into `C:\ProgramData\SentinelDiff`;
   `install-linux.sh` does the same under `/opt/anomaly-detection/sentineldiff`
   while preserving `baseline/`, `logs/`, and `spool/`. Re-running it with patched
   source is the *designed* update path — there is no separate upgrade procedure.
2. **Baselines and categories persist across reinstalls.** The learned behavioral
   memory (`logs/sentineldiff.sqlite`, `baseline/state.json`, category first-seen
   history) survives source replacement. Reinstalling does not reset what the host
   has learned — it only improves how new evidence is interpreted. This is what
   makes iterative improvement safe.
3. **Machine-specific improvement is expected work product.** Every host has a
   distinct software set, usage rhythm, and noise floor. The classification config,
   custom rules, and occasionally the Python source itself *should* drift
   machine-specifically over the first weeks of operation. Treat that drift as
   tuning investment, not as deviation from the upstream tree — but keep it
   reviewable (see §6 on managing divergence).

## 1. What is install-specific on a host

Before adapting anything, inventory what is machine-local. On Windows
(`C:\ProgramData\SentinelDiff`) the layout separates into:

| layer | contents | disposition across reinstall |
| --- | --- | --- |
| **source mirror** | `*.py`, `packaging/`, `response/`, `docs/`, README/AGENTS | overwritten — deploy improvements here by reinstalling |
| **compiled binaries** | `sentineldiff.exe`, `sentineldiff-sysmon-bridge.exe`, `sd-kernel-events.exe` | overwritten — rebuild then reinstall |
| **machine configuration** | `config.json`, `classification-config.json`, `dovecot-monitor.json` | overwritten by default — **diff first** if host-tuned |
| **learned state** | `baseline/` (state, heartbeat, integrity, backend health, supervisor control) | preserved — do not delete |
| **evidence stores** | `logs/` (sqlite, JSONL, analysis reports), `spool/` | preserved — never delete casually; sensitive |
| **install forensics** | `install-result.json`, `install-run.log`, `task-diagnostics.txt` | historical record of how the install converged |

Linux mirrors this under `/opt/anomaly-detection/sentineldiff` with the same
separation. The important discipline: **configuration is overwritten by the
installer, learned state is not.** Before any reinstall, diff the host's
`config.json` / `classification-config.json` against the source tree and carry
host-specific values forward — either into the source copy or as a documented
per-host overlay (the fleet pattern keeps per-host variants under
`test-runtime/remote-config/` in the development repo).

## 2. The preliminary large-pass study

The loop's engine is a systematic study of the host through SentinelDiff's own
machinery. Run it early — ideally within the first day — and re-run it after
every adaptation. The pass has three stages, each with a defined purpose.

### Stage 1 — routine analysis: the classification engine

```bash
python routine_analysis.py --db logs/sentineldiff.sqlite --hours 24 --limit 5000
```

Intrinsics that matter for the methodology:

- Findings are classified as `malware_suspected`, `trojan_like`, `suspicious`,
  `telemetry_likely`, `operational_or_benign`, `management_sensitive`, or
  `unknown_review` against configurable thresholds
  (`classification-config.json` — default `malware_suspected: 8, trojan_like: 6,
  suspicious: 4` indicator weight). **These are review aids, not verdicts** —
  the methodology depends on treating them as triage ordering, never as proof.
- Every actionable carries its evidence chain, investigation commands, process-walk
  hooks, and dry-run response commands. The output is designed to be *worked
  through*, not just read.
- `unknown_review` is the iteration queue: entries land there when the
  classification engine lacks the structural knowledge to explain them. A healthy
  converging install shows `unknown_review` shrinking across passes — not because
  entries are suppressed, but because each pass's research becomes permanent
  taxonomy.

### Stage 2 — batch structural categorization: compressing the unknown mass

```bash
python batch_categorize.py /path/to/actionables-reports \
    --owned-cidr <every operator/fleet address> \
    --emit-rules batch-rule-proposals.json
```

When `unknown_review` is large (hundreds of entries is normal on a fresh host),
do **not** review one at a time. The batch categorizer decomposes every finding
into structural axes — process class (`os_service`, `package_manager`,
`admin_tooling`, `script_interpreter`, `application`, `unattributed`), inferred
vendor, target organization family (GeoLite/IPtoASN allocation owner), transport
semantics (`web_tls`, `dns`, `ntp`, `database`, `ephemeral`, ...), and behavior
flags — then assigns a compositional category with machine-readable rationale.

Expected outcome on a typical host: 95%+ of the unknown mass resolves into
structural explanations (`vendor_aligned_service`, `cdn_content_delivery`,
`legacy_name_service_noise`, `os_platform_service`, ...). The valuable residue:

- `uncategorized_residual` — the true iteration queue. Each residual is a research
  task: identify the principal, determine its purpose, and either extend the
  taxonomy or accept it as reviewed-known.
- `unattributed_transient` and dual-use categories
  (`admin_operations_tooling`, `interpreter_execution_review`) stay visible by
  design — structural understanding is not a benign verdict.
- `--emit-rules` proposals are written **disabled**. Adopt them into
  `classification-config.json` only after manually verifying the underlying
  evidence, and prefer process/target-anchored rules over port-only ones.
  **Always pass every operator-owned address as `--owned-cidr`** — fleet-internal
  management traffic must categorize as `fleet_infrastructure`, not hostile.

### Stage 3 — process walking and decompilation study: driving residuals to ground

For entries surviving batch triage, `process_walker.py` is the deep instrument:

```bash
python process_walker.py scan --db logs/sentineldiff.sqlite --event <id>
python process_walker.py scan --exe /path/to/binary --process-name name.exe
python process_walker.py scan --from-actionable logs/analysis/latest-actionables.json --index 0
```

The walk is read-only and combines live process lineage, executable
hash/section mapping, embedded strings extraction (URLs, IPs, domains, registry
keys, paths — with file offsets and virtual addresses), optional objdump/capstone
disassembly context, and startup-trigger discovery. **The scanner never executes
the suspect binary.** Static extraction is evidence for understanding, not a
malware verdict — full decompilation remains external-tool territory.

The study loop for each residual:

1. walk the process → identify vendor, purpose, launch provenance;
2. corroborate against backend telemetry (Sysmon/eBPF/kernel-producer rows);
3. reach a determination — most entries resolve to **low threat level** through
   understanding: identified vendor software doing vendor things, OS services in
   documented behavior, operator tooling (including, on development machines,
   the AI-agent tooling itself — expect it and taxonomy it);
4. convert the determination into permanent knowledge: classification rules,
   trusted-category flags, or documented acceptance — so the entry never
   consumes review time again;
5. entries that *don't* resolve stay visible. A residual that resists
   understanding after honest study is exactly what the system exists for.

## 3. Extrapolating behavior across software sets

The methodology is deliberately generic — it is a function of the *machinery*,
not of any particular host's software inventory. The transferable expectations:

- **Every host's first-pass `unknown_review` is large and mostly benign.** The
  mass consists of vendor update/CDN traffic, platform service noise, and the
  operator's own tooling. Expect compression ratios above 95% from batch
  categorization on any normal workstation or server.
- **The composition varies; the axes don't.** A gaming machine yields
  launcher/updater noise; a server yields service-role traffic (web, database,
  mail); a development machine yields interpreter/agent/tooling churn. The
  structural axes (process class × vendor × target family × transport) absorb
  all of them — which is why the taxonomy iterates rather than the verdicts.
- **Machine-specific code adaptation is sometimes required, not just config.**
  Examples of legitimate per-host source work: attribution edge cases from
  unusual process-spawning software, noise suppression for a host-unique
  amplification loop, timing tuning for hardware constraints. This is the
  "improving the python code for computer-specific purposes" the loop exists
  for — see §0. Signs that config is insufficient and source work is justified:
  the same noise shape survives rule-based classification, attribution produces
  impossible composites (pid-reuse collisions under heavy short-lived process
  churn), or a host-unique telemetry source needs ingestion.
- **Corrections compound.** Each adaptation — rule or code — permanently reduces
  every future review. The economics of the loop front-load effort: the first
  week is expensive, steady state is cheap.

## 4. Convergence target: the low-profile secure background process

The loop's end state for the installed service:

1. **Low resource profile.** Adaptive polling quiet-state intervals, write
   coalescing, backend-aware duty cycling, and retention pruning should make the
   service invisible in normal resource monitoring. If a host-specific amplifier
   (a chatty application, a polling loop, self-generated noise) keeps the
   collector busy, that is a loop item — fix by adaptation, not by disabling
   evidence collection.
2. **Quiet review queue.** Daily actionables in single digits, dominated by
   genuinely novel events rather than unexplained recurrence. `unknown_review`
   small and shrinking.
3. **Self-noise accounted.** The service's own footprint (polling subprocesses,
   bridge activity, analysis runs) is suppressed or taxonomy-absorbed — never
   silently dropped, always honestly accounted in heartbeats/counters.
4. **Secure posture preserved.** Evidence stores permission-restricted; service
   running with the minimum privilege its backends require; control surfaces
   (pause/stop) access-controlled and audited; integrity baseline current after
   the final reinstall (`--integrity-baseline` — required, or the collector
   correctly reports its own update as tampering).
5. **Recovery-capable.** The installation can be rebuilt from the source repo
   plus the documented per-host config overlay; learned state is backed up or
   accepted as reconstructable.

## 5. The reinstall procedure (each loop iteration)

Windows:

```powershell
# 1. build improved source
pyinstaller --noconfirm --clean --onefile --name sentineldiff --hidden-import psutil --collect-submodules psutil sentineldiff.py
# 2. diff host config against source; carry host-specific values forward
# 3. elevated reinstall (idempotent force-copy; preserves baseline/logs/spool)
packaging\install-windows-service.ps1 -WithSysmonBackend -InstallTray
# 4. rebuild integrity baseline — mandatory after every binary/source change
C:\ProgramData\SentinelDiff\sentineldiff.exe --root C:\ProgramData\SentinelDiff --integrity-baseline
# 5. verify: service running, heartbeat fresh, no self_integrity events
```

Linux: `sudo sh packaging/install-linux.sh /path/to/source /opt/anomaly-detection/sentineldiff`
then restart `sentineldiff.service` and verify heartbeat. Same config-carryforward
and integrity-baseline discipline.

## 6. Managing divergence honestly

- Keep machine-specific adaptations visible: commit host-configured rule changes
  to a per-host branch or documented overlay rather than silently editing the
  deployed copy. The development repo is the source of truth for code; the host
  is the source of truth for what the host needs.
- When a machine-specific improvement is genuinely generic (noise suppression
  for common software, attribution hardening, performance fixes), upstream it —
  the next host benefits.
- Never adapt by weakening evidence collection to reduce noise. The loop's
  legitimacy rests on adaptation-through-understanding: suppress with honest
  accounting, classify with rationale, or fix the amplifier. If a noise source
  cannot be honestly absorbed, it stays visible — that is the system working.

## Uninstallation

`packaging/uninstall-windows.ps1` (elevated) and `packaging/uninstall-linux.sh`
(as root) mirror their installers exactly: stop the service through the audited
control channel, unregister the scheduled tasks / systemd units, kill residual
processes, remove the tray shortcut and the deployed code. Removal is
**file-list based, never recursive-force**: every file is enumerated and
unlinked individually (auditable in the output log), directories go bottom-up
non-recursively so a deletion failure can never hide a surviving subtree, and
the Linux script refuses obviously dangerous roots (`/`, `/usr`, ...). Two
decisions are explicit operator choices, never defaults:

- **Evidence**: `baseline/`, `logs/`, `spool/` are forensic evidence and are
  preserved unless `-Purge` / `PURGE=1` is passed. A preserved evidence tree
  means a later reinstall resumes with full continuity — uninstalling the code
  is reversible, purging the evidence is not.
- **Sysmon** (Windows): a shared Microsoft component that SentinelDiff merely
  configured; left installed unless `-RemoveSysmon` is passed.
- **firehol/firewall rules** (Linux): host-level configuration from the
  supervised firewall response, outside the uninstaller's scope; review
  separately if the response was ever activated.

