# UPS Control — product goal, feature parity and release roadmap

## Destination

Build a maintainable modular UPS controller with useful feature parity with [ffind-dev/pve-ups](https://github.com/ffind-dev/pve-ups) for standalone Proxmox and non-HA clusters, plus stricter isolation and durable shutdown authorization. Reference baseline v4.5.1, commit 8dd55a38f224dedef2129599ce88135f8a807d82. This is a functional comparison, not a requirement to replicate its transport or implementation. Verify upstream documentation/source when expanding compatibility. Previous estimates (~85% of intended non-HA feature coverage at 32 development commits) were qualitative; do not equate feature coverage with release readiness.

Success means an operator can install the appliance on dedicated Debian 13, enroll hosts with minimal changes, configure UPS/node/cluster dependencies, simulate outage behavior, monitor live and historical telemetry, receive optional notifications, and safely update or remove the appliance. During an outage, power protection must remain reliable even if the website, optional services, storage or external network fail. A confirmed ACK is not proof of actual poweroff.

## Architecture

```text
UPS feeds (read-only SNMP / future read-only adapters)
  -> monitor identity, validated normalized telemetry
  -> scoped decision engine + durable incident/target leases
  -> stages / coordinated guest barrier / native transport
  -> restricted SSH receiver on each Proxmox node

Authenticated HTTPS UI -> constrained root broker -> fixed monitor actions
                       -> optional one-shot manual worker
                       -> optional signed maintenance service
Monitor -> bounded history queue -> SQLite (no power authority)
        -> local nonblocking event socket -> isolated notification UID
                                      -> explicitly approved TLS endpoints
```

Single active controller outside any protected coordinated cluster. Prefer dedicated small PC or VM independent of the cluster power path. No general shell or broad API tokens, no automatic quorum changes. Required TLS, identity pinning, default-deny egress, separated accounts, independent signing, minimal host footprint and recoverable updates. Module authoring sources bundle deterministically into existing isolated core/web deployment; optional processes separate. No HA, Ceph, ntfy, multi-active controllers or multi-site failover in the current target.

## Feature comparison and completion definition

Status labels: **Candidate** = implemented in draft source (may be tested offline); **Partial** = foundation present but parity/integration incomplete; **Pending** = not implemented; **Deferred** = outside approved target. No entry implies physical acceptance.

| Capability | Target status at 469fe014 |
|---|---|
| Multiple standard SNMP UPS devices, charge/runtime/time/recovery and per-UPS overrides | Candidate |
| Per-node policy, redundant AND/OR power assignments | Candidate |
| Standalone/cluster inventory, manual controls, staged non-HA shutdown | Candidate |
| Scheduled health and fresh arming checks | Candidate; improve diagnostics |
| Durable incident and delivery records, bounded readiness retry and v1 override | Candidate |
| Receiver expiry/idempotency/no downgrade | Partial: v2 client/helper/preflight, migration pending |
| Coordinated deadline and verified guest barrier | Candidate; independent stage-wide budget partial |
| Async manual execution and live progress | Partial: optional worker source, systemd acceptance pending |
| Power dependency/sequence view | Candidate basic; improve live visual detail |
| Email and HTTPS notifications | Partial: isolated sender, provisioner, status/test; real endpoints and lifecycle pending |
| Signed browser updates | Partial: trusted console staging/provisioner; release signing and lifecycle pending |
| Telemetry database, graph ranges, CSV | Candidate; graph zoom, raw export and retention diagnostics pending |
| Configured-topology outage simulation | Candidate; transport/guest fault scenarios pending |
| Recorded outage replay | Partial: observation timeline only; decision/delivery replay pending |
| APC PowerNet/CyberPower vendor drivers, autodetection | Pending |
| Read-only NUT | Pending |
| External read-only monitoring API | Pending beyond current authenticated local telemetry |
| Safe configuration export/import, integrated help, setup wizard | Partial/pending |
| Localization | Pending, lower priority |
| HA/Ceph/multi-active/multi-site/ntfy | Deferred/excluded |

## Milestones and gates

## Active audit-driven milestone — incident coordination (takes precedence)

Codex completed a partial independent audit at 5b19a65b (43 commits). Read the original [audit report](CODEX-AUDIT-V1.0.3.md) and the authoritative [remediation tracker](CODEX-REMEDIATION-V1.0.3.md) before implementing anything. Four reproduced High findings H-01 through H-04, four Medium, one Low; no Critical confirmed, not exhaustive. The current code baseline is 68691aaeb366534c577cdd2b60bfbbe620529b89 (46 commits); changes #44–#46 are outside the audit and do not close these findings. CI at import: pull_request run 49616148623: completed/success; push run 49616134329: completed/failure.

Immediate implementation order: H-03 shared incident reconciliation (L-01 coordinator extraction), H-02 scope-specific recovery, H-01 independent contention scheduling, H-04 durable unresolved evidence, M-02 restart ownership, M-03 final barrier acceptance. Physical acceptance blocked until P0 verified. Further migration/UI/optional feature expansion temporarily subordinate to this milestone. Continue production-intended code and existing CI, no fixture-only detours; independent reproduced scenarios remain acceptance criteria. Keep PR #7 draft and production unchanged.



### P0-A — Shutdown correctness and receiver migration (in progress)

Post-audit checkpoint: actual console-to-console maintenance and migration commands added, not a fixture-only tranche. Controller begins against matching installed candidate, existing locks/idle/disarmed/fresh utility, pins and route, stores digest-bound ticket and persistent fence; host console adapter uses actual managed paths, exact reviewed bytes, key revocation, drain checks, effective v1/v2 local policy, durable backup and phase journal, explicit rollback or untouched inspection; controller finalization requires trusted host receipt and two actual read-only pinned SSH verifications, updates protocol/revision atomically and leaves protection disarmed. Ticket/receipt are operator-mediated, not signed remote attestation; independent confirmation of active fence and resolved remote jobs is mandatory. No general remote root channel. Console tools are run from reviewed checkout, not yet bundled into installer/menu; no live execution or production promotion. Existing CI retained; no additional fixture-only tests per owner direction. Commit 44 full CI failed one existing stage default case (KeyError deadline); corrected to existing 180s default in authoring source and bundle. Codex pinned 5b19a65b; new code requires review and test-environment acceptance.

Post-Codex-audit-checkpoint P0: fixed actual controller SSH transport rejecting generated v2 capability and power wires. Closed version-specific allowlist permits exact bounded v2 wire only on v2, keeps harmless v1 capability denial probe, refuses legacy power verbs for v2 and no downgrade. Real controller transport exercised with mocked subprocess. Added cumulative monotonic stage windows from batch decision start; native stage cap 36s, parallel coordinated stage cap maximum configured guest deadline plus 36s; late/queued stages expire without a send, native subgroups keep their own short window, coordinated final/emergency window cannot extend stage cap, manual native cluster is bounded and normal cluster preflight checked. Five new stage tests and two transport tests. Still pending: age-adjusted per-feed runtime tightening for native stages and final transport reserve/clock edge review; no change to policy for zero or unknown battery estimate. Codex audit stays pinned to 5b19a65b (43 commits, both exact-head CI green). New changes are separate, unmerged, full CI pending, no live actions.

P0 pre-journal recovery and ledger diagnostics: fixture-only explicit abort acquires controller and host locks, requires no host journal, exact untouched v1 files and matching optional orphaned backup, verified drain/policy and independent v1 check, consumes the old controller revision and keeps disarm. No backup or ledger deletion. Five additional rehearsal tests. Candidate v2 ledger exposes capacity, remaining entries, 80% warning, full and unresolved counts via local verifier; stricter timestamp range and write count validation. Three protocol tests cover full-ledger refusal after expiry, duplicate ACK without execution, warning and corrupt timestamps. No automatic expiry eviction, no live console activation, and no rotation/reconciliation CLI yet. Full CI required; no deployment.

P0 integrated migration rehearsal: private disposable controller and host trees exercise the actual lease, local preflight, generated v1/v2 artifacts, filesystem adapter and host phase journal together. Exact reviewed configuration is durably snapshotted and bound to the fence. Explicit finish verifies matching terminal host phase and independent read-only callback, atomically selects the protocol with a distinct configuration revision, preserves disarm, and releases the fence only after a second verification. Interruption after configuration publication is resumable without replaying migration; explicit rollback under the fence preserves the v2 ledger. Seven new integration tests cover success, denied verification, partial stage, interrupted selection, rollback, drift/utility loss and wrong phase. No CLI, real host writes, network or actual privilege probes. Local proof only; actual cross-host attestation, remote operation drain, orphaned pre-journal recovery, ledger lifecycle and disposable VM remain pending. No runtime version or release-channel change.

P0 controller maintenance review and exclusion: candidate console read-only preflight checks disarmed exact revision/enrollment, existing exclusive broker/controller lease, no pending removal/fence/manual/update authorization or unresolved shutdown journals, fresh utility for every UPS, and safe bounded records. Accepted historical ACKs are not physical proof; separate host/remote-job reconciliation remains mandatory. Strictly refuses unresolved/legacy journal formats until a safe reconciliation workflow exists. Candidate console updater checks fence before opening egress and at upgrade preflight, signed browser stage/authorize/apply checks fence, and controller removal recovery refuses while fenced. Nine new fixture tests; full CI pending. No activation or clearing command, no live deployment. Existing older installed utilities are unchanged; never use them to bypass the candidate fence.

P0 controller maintenance fence: persistent presence (including malformed/dangling marker) blocks shared/exclusive shutdown target acquisition and final guarded power sends, web configuration/power actions, async manual worker, and console enrollment. Read-only web status exposes the fence boolean. The standalone writer primitive acquires existing management then controller shutdown lock inodes exclusively, persists a revision/enrollment/artifact-bound record, and refuses automatic or mismatched release. Seven regression cases cover actual bundled dispatch gates, contention, crash persistence, failed guard, invalid record and unsafe lock. No live activation CLI yet: actual root console adapter must verify disarmed configuration, queued/uncertain operations, existing lock ownership, host recovery and updater/removal exclusion before invoking the writer; no live changes. Runtime bundles and installer pins updated; exact-head CI required.

P0 v2 local policy verifier: read-only console tool for a staged (key revoked) or restricted-key-present candidate. Checks host pin, controller-key pin when enabled, exact generated bytes/modes, existing SSH effective policy with local address, locked account, exact sudo inventory and positive/negative list-only permission probes, ledger shape/count and host NTP. No power command is executed or sent; no changes to SSH/sudo or ledger. Eight mocked-policy tests, full CI pending. Not migration authorization, controller interlock, root-operation drain proof or real SSH acceptance. Do not use legacy power commands as a remote probe on an unverified receiver. Baseline exact-head commit 3f364bca push 49608951585 and PR 49608965464 completed successfully.

P0 migration filesystem tranche: concrete private disposable host-tree adapter uses the actual managed relative paths and generated receiver artifacts. Binds exact original bytes/modes and candidate hashes to an enrollment digest; persists backup, revokes the key before changes, atomically replaces the existing sudo rule (never two rules), checks ownership/link/mode, requires guard/drain/verification callbacks, restores original files without deleting the v2 ledger. Eight regression cases cover real temporary-file transitions, partial stage rollback, denied checks, tampering, unsafe links and live-root refusal. Full CI required. Live host adapter, controller interlock, real SSH/sudo and removal still pending; the fixture deliberately refuses / and has no CLI. No runtime or production changes.

P0 receiver migration sequencing tranche: added a standalone, non-deployed migration coordinator with private fsynced phase journal, nonblocking exclusive lock, explicit identity-bound rollback, and ordered backup/revoke/drain/stage/verify/enable callbacks. Five local tests use an inert host adapter and real temporary files; interruption scenarios do not replay migration. The actual host filesystem/SSH adapter, controller maintenance lease, safe re-enrollment/removal, ledger reconciliation and disposable VM tests remain mandatory. No runtime bundles, installer pins, live hosts or production channel changed.

- Implement transactional v2 host migration, rollback/removal and private ledger lifecycle. Require exact existing managed enrollment, pinned host identity, synchronized clocks, no active operation; revoke access before privilege changes and verify no active sessions; retain console recovery. No automatic conversion or v1 downgrade. Explicit controller selection binds enrollment identity/revision and disarms protection. Add real forced SSH/sudo tests on disposable environment with stubbed power backend; prove old verbs rejected, expiry and duplicate safety, interrupt at each transaction boundary and recover.
- Verify TTL/skew, clock jumps, ledger full, file ownership, symlink/hardlink rejection, durable intent and ambiguity after timeout/reboot. Never clear ledger to force replay. Review bounded retention without allowing expired ID reuse.
- Extend absolute monotonic deadlines across all independent/staged batches and transport, including lock waits, retries, fresh reading age, controller-last ordering and no budget extension. Differentiate expired, not sent, accepted and uncertain. Explicit emergency fallback only as reviewed; no forced quorum or automatic unsafe degraded path.
- Preserve requested initial + two readiness retries spaced 2 seconds, manual double confirmation, v1 explicit Send Anyway only for readiness; v2 clock requirement stays until safe alternative is approved.
- Audit concurrent manual/automatic operations, receiver inventory revision changes, leases and interruption; keep monitor polling while workers run.

Acceptance: exact-head unit/integration/negative tests; explicit fault injection for expiry during waits, concurrent access, power-off request timeout, inventory change, preflight failure and service restarts; no live host commands during automated testing.

### P0-B — Deployment and security readiness

- Integrate optional provisioning/remove/reconfigure/rollback for sender, manual worker, signed updater; preserve core firewall and secrets. Actual TLS success/failure, queue persistence and sender UID network-denial tests. No broad DNS or Internet access; endpoint pinning and hostname verification.
- Installer/updater migration from supported legacy and v1 versions; backup/restore and interrupted migration rollback must leave protection off, never silently arm. Validate version, immutable revision, owner-controlled Ed25519 signature and increasing sequence. No generated production private key or user secrets committed. Guard maintenance during outage, stale telemetry, armed state, active shutdown or pending operation. Resolve partial state through explicit trusted console workflow.
- Audit browser CSRF/origin/auth/revision, cancellation and stale form handling, management allowlist lockout, TLS, broker action scope, privileged file paths, unit lifecycle, updater integrity and host cleanup. Restrict GitHub main with owner-approved protection/required regression; verify exact candidate then exact main after authorized merge. Do not weaken checks to install.
- Add repeatable disposable Debian 13 VM and Proxmox stub acceptance scripts/checklists. Run independent Codex audit with findings and fixes tracked. Require authorized physical validation before production promotion.

Acceptance: fresh install/update/remove and fault injection across all services; independent audit findings resolved or explicitly accepted by owner; no unexpected rearm, privilege expansion, stale authorization, or network access.

### P1 — History, simulation and operator experience

- Record decision inputs (validated normalized readings and applicable policy revision), durable intent, stage/guest barrier and delivery outcomes with stable event codes, operation IDs and timestamps. Preserve unknown gaps and actual vs simulated evidence. Bounded retention and query cost, no secret data or critical-path database blocking.
- Read-only replay of recorded events and policy snapshots; distinguish original observed outcomes from a new simulation. Expand simulator for multiple outages, missed readings, battery depletion, clock/communication and receiver failures, recovery and stage budgets with mocked transport. Never invoke real power-changing paths.
- More useful history charts, zoom and time range, raw/aggregated CSV with explicit limits, storage health, incident reports. Live stage/node/guest progress, dependency diagram, countdowns and clearer diagnostics. Maintain compact dashboard, settings tiles, grouped clusters, refresh-on-details/events, red removal controls, confirmation UX and responsive themes.
- Safe redacted export/import and backup restoration with schema checks, never import armed state; scoped authenticated read-only monitoring API with bounded response/rate and no power authority. Setup wizard, integrated help and operator documentation.

Acceptance: reproducible replay against stored fixtures, no transport/state side effects in simulation, authenticated history/CSV/API, database full and service-down tests do not delay protection, desktop/mobile browser tests, no sensitive data in exports.

### P2 — Hardware parity

- Driver modules for RFC1628 (existing), APC PowerNet, CyberPower and optional NUT read-only. Verify vendor MIB/OID semantics, units, status/source, invalid/sentinel values and scale; explicit selected driver and safe detection with read-only probes, no untrusted arbitrary OID command injection. No SNMP SET or NUT power commands. Never silently translate unknown to utility.
- Keep standard SNMP path stable for Eaton 5PX and other supported models. Prefer modern SNMPv3 auth/privacy when supported; legacy MD5/DES compatibility explicit warning. Validate input, output, charge, runtime and load with fixture and real read-only equipment tests; avoid extra polling blocking shutdown. Add setup guidance and compatibility matrix; localization optional.

Acceptance: vendor fixtures from verified MIBs, normalized contract tests, real read-only samples, incorrect detection and fallback tests, firewall scoped ports only.

### Release and long-term maintenance

Version labels are planning targets, not promises. Draft v1.0.3 spans reliability/optional services/history/simulation work; determine version/migration sequence during release review, not during feature work. Candidate roadmap may be split into smaller releases if the owner approves. Production stays on current pinned channel until all relevant P0 gates and owner acceptance are met. No automatic merge/deploy in development.

Final gates: exact-head regression (checksums, bundle parity, receiver negative tests, storage, notification, signing, installer/updater, firewall, migration, production HTTPS browser), independent Codex security/reliability audit, authorized physical non-HA cluster tests (including UPS outage/recovery, ordinary and late guests, external controller, BMC confirmation), reviewed install/update/rollback/remove guide, owner signing and release approval. Document real test results separately from mock results.

## Known unresolved risks and decisions

- V2 console transaction adapters now exist; actual installed migration and interrupted rollback remain unaccepted (R-03). Existing hosts retain v1 until explicitly migrated. V2 readiness override intentionally unavailable. Controller-side deadline cannot revoke OS-accepted power request.
- Native fallback and independent stages do not yet implement a full shared hard budget. Acknowledgments are not physical evidence; stage completion is delivery, not guaranteed host off.
- Optional worker holds existing broker mutation lock; only narrow read-only actions continue during work. Live systemd lifecycle and unresolved job recovery need testing.
- Notification socket ingress is best-effort; queued events durable, ambiguous transmissions not blindly retried. Optional service config console-only.
- Signed maintenance uses independently supplied CI receipt, not automatic fetching. Candidate durable replacement, rollback and pre-plan recovery are implemented; live crash/reboot, bootstrap compatibility and key lifecycle remain open (R-04). No production key generated.
- History sampled/downsampled, bounded retention; observation timeline not full historical replay. Simulator assumes instant accepted intent. No actual outage/receiver timing prediction.
- Prior CI encountered deadline mock mismatch, mobile sticky-header overlap, intermittent confirmation cancellation request-count failure, standalone async import error. Fixes committed; rerun exact head and do not dismiss recurring failures.
- Main was previously observed unprotected; verify current rules and obtain owner approval for changes. Never expose lab IPs/credentials/private keys in public source or handoff.

## Documents

[Active handoff](../ai/ACTIVE-HANDOFF.md) | [Chronological development log](../ai/DEVELOPMENT-LOG.md) | [Receiver migration](RECEIVER-V2-MIGRATION.md) | [Optional services](OPTIONAL-SERVICES.md) | [Security](SECURITY.md) | [Validation](VALIDATION.md) | [Cluster shutdown](CLUSTER-SHUTDOWN.md) | [Local appliance](LOCAL-APPLIANCE.md).

## Current pre-release candidate acceptance gate
See NEXT-AUDIT-CHECKPOINT.md for the latest finding-by-finding implementation and acceptance matrix, and UPS-RUNTIME-COMPATIBILITY.md for the supported telemetry contract. Historical milestones in this file are progress records. Receiver archival, explicit unresolved disposition, trusted bootstrap transition, update recovery, pending index and effective security diagnostics are now implemented as candidates, not released or independently accepted. Physical R-03/R-04/R-05, actual long-duration scale/soak and exact-head independent regression remain open.


## Owner deployment baseline — 2026-12-15

Support at least 20 concurrently configured UPS devices and 32 Proxmox targets. New configurations default to 14 days of history; existing explicit settings are preserved. A complete 14-day minute-resolution dataset needs 403,200 samples (403,220 including both endpoints); five-second transition sampling can require 4,838,420. Bound the shared SQLite history to 6,000,000 rows and 1 GiB of database pages, separately from WAL and authoritative shutdown evidence. Optional telemetry must never block protection. Validate real 20-device polling, transition-heavy retention, oldest-per-device history, all graph windows, sustained writes, database and WAL growth, disk pressure and restart recovery before claiming the operational baseline. No automatic deletion of unresolved incident or receiver evidence. Keep the 1-second history query budget and report dropped samples and actual retention; larger capacity is not a guarantee during storage failure.

Third audit: [exact checkpoint report](CODEX-AUDIT-3-V1.0.3-7674d338.md). Development priorities: H-07 runtime quantization, H-08 coordinated minimum budget, M-10 bounded legacy discovery, storage refusal semantics, M-11/M-12 diagnostics, production installer/receiver lifecycle, signed update recovery, backup/export and deployment documentation. Complete implementation before requesting another independent audit; no merge, release promotion or live shutdown without owner acceptance.

History storage isolation: optional SQLite writes stop when the shared filesystem has under 256 MiB of available space or fewer than 512 free inodes (where reported), before the existing incident admission reserve. Check on opening and on every write batch. WAL has best-effort 16 MiB post-checkpoint size target, not a hard limit; page limit remains independent. Read-only history remains available, writer reports dropped samples, and telemetry failure does not disable protection. Recommend at least 4 GiB available data-filesystem capacity for the 20-UPS baseline plus independently monitored incident evidence and backups; larger historical/incident inventories require additional space. No emergency record is automatically evicted.

Legacy evidence scalability (M-10): process-local Linux inotify generation invalidates negative manual-history discovery on relevant file writes/renames/deletion, directory replacement, watch loss or overflow. No permanent negative cache, positive evidence and active automatic latches are still read under target leases, restart forces a fresh scan, unsupported watch falls back to uncached scan. Initial discovery remains proportional to archive size; measure 1k/10k/50k archives. Never restore the state directory while services are active; stop controller/monitor/manual and update jobs first. Verify supported local filesystem semantics in installed acceptance.

Configuration recovery candidate: offline same-inventory redacted policy export, digest-bound plan/apply from local private browser backup or JSON, existing maintenance locks, no key/credential/trust/state rollback and no rearm. Full VM disaster recovery remains independent and requires current receiver evidence reconciliation.

History steady-state write scalability: maintain a transactional SQLite row counter using insert/delete triggers and conflict-update semantics; rebuild from actual rows at writer startup, including older databases. Read diagnostics use a consistent snapshot and indexed extent queries. This eliminates the repeated full-table count from each normal write while preserving pruning, hard row bounds, rollback and read-only legacy compatibility. Measure installed startup and long-duration write/reader latency before acceptance.

Incident capacity visibility: the dashboard reports available bytes/inodes and ready/low/critical/unknown headroom, and fresh arming refuses critical or unknown storage. An armed installation explicitly warns if storage admission may be blocked; it is not silently disarmed. Existing dispatch headroom and nonrenewable battery/stage deadlines remain unchanged. A storage failure during an outage can still prevent safe durable dispatch; no unjournaled shutdown, deadline extension, or automatic evidence deletion is permitted. Monitor filesystem capacity independently and preserve emergency power options.

MS-04 simulation extension: up to twelve offline synthetic phases, contiguous battery elapsed time across phase boundaries, explicit per-target injected outcomes (web selects an outcome per phase). The simulation intentionally holds each injected outcome until recovery and does not model actual transport, retry timing, guest/quorum barriers or retained deadline execution. No physical command or authorization is produced. Full historical decision replay is still separate work.
