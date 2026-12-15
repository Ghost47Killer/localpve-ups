# UPS Control — active development handoff

**Current work is a draft candidate, not an approved release.** This document supersedes the older chronological status notes, preserved in [DEVELOPMENT-LOG.md](DEVELOPMENT-LOG.md). For the complete destination and acceptance plan read [PROJECT-ROADMAP.md](../docs/PROJECT-ROADMAP.md).

## Start here

- Repository: Ghost47Killer/localpve-ups
- Integration branch: main, last verified commit 6c739f8aa093df622848e8948ed00ab49d17da4c (runtime v1.0.2 development).
- Working branch: dev/v1.0.3-reliability; draft PR #7: https://github.com/Ghost47Killer/localpve-ups/pull/7
- Last code checkpoint before audit import: 68691aaeb366534c577cdd2b60bfbbe620529b89 (46 commits before audit documentation).
- Production channel remains v0.5.4, commit 2a97fdf4d77d97263c0333dd11bb4cae131fcd46, run 49164291676. Do not change release-channel.json, runtime version or release pins merely because the branch is called v1.0.3.
- Last verified complete green development regression and Codex audit checkpoint: 5b19a65b5e24547b8796d5abfd71298f0b8bcf07, https://github.com/Ghost47Killer/localpve-ups/actions/runs/49612886008 (push and PR passed).
- Last code checkpoint regression at audit import: pull_request run 49616148623: completed/success; push run 49616134329: completed/failure. Recheck exact current head; do not claim green from another SHA.
- Reference project: https://github.com/ffind-dev/pve-ups (comparison baseline v4.5.1 / 8dd55a38f224dedef2129599ce88135f8a807d82). Reverify upstream before claiming current parity. We seek equivalent useful non-HA features, not identical internals or wholesale copying.

## Goal and boundaries

A single active, dedicated Debian 13 controller (VM outside the protected coordinated cluster or small physical PC) that monitors multiple UPS feeds and safely shuts down standalone Proxmox hosts and non-HA clusters. Minimize host modifications. Preserve restricted SSH, individually pinned Ed25519 host keys, per-enrollment keys, fixed sudo commands, required HTTPS, authenticated/CSRF-protected web UI, separated service identities and default-deny network policy. Do not change quorum, cluster membership, HA, Ceph or SSH daemon configuration. No ntfy; multi-active controller failover and multi-site are deferred. Keep manual shutdown and arming password-free for the authenticated admin with explicit confirmations; password required to disable protection. No live power actions or production deployment without separate owner authorization.

## Current implementation inventory (source candidate, not field-tested)

| Area | State at code checkpoint |
|---|---|
| UPS policies | Multiple RFC1628 SNMP v1/v2c/v3 devices; charge, runtime, elapsed battery, confirmed samples, communication-loss handling, recovery; per-UPS override and explicit node charge/runtime precedence; AND/OR assignments. Legacy defaults preserved. |
| Shutdown | Durable per-node intent/outcomes, target/controller leases, three readiness probes (2 s gaps), single power-changing send, restricted native same-outage extra attempt only for definite readiness failure, v1 Send Anyway with single-use offer. No replay of ambiguous sends. |
| Cluster | Non-HA coordinated guest-first ordinary/late guest phases, verified barrier and parallel host shutdown; independent clusters and stages 1–8, controller host last per batch; explicit native fallback, Hold default. |
| Deadline | Guest and final coordinated poweroff windows, nonblocking enrollment lock, monotonic checks and 36 s maximum final transport budget; independent/native whole-stage deadline still incomplete. Explicit emergency fallback can use a bounded window from preflight start when battery estimate is exhausted. |
| Health/UI | Scheduled read-only receiver/cluster checks (default hourly), fresh UPS test before arming, grouped dashboard, compact tiles, live journals and dependency/sequence preview, event categories, Testing Center, mobile confirmation cancellation hardening. |
| History | Opt-in SQLite WAL, 1–90 days, 250k rows total, 60 s samples plus source transitions, bounded background queue, graphs/CSV six fixed windows; missing data unknown; recorded observations timeline, max 512 changes. CSV downsampled, not full raw export or historical decision replay. |
| Simulation | Synthetic three-phase configured-topology simulator shares live scoped planner, no live network or power action; models intent and assumes accepted delivery, not actual guest/receiver behavior. |
| Notifications | Isolated optional UID/socket/sender, durable bounded queue, SMTP TLS/STARTTLS and HTTPS pinned address with hostname verification, root-owned endpoint allowlist, Settings redacted counters/test (password and 60 s cooldown). Console provisioning/disable implemented; live delivery and removal not validated. |
| Updates | Owner Ed25519 signature, exact commit/CI receipt/sequence/hash validation, private staging, guarded Settings Update, single-use authorization, fixed service, disarmed and utility-power gates. Console provisioning only, owner key not created; live lifecycle/recovery pending. |
| Async manual | Optional fixed systemd worker, durable two-minute revision-bound authorization, one use, recheck, no replay, progress. Existing synchronous path retained if not provisioned and no unresolved state. Actual systemd lifecycle pending. |
| Receiver v2 | Closed request expiry (max 30 s, client normally 15 s), clock tolerance, fsynced intent ledger, duplicate/collision/uncertain handling, explicit controller protocol selection and ACK without downgrade, generated forced shell/helper/exact sudo, read-only host preflight. **No migration installer, selection UI or field deployment yet.** V2 Send Anyway disabled pending safe clock check. |
| Release | Draft only; no live changes, no production signing key, no version promotion. |

## Active audit-driven milestone — incident coordination (takes precedence)

Codex completed a partial independent audit at 5b19a65b (43 commits). Read the original [audit report](../docs/CODEX-AUDIT-V1.0.3.md) and the authoritative [remediation tracker](../docs/CODEX-REMEDIATION-V1.0.3.md) before implementing anything. Four reproduced High findings H-01 through H-04, four Medium, one Low; no Critical confirmed, not exhaustive. The current code baseline is 68691aaeb366534c577cdd2b60bfbbe620529b89 (46 commits); changes #44–#46 are outside the audit and do not close these findings. CI at import: pull_request run 49616148623: completed/success; push run 49616134329: completed/failure.

Immediate implementation order: H-03 shared incident reconciliation (L-01 coordinator extraction), H-02 scope-specific recovery, H-01 independent contention scheduling, H-04 durable unresolved evidence, M-02 restart ownership, M-03 final barrier acceptance. Physical acceptance blocked until P0 verified. Further migration/UI/optional feature expansion temporarily subordinate to this milestone. Continue production-intended code and existing CI, no fixture-only detours; independent reproduced scenarios remain acceptance criteria. Keep PR #7 draft and production unchanged.

## Latest P0 tranche

Controller console compatibility follow-up: accept Debian's standard root-owned sticky /run/lock (including mode 1777) while rejecting non-sticky writable directories, symlinks, foreign-owned/nonregular lock inodes. This is a production path correction found by review; no new fixture tests or live actions.

Post-audit checkpoint: actual console-to-console maintenance and migration commands added, not a fixture-only tranche. Controller begins against matching installed candidate, existing locks/idle/disarmed/fresh utility, pins and route, stores digest-bound ticket and persistent fence; host console adapter uses actual managed paths, exact reviewed bytes, key revocation, drain checks, effective v1/v2 local policy, durable backup and phase journal, explicit rollback or untouched inspection; controller finalization requires trusted host receipt and two actual read-only pinned SSH verifications, updates protocol/revision atomically and leaves protection disarmed. Ticket/receipt are operator-mediated, not signed remote attestation; independent confirmation of active fence and resolved remote jobs is mandatory. No general remote root channel. Console tools are run from reviewed checkout, not yet bundled into installer/menu; no live execution or production promotion. Existing CI retained; no additional fixture-only tests per owner direction. Commit 44 full CI failed one existing stage default case (KeyError deadline); corrected to existing 180s default in authoring source and bundle. Codex pinned 5b19a65b; new code requires review and test-environment acceptance.

Post-Codex-audit-checkpoint P0: fixed actual controller SSH transport rejecting generated v2 capability and power wires. Closed version-specific allowlist permits exact bounded v2 wire only on v2, keeps harmless v1 capability denial probe, refuses legacy power verbs for v2 and no downgrade. Real controller transport exercised with mocked subprocess. Added cumulative monotonic stage windows from batch decision start; native stage cap 36s, parallel coordinated stage cap maximum configured guest deadline plus 36s; late/queued stages expire without a send, native subgroups keep their own short window, coordinated final/emergency window cannot extend stage cap, manual native cluster is bounded and normal cluster preflight checked. Five new stage tests and two transport tests. Still pending: age-adjusted per-feed runtime tightening for native stages and final transport reserve/clock edge review; no change to policy for zero or unknown battery estimate. Codex audit stays pinned to 5b19a65b (43 commits, both exact-head CI green). New changes are separate, unmerged, full CI pending, no live actions.

P0 pre-journal recovery and ledger diagnostics: fixture-only explicit abort acquires controller and host locks, requires no host journal, exact untouched v1 files and matching optional orphaned backup, verified drain/policy and independent v1 check, consumes the old controller revision and keeps disarm. No backup or ledger deletion. Five additional rehearsal tests. Candidate v2 ledger exposes capacity, remaining entries, 80% warning, full and unresolved counts via local verifier; stricter timestamp range and write count validation. Three protocol tests cover full-ledger refusal after expiry, duplicate ACK without execution, warning and corrupt timestamps. No automatic expiry eviction, no live console activation, and no rotation/reconciliation CLI yet. Full CI required; no deployment.

P0 integrated migration rehearsal: private disposable controller and host trees exercise the actual lease, local preflight, generated v1/v2 artifacts, filesystem adapter and host phase journal together. Exact reviewed configuration is durably snapshotted and bound to the fence. Explicit finish verifies matching terminal host phase and independent read-only callback, atomically selects the protocol with a distinct configuration revision, preserves disarm, and releases the fence only after a second verification. Interruption after configuration publication is resumable without replaying migration; explicit rollback under the fence preserves the v2 ledger. Seven new integration tests cover success, denied verification, partial stage, interrupted selection, rollback, drift/utility loss and wrong phase. No CLI, real host writes, network or actual privilege probes. Local proof only; actual cross-host attestation, remote operation drain, orphaned pre-journal recovery, ledger lifecycle and disposable VM remain pending. No runtime version or release-channel change.

P0 controller maintenance review and exclusion: candidate console read-only preflight checks disarmed exact revision/enrollment, existing exclusive broker/controller lease, no pending removal/fence/manual/update authorization or unresolved shutdown journals, fresh utility for every UPS, and safe bounded records. Accepted historical ACKs are not physical proof; separate host/remote-job reconciliation remains mandatory. Strictly refuses unresolved/legacy journal formats until a safe reconciliation workflow exists. Candidate console updater checks fence before opening egress and at upgrade preflight, signed browser stage/authorize/apply checks fence, and controller removal recovery refuses while fenced. Nine new fixture tests; full CI pending. No activation or clearing command, no live deployment. Existing older installed utilities are unchanged; never use them to bypass the candidate fence.

P0 controller maintenance fence: persistent presence (including malformed/dangling marker) blocks shared/exclusive shutdown target acquisition and final guarded power sends, web configuration/power actions, async manual worker, and console enrollment. Read-only web status exposes the fence boolean. The standalone writer primitive acquires existing management then controller shutdown lock inodes exclusively, persists a revision/enrollment/artifact-bound record, and refuses automatic or mismatched release. Seven regression cases cover actual bundled dispatch gates, contention, crash persistence, failed guard, invalid record and unsafe lock. No live activation CLI yet: actual root console adapter must verify disarmed configuration, queued/uncertain operations, existing lock ownership, host recovery and updater/removal exclusion before invoking the writer; no live changes. Runtime bundles and installer pins updated; exact-head CI required.

P0 v2 local policy verifier: read-only console tool for a staged (key revoked) or restricted-key-present candidate. Checks host pin, controller-key pin when enabled, exact generated bytes/modes, existing SSH effective policy with local address, locked account, exact sudo inventory and positive/negative list-only permission probes, ledger shape/count and host NTP. No power command is executed or sent; no changes to SSH/sudo or ledger. Eight mocked-policy tests, full CI pending. Not migration authorization, controller interlock, root-operation drain proof or real SSH acceptance. Do not use legacy power commands as a remote probe on an unverified receiver. Baseline exact-head commit 3f364bca push 49608951585 and PR 49608965464 completed successfully.

Migration fixture CI correction: push run 49608809720 passed checksums and seven of eight new cases; the unknown-rule fixture attempted to write directly to a mode 0440 file under an unprivileged runner. Replace the test inode and restore exact 0440 mode before checking refusal. Production adapter and refusal assertion unchanged. Recheck exact-head CI.

P0 migration filesystem tranche: concrete private disposable host-tree adapter uses the actual managed relative paths and generated receiver artifacts. Binds exact original bytes/modes and candidate hashes to an enrollment digest; persists backup, revokes the key before changes, atomically replaces the existing sudo rule (never two rules), checks ownership/link/mode, requires guard/drain/verification callbacks, restores original files without deleting the v2 ledger. Eight regression cases cover real temporary-file transitions, partial stage rollback, denied checks, tampering, unsafe links and live-root refusal. Full CI required. Live host adapter, controller interlock, real SSH/sudo and removal still pending; the fixture deliberately refuses / and has no CLI. No runtime or production changes.

P0 receiver migration sequencing tranche: added a standalone, non-deployed migration coordinator with private fsynced phase journal, nonblocking exclusive lock, explicit identity-bound rollback, and ordered backup/revoke/drain/stage/verify/enable callbacks. Five local tests use an inert host adapter and real temporary files; interruption scenarios do not replay migration. The actual host filesystem/SSH adapter, controller maintenance lease, safe re-enrollment/removal, ledger reconciliation and disposable VM tests remain mandatory. No runtime bundles, installer pins, live hosts or production channel changed.

Baseline exact-head push and PR regressions completed successfully at ff71fd98 (49605028032 and 49605042833); new commit requires its own regression.

## Next work in priority order

1. P0: verify exact-head regression and correct any failures, then transactional receiver v2 host migration/rollback/removal, explicit controller selection bound to enrollment identity and configuration revision, safe clock/ledger lifecycle, real restricted SSH tests with mocked power backend. Start from docs/RECEIVER-V2-MIGRATION.md. Do not deploy generated artifacts before this.
2. P0: independent/native stage-wide absolute deadlines, reconcile guest/final windows and emergency policy, conservative degraded-cluster behavior explicitly authorized and tested (never force quorum or bypass identity/auth). Audit target leases, async/manual/automatic interactions and state recovery.
3. P0: disposable Debian VM integration for optional notification/manual/update units, actual network-denial and TLS tests, stop/remove/rollback, fail-closed interrupted update recovery, safe migration/backup/restore; protect main and require exact successful regression and independent signing before release.
4. P1: complete observed outage decision/delivery timeline and replay, per-guest progress, graph zoom/range/export and history retention diagnostics, safe configuration export/import, documented read-only monitoring API and integrated manual.
5. P2: modular APC PowerNet/CyberPower and optional read-only NUT drivers; validated normalization and explicit fallback, no vendor-specific power commands. Add compatibility/setup wizard, localization if useful. See roadmap for gates and deferred scope.

## Operator policies to preserve

- Fresh protection OFF; monitor when first UPS saved unless disabled. Require fresh SNMP utility readings, configured receivers/cluster readiness and firewall for enabling; no password or typed phrase to enable. Disable requires current admin password. Stop monitor while armed refused. Any shutdown-affecting change disarms; management-only allowlist changes do not. Normal reboot preserves valid authorization, but maintenance/rollback must not silently rearm.
- Individual/cluster manual action: authenticated admin, CSRF, current revision, two confirmations, no password. Cancel/Escape clears target/confirmations and never submits. Readiness initial + two retries; v1 may offer separately confirmed Send Anyway only for readiness, never identity/auth; v2 requires clock check. Never replay an accepted or ambiguous power request.
- Management additions no password, removal/narrowing double confirmation and retain current browser access; SSH toggle password. Restricted source IP, host key pin, per-node key, cleanup script. Minimal host changes.
- Coordinated mode outside cluster, complete membership/quorum, no HA. Any eligible member triggers whole group, including disabled member if coordinated. Ordinary guests then late dependencies then verified all-stopped barrier; parallel poweroff. Native emergency explicitly authorized, may force remaining guests through native Proxmox; no quorum changes.
- Existing Eaton 5PX 1500 SNMP v3 (legacy MD5/DES compatibility, warn and prefer stronger when supported) and non-HA lab are the first acceptance targets. Do not embed private IPs, credentials, host keys, tokens or actual logs in public docs.

## Repository layout and workflow

Authoritative modules in src/pveups_modules/; deterministic bundled core/web remain deployable as src/pveups.py and src/pveups-web.py, retaining isolated Python mode and existing installer/rollback contract. Edit authoring sources, regenerate with tools/build-modules.py / tools/checksums.py, verify SHA256SUMS and embedded launcher pins. Separate sender and maintenance processes; no history/notification I/O in critical decision path.

Read docs/PROJECT-ROADMAP.md, docs/SECURITY.md, docs/VALIDATION.md, docs/CLUSTER-SHUTDOWN.md, docs/OPTIONAL-SERVICES.md, docs/RECEIVER-V2-MIGRATION.md, docs/LOCAL-APPLIANCE.md. Chronological decisions and earlier CI issues are in ai/DEVELOPMENT-LOG.md.

Use small reviewed commits to the draft branch, update handoff and PR as each tranche completes. Verify actual repo head, compare main, inspect Actions logs and fix failures before proceeding. Use normal sudo administrator installation, not root launcher. Do not modify live equipment, promote channel, merge, generate production signing keys, bypass regression or claim physical success based on ACK. Codex independent audit after safety and integration work; owner performs explicitly authorized physical tests.

Commands from reviewed checkout:
```sh
python3 tools/build-modules.py --check
python3 tools/checksums.py
sha256sum -c SHA256SUMS
bash pveups-install.sh --self-test
bash pveups-update.sh --self-test
python3 tools/test-release.py
python3 tools/test-removal.py
python3 tools/test-receiver-protocol.py
python3 tools/test-receiver-v2-integration.py
python3 tools/test-receiver-migration.py
python3 tools/test-history.py
python3 tools/test-notifications.py
python3 tools/test-notification-worker.py
python3 tools/test-notification-agent.py
python3 tools/test-optional-provision.py
python3 tools/test-signed-release.py
python3 tools/test-browser-update.py
python3 tools/test-telemetry-browser.py
```
Use the full .github/workflows/lab-regression.yml as authoritative test matrix; browser tests need Playwright/Chromium and disposable firewall checks need the workflow environment. These are development tests; no live shutdown.
