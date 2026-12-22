# Physical and deployment acceptance — current v1.0.10 / candidate v1.0.11

**Current production:** v1.0.10 (approved application commit `6688e0792adae44712003d833ba98af1c1c26517`); the v1.0.11 maintenance candidate does not change the production pin or authorize an upgrade.

| Exact-version gate | Status |
| --- | --- |
| v1.0.10 exact-main regression and security | PASS (GitHub runs 50143107428 and 50143107341) |
| v1.0.11 independent local regression / performance | [See candidate review evidence](V1.0.11-ACCEPTANCE.md); no production claim |
| v1.0.11 exact-head CI and publication | NOT RUN / not approved |
| Disposable Debian 13 fresh install and v1.0.10 → v1.0.11 update, rollback, reboot | NOT RUN |
| Installed effective service/receiver security and real physical shutdown | NOT RUN for these exact revisions |
| Sustained 20 UPS / 10 nodes, 14-day wall-clock soak and separate 32-node stress | NOT RUN |

The current controller may continue its existing approved operation unchanged. Follow the procedures below only on isolated equipment with explicit authorization. The historical v1.0.5 checklist remains useful as a procedure, not evidence of acceptance for a later revision.

## Historical v1.0.5 procedure

**Open.** The administrator performs these checks. Automated tests use inert transports. Prior operator evidence covers Eaton 5PX polling (including MD5/DES), SSH pinning, restricted checks, old receiver receipt and a previous fresh install. Those results do not establish graceful poweroff or v1.0.5 installation.

## Before using real equipment

- [ ] Record the deployed commit, date, operator, maintenance window and rollback plan privately. Back up affected guests and verify independent management access.
- [ ] Install on a fresh Debian 13 VM. Confirm SSH remains reachable from a second authorized session, HTTPS 8443 responds and the TLS fingerprint matches. Verify unauthorized clients are blocked.
- [ ] Check multiple networks, management interface, source routes, firewall persistence, default-deny egress and service identities. Disable and re-enable management SSH from the website with a console open.
- [ ] Add the UPS, test its read-only profile, verify real charge, runtime, source, input/output voltage and load. Check automatic startup, reboot recovery, an unreachable device, telemetry expiry and an intentional monitoring stop across saves and reboot. Resume monitoring.
- [ ] Upgrade disposable v1.0.0, v1.0.1, v1.0.2, v1.0.3 and v1.0.4 VMs to v1.0.5 with the verified launcher bootstrap, then run the ordinary updater and check-only mode again. Check revision, launcher, service status, monitoring and preserved settings. Confirm protection remains off after migration.
- [ ] On disposable VM copies, compare the locally patched and consolidated 0.5.4 upgrades. Confirm credentials, pins, TLS, firewall, network, history and backups survive. Verify restoration after a failed update and removal of temporary egress rules.

## Actual shutdown on the disposable R620

1. Schedule downtime and keep automatic protection off. Check the target's physical asset identity and IPv4 in the trusted console. For the first test enroll only the disposable R620. Move unrelated guests and verify independent BMC access.
2. For an existing legacy enrollment follow [receiver replacement](LOCAL-APPLIANCE.md#receiver-replacement). Otherwise use Dashboard → **+ Add Proxmox**, save and run the connecting script on the R620 console. Confirm live authorization. Verify the HOST Ed25519 public key and SHA256 fingerprint from that console before pinning.
3. In **Testing → Connection tests**, select **Verify** for this host. Confirm pinned key, authentication, receiver, shutdown capability, unauthorized-command rejection and blocked shell. Verification cannot request poweroff. Stop if capability is unavailable. Optionally observe the host with `journalctl -t pveups -f -n 0`.
4. Open **Testing → Actual shutdown**. Select the R620, compare its IP with the independent console, select **Shut down selected node**, review the target name and IP in the popup, then press **Continue** and **Confirm shutdown**. Neither step asks for password re-entry. An unverified pinned receiver is checked before dispatch. This sends a real graceful poweroff request. A UPS, simulated outage, cluster, VM-host selection and stopped monitoring are unnecessary.
5. Check **Testing → View test history**. A preflight failure means the shutdown command was not sent. An accepted request means the receiver returned success after systemctl accepted poweroff. Missing, late or invalid acknowledgments leave delivery unconfirmed. Never infer power state from the ACK, loss of SSH or ping. Do not resubmit until the outcome is independently established.
6. Verify orderly guest termination, host shutdown and physical power state through iDRAC or direct observation. Check that all other systems stayed up. Restart the R620 manually and verify guests, pinned SSH, dashboard, logs and polling. Record the results privately.

- [ ] Receiver installation, safe verification, mismatched key/source rejection, shell/PTY/forwarding restrictions and matching disconnect/re-enrollment confirmed.
- [ ] Actual website request, graceful guest and host shutdown, independent power-off evidence, unaffected hosts and restart verified.

## Controlled automatic test

- [ ] Isolate the test power domain and all test nodes. Keep independent console access and sufficient runtime for safe recovery. Confirm every listed host may power off. Never test automatic operation with unrelated production nodes enrolled.
- [ ] Enable protection explicitly in Protection → Shutdown policy. Verify a short outage clears before the confirmation count. Under controlled conditions confirm low battery causes a real shutdown. Measure detection, delivery, guest termination and remaining runtime.
- [ ] Verify concurrent dispatch, an unreachable target, optional VM host last, one incident across controller restart, no repeat after ambiguous delivery and independent power state of each intended target. Verify every unintended host stayed up.
- [ ] Restore utility, restart systems, verify the incident clears only after consecutive healthy samples, confirm subsequent recovery and disable protection before reconfiguration.
- [ ] Review firewall, certificate lifecycle, service separation, host sudo policy and rollback evidence. Record administrator approval before changing the channel. Publish no credentials, real addresses, console output containing secrets or raw appliance backups.

## Required removal and recovery acceptance

- [ ] Download and copy cleanup from an empty Nodes page. Verify the downloaded file matches the reviewed release. Confirm cancelling on the host changes nothing.
- [ ] Remove unpinned, partially enrolled and unreachable nodes with confirmation. Verify the record, active targets, pending state, both key files, SSH pin and endpoint firewall permission disappear. Check polling continuity, protection disabled and historical evidence intact.
- [ ] Check interrupted removal and recovery on a disposable controller. Confirm no queued request reaches a deleted or replacement enrollment. During the authorized shutdown test verify reporting for any overlapping request and reconcile power status independently.
- [ ] On disposable legacy and production hosts test complete and partial installations, absent account, receiver and sudo rule, repeated cleanup, symbolic links, unexpected files and modified accounts. Verify unrelated keys, SSH policy, packages, VM data, storage, network, firewall, HA and quorum remain unchanged. Check sudoers and SSH validation and the legacy reload.
- [ ] Replace the disposable host OS. Reuse its name and IP, confirm a new controller key pair, reject the wrong host fingerprint, verify the correct one independently and retry an interrupted enrollment. Recheck restricted access before authorizing protection.

## Coordinated cluster acceptance (not yet passed)
Use a disposable non-HA cluster and an independent powered controller. Verify all members/quorum/HA read-only, reject missing or duplicate members, reject old receivers, check strict sudo/SSH and re-enrollment, test cancellation and replay, cross-UPS independent triggers, disabled node trigger, emergency and recovery deduplication. In a real maintenance window confirm guest-first shutdown and late dependency guest order using consoles, then verify hosts off with BMC. Exercise missing quorum, unreachable member, stuck guest, deadline hold and explicitly enabled native fallback (may forcibly stop guests). Never change expected votes or quorum from the controller. Verify external Debian installation and updates with console recovery, and prohibit simultaneous active controllers.

Additional acceptance: while one coordinated group is waiting, trip a second independent UPS and verify its targets are processed without waiting; verify overlapping operations are rejected before dispatch and no ambiguous retry occurs. Test explicit native emergency selection with one offline member. Ensure remaining runtime decreases shorten the deadline and that active controller placement is verified before enabling protection. A controller VM on any protected host remains a single point of failure; never start two active controllers.

Confirm manual shutdown of the VM-hosting node cannot overlap another pending operation; verify monitor-only standalone nodes are excluded from automatic targets, but monitor-only members of an active coordinated cluster remain included. Validate the live Proxmox API response shape and exact sudo listing on each supported Proxmox version.

## Operator controls acceptance

- [ ] Create free-text clusters, including leading-zero IDs and names with spaces; reject invalid or duplicate creation. Preserve existing groups. Assign nodes via dropdown and free-text settings, move one to standalone, and save all assignments in one operation. Reject stale/invalid/incomplete batches without changing enrollment or unrelated settings. Confirm dashboard legend is absent only there and summary tiles navigate correctly.
- [ ] Attach one or multiple named UPS devices. Verify All mode includes future UPS devices, Selected mode rejects empty/unknown selections, and attached UPS deletion is blocked. Verify unrelated UPS does not trigger an independent node; coordinated group includes all members.
- [ ] From Nodes and Testing, exercise both manual confirmation stages, cancel at each stage, reject stale revision and session/CSRF failures. Use inert tests first; live tests only in the approved maintenance window.
- [ ] Add IPv4 and CIDR entries without password; remove/narrow entries with both confirmations, cancel each stage, reject stale settings and current-browser lockout. Verify rollback and second-session connectivity. Keep console available.
- [ ] Confirm fresh protection off, enable without password after readiness checks, reject missing/wrong password on disable, preserve monitoring after disable, block stopping while armed, verify config reset/reload and re-enable. Check normal reboot persistence. Do not leave protection off unintentionally after configuration or update.

## R-03 / R-04 / R-05 exact-candidate acceptance (not passed)

From a reviewed matching checkout on a disposable Debian controller, disarm protection, verify utility power and retain hypervisor console access. Run `sudo python3 -I tools/verify-controller-effective.py`. The inspector checks installed runtime and unit bytes, effective systemd settings and live UID/GID/capabilities/seccomp, broker socket permissions, kernel-normalized managed nftables table (reference compiled in a temporary isolated network namespace), forwarding disabled and certificate expiration. It performs no power command or live firewall writes. Refusal is evidence to investigate, not permission to relax a control. Inactive monitor is reported separately. This does not inspect all root broker actions, unrelated firewall tables, TLS client trust, optional service runtime or actual transport.

For each disposable receiver, use the reviewed existing host verifier and migration console workflow; preserve independent host/key fingerprint review and check actual effective sudo list, source restriction, locked account, host clock, unauthorized commands, shell/PTY/forwarding and v1/v2 rollback. Record results before migration, after each durable phase, after simulated interruption/reboot on either endpoint, after explicit rollback, and after finalization. Never issue a real shutdown for policy inspection. For real power tests, use the separately authorized disposable non-HA cluster procedure.

For signed maintenance, retain private backups and the exact signed production bundle. Exercise interruption before staging, after staging, before recovery plan, during each managed replacement, after signed metadata writes, during activation, during rollback, and after commit. After every interruption verify installed identity, protection disarmed, service/firewall health and absence of automatic replay; either verified original or verified completed candidate must result. Repeated recovery must converge. Do not use production signing keys or production endpoints. Record the exact commit, environment, observations and failures privately; an independent auditor must review before release promotion.

### Timing diagnostics and startup measurements
The Dashboard shows retained per-feed/battery/stage timing estimates only after a fresh matching decision generation and boot. Zero-runtime text is diagnostic, not authorization. A dash or unavailable status never implies unlimited time. The optional last startup reconciliation timing and service journal are observations, not proof of safe poweroff or a benchmark guarantee. For soak acceptance, compare repeated fresh/legacy/indexed restarts with retained evidence at representative capacities, record duration/RSS/inodes and check no operation replays. No actual long-duration result has been recorded.

### Receiver attempt diagnostics
The controller can label a bounded receiver response as busy, uncertain, refused, or transport failure. These are support hints only: all non-ACK power-changing attempts remain delivery-unconfirmed. Independently inspect the receiver clock, request ledger, exact enrollment policy and host state before any new authorized operation. Local deadline expiry before transmission is reported separately. No automatic retry is authorized by a refusal, and arbitrary remote output is not included in the result.

## Consolidated next audit
Use [NEXT-AUDIT-CHECKPOINT.md](NEXT-AUDIT-CHECKPOINT.md) for the finding-by-finding independent review and soak protocol. See [UPS-RUNTIME-COMPATIBILITY.md](UPS-RUNTIME-COMPATIBILITY.md) for the implemented telemetry contract and unverified hardware matrix. Code availability, exact-head CI, independent audit and installed-system acceptance are separate evidence categories.

## Standard dashboard maintenance

- [ ] On an isolated Debian controller verify console provisioning, exact unit policy, the download identity, fixed GitHub destinations and cleanup on failure. Check that signed trust or a pending trust setup blocks both steps.
- [ ] Exercise an approved forward release, expired confirmation, changed pin, lost utility, interrupted maintenance and rollback. Verify managed files, revision, service health, retained settings and disarmed protection after reboot. Never treat a successful no-change check as an installed upgrade.

## v1.0.5 deployment readiness matrix

Do not count fixture success as installed acceptance. Record exact commit, environment, measured result, evidence location and PASS/FAIL/NOT RUN for each gate. Use disposable isolated VMs and stubbed power dispatch unless the owner explicitly authorizes a physical shutdown test. Keep production protection, release channel and keys untouched during review.

Follow the [release policy](RELEASE.md) for standard publication. Prior candidate results do not establish installed or physical acceptance for v1.0.5. Complete the applicable checks before enabling automatic protection.

| Gate | Evidence to record |
| --- | --- |
| Build and provenance | Exact-head push and PR regression, deterministic bundles, all SHA-256 pins, clean source, installer/updater version agreement. |
| Fresh installation and migration | Debian 13 controller from normal sudo administrator; old v0.5.4 and v1.0.2 migration; reboot, retained TLS/pins/credentials/explicit history, disarmed state, no unmanaged egress. |
| Protection | Direct SNMP, receiver readiness, independent and coordinated non-HA groups, redundant feeds, stage deadlines, native fallback, interrupted/ambiguous requests and persistent dedup; physical proof separately. |
| History | 20 UPS and 10 targets minimum acceptance baseline, with separate stress coverage at 32 targets; 14-day nominal minute and five-second transition datasets, oldest per device, every window, pruning, restart, writer pressure, free bytes/inodes and shutdown isolation. Six million rows / 1 GiB database cap; WAL measured separately. |
| Lifecycle | V2 migration/rollback, interrupted retirement, archived request identities, no old-ticket reactivation; preserve unresolved evidence. |
| Updates | Initial trust setup interruption/resume, signed staging and expiry, exact CI receipt, wrong key/sequence rejection, interrupted migration/boot recovery, firewall and service readback. |
| Recovery | Redacted policy export, apply, rollback via same review flow, current trust preserved, stale digest/changed inventory refused, monitor remains stopped, reverify and explicitly rearm only after approval. |
| Security | Effective systemd, SSH, sudo, TLS, nftables, account and path checks, negative privilege tests, no credential leaks. |
| Release | Owner approval, successful exact main regression and UI checks, verified SHA-256 inventory and migration order. Signed distribution additionally requires the owner signature and verified staging. |

No actual installed or 14-day wall-clock soak result is recorded. Synthetic datasets demonstrate capacity, not uninterrupted production operation. Record poll/write/query latency, queue drops, WAL and DB bytes, RSS, evidence growth and per-device coverage; investigate every missed critical poll or unexpected dispatch. Do not relax deadline or evidence safeguards to obtain a pass.
