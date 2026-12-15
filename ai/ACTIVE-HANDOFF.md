# UPS Control / PVEUPS v1.0.2 — consolidated handoff

## Status and source of truth

Main is the integration source. PR #2 merged operator controls at 35b16ae, with a passing pre-merge application regression. v1.0.2 is the version refresh of that consolidated implementation; it includes migration compatibility from v1.0.1 and a verified replacement launcher. A follow-up audit found the initial v1.0.2 launcher still rejected target index 22; the corrected runtime guard and self-test now share a helper. Fresh installs select development updates and refuse a conflicting home launcher. Existing initial v1.0.2 installations need the verified launcher bootstrap too. Check the exact-main GitHub Actions result before deployment. The approved production channel is still 0.5.4. Physical acceptance and independent Codex audit are outstanding. Do not promote the channel based on CI alone.

## Operator-approved behavior

| Operation | Authorization and effect |
| --- | --- |
| Fresh install | Protection off; monitoring starts when the first UPS is saved unless disabled |
| Manual individual/group shutdown | Authenticated admin, CSRF, two explicit confirmations, no password; current revision consumed before dispatch |
| Add management IP/CIDR | Authenticated admin, CSRF, save with console access; no password |
| Remove or narrow management access | Two confirmations, previous allowlist match, current browser remains authorized; no password |
| Enable automatic protection | Explicit checkbox, current revision, firewall and fresh receiver/cluster readiness; no password or typed phrase |
| Explicitly disable automatic protection | Current admin password and current revision |
| Stop monitoring while protected | Refused until explicitly disabled |
| Save UPS/node/assignment/cluster/shutdown policy | Validate, reset protection off, reload configuration; review and enable again |
| Management-only allowlist/SSH settings | Do not reset shutdown protection; SSH toggle still requires password |
| Normal reboot | Preserve stored protection authorization, subject to readiness and service health |

## Features consolidated

- Website branding, favicon, compact Proxmox dashboard inventory, action alignment, trash icon, telemetry refresh on Details/Refresh, categorized Events auto-load.
- Free-text cluster IDs/names (safe 1–40 character names); existing clusters retained. Node settings can create a group, table dropdown selects an existing group; new groups default to independent mode. Batch assignment validates complete inventory, current revision and UPS choices before one save. Dashboard summary tiles navigate to UPS and Nodes; legend removed only from Dashboard. Standalone, independent and coordinated group behavior. Direct individual and cluster shutdown controls under Protection → Nodes and Testing.
- Named UPS checkbox attachments with explicit All or Selected scope. Selected cannot be empty; nonexistent UPS rejected; attached UPS must be reassigned before deletion. All includes future UPS devices. Global/custom charge/runtime thresholds and monitor-only.
- Friendly allowlist rows with individual IPv4/CIDR values, normalization, lockout prevention and firewall rollback. Removal/narrowing confirmation enforced at broker; client-side confirmation conservatively detects changed rows.
- Offline cleanup available even with no nodes; controller removal independent from host; per-node key pairs, trusted Ed25519 SHA256 pin, safe receiver checks and re-enrollment.
- Canonical fresh installer, immutable older bootstrap, verified same-version development synchronization, migration from 0.5.4, 1.0.0 and 1.0.1, preserved configuration and credentials.

## Shutdown invariants

One active controller. Coordinated mode requires controller outside protected cluster, complete online membership, quorum, extended receiver and no HA resources. Any enabled member reaching its assigned UPS threshold triggers its entire coordinated group, including monitor-only members. Independent/standalone monitor-only nodes do not initiate automatic actions. Guest-first operations use fixed non-forced stopall and read-only guest state; ordinary hosts before late dependencies, then parallel physical poweroff after verified guest termination. Defaults: 180-second deadline, 60-second reserve, Hold on failure. Explicit native fallback may force remaining guests through native Proxmox behavior. Native emergency selection bypasses coordinated preflight and is best-effort on verified reachable receivers; quorum may be lost. No quorum manipulation, HA changes or forced systemctl poweroff.

Durable intent before sending, per-target leases, exclusive active VM-host lease, independent automatic workers, continued polling, no ambiguous automatic retry. Acknowledgment is not hardware power-state evidence. Configuration changes do not recall requests already accepted. Preserve these invariants.

## Codex verification checklist

- Review the complete diff from 91f5a0b through PR #2 and exact-main CI. Run installer self-test, updater self-test, core/web, release, removal, browser and checksum checks. No real SSH/poweroff in tests.
- Verify v1.0.1 → v1.0.2 migration, launcher replacement, version display and same-version refresh. Verify free-text cluster creation, existing groups and duplicate/invalid name rejection. Verify batch assignment submission, stale revisions and unchanged credentials/settings. Verify dashboard navigation and dashboard-only legend removal. Verify selected and all UPS modes, invalid/empty attachment rejection, multiple UPS independent/coordinated trigger behavior, deletion guard.
- Verify direct shutdown dialogs from Protection and Testing, both confirmation steps and cancellation, stale revisions, session/CSRF denial and no password in manual requests.
- Verify allowlist additions, normalization, removal/narrowing and both confirmations, cancellation, stale edits, current-client preservation, restricted ranges, firewall rollback and SSH policy.
- Verify fresh protection off, password-free enable with readiness checks, wrong/missing password disable rejection, monitoring stop guard, config reset and reload, normal reboot persistence. Check every mutation path for unintended disarming/rearming or stale dispatch.
- Verify browser on narrow/wide layouts, real network application on disposable VM, and physical cluster tests per VALIDATION.md. The raw Add UPS probe result redesign remains a separate pending UI task.
- Review restricted receiver sudo/SSH policy against actual supported Proxmox versions. Independently confirm all host power states via BMC during authorized maintenance testing.

## Commands for repository verification

```bash
python3 tools/checksums.py
sha256sum -c SHA256SUMS
bash pveups-install.sh --self-test
bash pveups-update.sh --self-test
python3 tools/test-release.py
python3 tools/test-removal.py
python3 tools/test-telemetry-browser.py
```

Browser suite needs Playwright and Chromium/Chrome as in the workflow. Do not commit generated private evidence. Never disable the release gate to deploy; follow LOCAL-APPLIANCE.md. No physical shutdown performed by this development work.

## Deferred architecture

One active controller remains the supported deployment model (dedicated Debian 13 PC or VM). Multi-controller pairing, synchronization, shared incident state and multi-receiver authorization are deferred until the single-controller candidate is stable and physically accepted. Do not configure multiple active controllers or change receiver/quorum behavior in this UI iteration.


## v1.0.3 reliability development (draft)

Branch `dev/v1.0.3-reliability`: first tranche adds three read-only capability attempts (2 s spacing), per-node AND/OR feeds, configurable recovery delay (fresh installs 300 s; absent legacy field retains two polls), optional maximum elapsed battery time (disabled), monotonic decisions with boot-aware timing reset, and a fresh all-UPS test before arming. No receiver protocol or security permission change. Existing production channel/version is intentionally unchanged. Pending: persistent per-node dispatch outcomes and later safe retry, explicit send-anyway workflow, hard shared deadlines, scheduled health checks, all P1 work, independent regression and physical acceptance. No ntfy/HA/Ceph in scope.

Module tranche: authoritative Python modules under `src/pveups_modules/` (decision, delivery), deterministic build into existing pinned isolated-mode core, source parity regression, per-node automatic dispatch classification persisted in incident history. In-flight per-node acknowledgement persistence, same-outage retries after the three checks, manual send-anyway, hard deadlines, scheduled health checks and all P1 work remain pending. Modules are bundled rather than installed as additional privileged runtime files to preserve the existing two-file deployment and rollback contract.

Health tranche: `health.py` authoring module, scheduled receiver and coordinated-cluster checks (default 3600 seconds, minimum 900, zero disables), revision-scoped health reports, live dashboard display separate from authorization. Starts only while fresh UPS readings show utility and no automatic shutdown worker is active. A previously started read-only check can overlap a subsequently detected outage but cannot block dispatch. UPS status remains the normal polling path, not a duplicate SNMP job. Notification checks remain deferred until notification support exists.

Native same-outage recovery tranche: one additional native dispatch attempt is permitted only after an exact persisted readiness-failed result (not a power-changing request), 45–180 seconds after the previous operation began, with the same enrollment and authorization, current confirmed trigger, fresh battery runtime and at least 45 seconds budget after a 60-second reserve. Coordinated clusters and controller-host configurations do not use this retry path. All automatic configurations now use the per-node scope path; old global latches are inherited conservatively. Ambiguous or accepted results are never automatically replayed. The full receiver-side deadline and manual override protocol is still pending.

Structure/UI tranche: extracted configuration, durable state, cluster policy/verification helpers and topology planning to separate authoring modules. The build now bundles both core and web modules into the two existing pinned runtime files and checks source parity. Dashboard groups nodes by cluster, provides cluster/node shutdown actions using the existing double-confirmation dialog, shows configured power dependencies and live UPS states, and renders the existing dispatch order. The preview is not a configurable stage engine; guest-by-guest progress, asynchronous manual broker, signed browser updates and notifications remain deferred.

Manual operation tranche: new operations.py module, separate atomic manual-operation journal before dispatch, per-node readiness/guest/power phases and immediate manual result persistence. Node-only Send anyway offer is revision/enrollment-bound, two-minute expiry, two confirmations, consumed before sending, only after exact definite readiness failure; no override after ambiguous result or for clusters. Dashboard displays manual and latest automatic result records; manual broker remains synchronous so telemetry may be blocked during manual operation. Pending: asynchronous broker, hard receiver-side expiry/idempotency, automatic in-flight per-node persistence and fully configurable stages.

Automatic operation journal tranche: per-incident atomic progress files persist each node's transition before POWER and its result immediately after return; batch incident state remains the sole source of automatic retry authorization. Journals retained with last 20 incidents plus in-flight workers. Dashboard telemetry shows the latest manual and automatic records and can read during a manual broker lock via the existing authenticated read-only action only. Running records are explicitly last reported, not proof a worker is alive; manual POST remains synchronous. No additional receiver command or privileges introduced.

Configurable stages tranche: 1–8 for independent nodes and coordinated cluster groups, with a reserved controller-host-last stage. Default stage 1 retains concurrent dispatch; a coordinated cluster cannot be split by member stage settings. Normal manual independent cluster and automatic batches use ordered stages; emergency native cluster action intentionally stays parallel. Stage completion means delivery results, not physical shutdown. No arbitrary delays or global cross-incident barrier were added; battery deadline and stage-failure policy require further engineering. UI node/cluster forms, grouped dashboard and preview share the actual stage planner. New stages.py is bundled into core and web with parity checks.

Deadline tranche: new deadlines.py helper reserves the 36-second native readiness/poweroff transport window from known battery budget, anchors initial telemetry to the start of a staged batch, only tightens guest deadline with newer readings, and checks remaining time before guest requests, poll/barrier calls and after the final barrier. Explicit native fallback remains available at guest deadline, even when battery estimate is depleted; no new receiver-side expiry or remote cancellation guarantee. Unknown runtime retains configured guest verification bound.

Maintenance tranche: verified v1 updater refuses installation while protection/legacy cluster mode is armed, a shutdown controller lease is held, monitoring is stopped, or any configured UPS has missing/stale/non-utility telemetry. Rechecks immediately before service stop. Migration discards stale manual override offers. Prior disarmed state is required, so rollback cannot restore an armed configuration from this path. This is groundwork only: owner-signed releases, browser update service and notification transport remain pending. No production release or updater version promoted.

Signed update foundation: `updates/verify-release.py` validates an Ed25519 owner signature over a closed manifest with channel, immutable commit, regression run, increasing sequence and the four expected executable payload hashes. New CI tests use ephemeral Ed25519 keys, reject tampering, wrong keys, replay, unexpected payloads, symlinks and unsafe permissions. This verifier is NOT yet installed or called by the updater: a separately provisioned root-owned trust anchor, trusted bootstrap, private root staging, durable sequence storage, exact-main CI lookup and constrained browser service must still be wired together. No signing key has been generated or committed for production.

Notification foundation: separate `notifications.py` event/queue and `notification_transport.py` TLS transport modules, with offline tests for deduplication, severity, bounded retry, unknown power state, ambiguous delivery, explicit numeric destination + certificate hostname, required STARTTLS/SMTPS and HTTPS no redirects. These are authoring modules only, not enabled or deployed. Remaining: durable queue consumer, event ingestion, independent sender service UID, endpoint-specific firewall rules, credential storage and settings UI. No ntfy or broad egress.

Durable notification worker: `notification_worker.py` owns an exclusive private state directory, atomically persists send intent before network I/O, preserves retry timing after restart, keeps bounded terminal deduplication history, and marks interrupted/ambiguous sends uncertain. Tests exercise real temp-directory persistence and process locks with mocked transports. No production sender process, config or egress is enabled yet.

Notification ingress tranche: core emits bounded nonblocking AF_UNIX datagrams after power transitions and persisted operation phases; missing or full socket cannot delay shutdown. Candidate separate `pveups-notify.py` sender validates kernel peer credentials (monitor/root only), fixed root-owned config, per-destination identities, event schema and queue; unit templates and exact dedicated-UID egress rule generator added. Nothing automatically installs or starts the sender, modifies the live firewall, or grants network access. Provisioning/migration/removal, actual TLS endpoint integration, UI and persistent source-side delivery across socket outages remain pending; datagram ingress is deliberately best effort.

Signed staging tranche: verifier rejects writable/unowned payload subdirectories/files, checks exact-main CI receipt schema from an independently fetched GitHub HTTPS response, copies only allowed executable bytes into a fresh private directory, verifies the copy rather than the source, fsyncs staged files/directories and removes failed staging. Tests cover post-staging source mutation, unsafe staged directory modes, failed cleanup and mismatched CI receipt. This is a trusted-caller primitive; no browser privileged install action, online receipt acquisition or signing key is provisioned yet.

Browser maintenance bootstrap candidate: fixed root-only `updates/browser-update.py` and service template consume only console-staged owner-signed releases; checks private staging, exact CI receipt, current signed state/commit/version/channel, monotonic sequence, 24-hour staging expiry, console/broker locks and interrupted-operation latch. The verified migration accepts a keyword-only signed metadata path (not the console CLI) and includes revision and sequence in its rollback transaction. Trusted bootstrap/key/sequence provisioning and browser broker UI connection are not yet deployed; stage uses an independently obtained root-owned CI receipt supplied by the trusted console administrator, not browser input. Tests are offline; physical crash recovery of the underlying upgrade transaction is still not guaranteed.

Browser update UI/broker tranche: Settings includes a guarded Update UPS Control action, disabled until trusted root-owned bootstrap, verifier, unit, owner key and signed staging are present. Existing authenticated broker checks current admin password, CSRF path, exact candidate/config revision, disarmed protection, managed firewall and fresh utility readings, consumes revision and authorizes a fixed one-use two-minute request before starting the fixed systemd unit. The service revalidates candidate and request and latches failed/interrupted maintenance for console inspection. No provisioning, signing key generation, network fetch or production release performed; console-staged workflow only. Added offline auth and replay regression.

Notification egress integration: the managed firewall now reads a separate root-owned, bounded endpoint policy, adds only dedicated pveups-notify UID TCP 443/465/587 rules, excludes configured UPS, receiver and management addresses, preserves the policy across normal firewall rebuilds and candidate upgrades, and fails closed on invalid/missing notification policy without interrupting core rules. Destination validation now checks webhook/SMTP settings and credentials before any policy is generated. No policy has been installed on a live machine. Optional provisioner and lifecycle tests remain pending.

Optional provisioning tranche: explicit console-only tools/provision-optional.py installs or disables the notification service and its exact derived egress policy, and provisions the browser maintenance bootstrap using an independently supplied Ed25519 public key and owner-approved installed sequence. Requires reviewed checkout matching installed core, existing managed firewall, normal sudo admin, disarmed protection and shared maintenance locks. Trust reset/replacement is refused; partial first-time browser provisioning requires console inspection. No service/key was provisioned in the user's environment. Tests verify policy and source-file boundaries only; real systemd lifecycle, removal and fault-injection acceptance are still pending.

Notification management UI: Settings shows sanitized endpoint and retained queue counters, and can send an explicit root-peer test event to enabled destinations even when their severity filters would normally suppress info events. Test requires current admin password, current config revision, explicit confirmation, firewall and active ingress, with a one-minute persisted rate limit. The browser cannot set destination URLs, credentials or arbitrary payloads; configuration stays console-provisioned. Local submission is not delivery confirmation. Added redaction, root-only test and rate/filter contracts.

Added docs/OPTIONAL-SERVICES.md with trusted-console provisioning, private configuration example, explicit disable, owner-controlled signing/staging and remaining physical acceptance gates. No production deployment.

P0 dispatch hardening: guarded SSH requests no longer wait indefinitely behind an exclusive enrollment inode lock; contention returns definite non-send. Coordinated guest-stop requests recheck the remaining local request window after acquiring the key and validating current inventory, preserving time for the final barrier. Added regression with real local flock contention and expired/valid deadlines; no receiver wire protocol or privilege changes. This is a controller-side bound only; remote request expiry/idempotency and complete stage-wide poweroff budget remain pending.

History tranche: opt-in history_days (0 disabled, 1–90 retention) in Monitoring preferences, SQLite WAL writer on separate bounded queue after automatic decision, one-minute samples plus source transitions, unknown readings represented explicitly, optional fresh load/input voltage, max 250,000 rows and database page cap. Monitor-identity read-only bounded queries for configured UPS and six fixed ranges, authenticated CSV downloads and History tab, web response validation; export is downsampled and does not preserve every transition in long windows. Existing installs remain disabled until configured. No interactive graphs, raw export, outage replay or live hardware validation yet. Added real SQLite retention/queue tests and broker validation. No change to receiver commands.

History visual tranche: authenticated per-UPS graph pages for six supported windows with charge, runtime, load and voltage; unknown/missing samples break graph lines, battery/unknown samples have distinct markers, CSV download remains bounded. Fixed coordinated barrier mock to accept the new deadline keyword without weakening ordering assertions; previous two CI runs failed that test (history unit tests passed). Re-run exact-head regression before promotion. No interactive zoom, outage recording/replay or physical validation yet.
