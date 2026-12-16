# Receiver v2 migration — development gate

The candidate protocol, client and generated forced-shell/helper/sudo artifacts are implemented. **No v2 installation, automatic migration or live host rollback is approved yet.** Existing v1 installations remain unchanged.

## Read-only preflight

From the reviewed checkout on the intended Proxmox host, with the controller disarmed and no shutdown operations active:

~~~sh
sudo python3 -I tools/preflight-receiver-v2.py \
  --source CONTROLLER_IPV4 --target HOST_IPV4 \
  --host-fingerprint PINNED_ED25519_SHA256
~~~

Use the actual controller source, target and independently pinned host fingerprint. Preflight checks target IP ownership, exact v1 enrollment contents, restricted key policy, effective SSH/sudo rules, absence of v2/legacy artifacts, host clock synchronization and no active receiver-account processes. It validates candidate shell syntax and sudoers syntax in a private temporary directory and prints hashes. It does not install anything. Controller-side disarm, idle state and clock checks must be independently verified. An old but otherwise valid v1 enrollment which differs from the exact reviewed source is intentionally refused.

## Migration requirements

1. Disarm controller protection; block new manual and automatic operations. Verify no ongoing host/guest shutdown. Retain physical console access.
2. Pin controller revision and current host identity; preflight both clocks and compare their offsets. Verify generated artifact digests against the reviewed release.
3. Acquire a host migration lock, persist a root-only recovery record and exact old bytes/modes. Revoke old receiver access before changing any executable or sudo permission. Recheck active sessions after access is revoked.
4. Stage private v2 ledger and root helper; validate the new rule without activating it. Commit the exact restricted rule and forced shell while enrollment remains unavailable. No direct old power verbs or broad sudo grants may coexist with v2.
5. Verify effective sudo includes only the no-argument helper and existing read-only queries; verify negative commands, root ownership, locked account, key restriction, and syntax. Restore restricted key access only after verification.
6. On the controller explicitly select v2 for this enrollment identity, disarmed; verify read-only v2 capability and clock plus old-command rejection. No silent protocol fallback.
7. Run positive/negative tests in a disposable VM with a stubbed power backend before physical acceptance. Verify expiry, duplicate request ID, collision, clock mismatch, crash after intent, full ledger and interrupted migration.
8. Failure must leave receiver disabled or restore the exact verified prior enrollment while controller remains disarmed. Preserve the v2 ledger for inspection. A journal with uncertain execution must never be deleted to force replay.

The console workflow below covers migration, explicit protocol selection, rollback, ledger archival and retirement. Complete artifact removal and fresh re-enrollment remain open. The read-only checks are not sufficient to prove race-free migration. No quorum, HA, cluster membership, SSH daemon or package changes are required for this design.

## Transaction and rehearsal

The migration coordinator records phases in a private durable journal. The disposable host-tree adapter and integrated rehearsal exercise staging, verification, rollback and interrupted preparation without operating on the installed host. Use the separate console workflow below only in an authorized test environment. Preserve backup and journal evidence after interruption. Never retry a power operation to infer migration state.

## Local v2 policy inspection (read-only; no migration authorization)

Inspect the matching staged artifacts, SSH restrictions, host identity and ledger before enabling the restricted key. Do not probe an unverified receiver with a legacy power command.

From an independently reviewed checkout on a disposable Proxmox console, after staging reviewed artifacts, the inspector can be invoked with `sudo python3 -I tools/verify-receiver-v2.py --source CONTROLLER_IPV4 --target HOST_IPV4 --host-fingerprint HOST_PIN --controller-key-fingerprint CONTROLLER_KEY_PIN --access revoked`. Use `--access enabled` only to inspect an already restored key; the tool never changes access. In revoked mode the controller key is absent, so its identity must still be checked by the transaction adapter before enabling. An unresolved ledger count requires operator review. This is not approval to manually install the candidate.

## Persistent controller maintenance fence (candidate)

The controller treats even a malformed or dangling maintenance marker as an active fence. It blocks target leases, final sends, manual work, configuration changes, enrollment, updates and removal. Read-only status remains available. The writer takes the existing management and controller shutdown locks in order and binds the fence to the reviewed revision, enrollment and artifacts. Never clear a fence by hand or use an older utility to bypass it.

## Controller local maintenance review (read-only)

Require disarmed protection, matching revision and enrollment, fresh utility on every UPS and no conflicting authorizations or unresolved operations. Reconcile ambiguous evidence through the [incident procedure](INCIDENT-RECONCILIATION.md). An ACK cannot establish physical state or absence of pending work on the host.

From an independently reviewed checkout on the dedicated controller, a normal sudo administrator can run `sudo python3 -I tools/check-controller-maintenance.py --revision CONFIG_REVISION --enrollment ENROLLMENT_ID --identity REVIEWED_ARTIFACT_DIGEST`. Existing safe lock inodes are required; do not manually create or remove lock files to bypass refusal. The inspection releases locks on exit and never authorizes a migration. It does not prove a remote power operation has finished, nor verify the supplied digest against a live host.

## Console workflow (installed acceptance pending)

Run the following tools from the matching reviewed checkout. The controller and host use separate consoles. Keep protection disarmed until the transaction and independent checks are complete.

After installing the matching candidate in the disposable test environment, disarm protection, confirm fresh utility and no unresolved operations. On the controller, run from the reviewed checkout as a normal sudo administrator:

```sh
sudo python3 -I tools/controller-receiver-maintenance.py begin HOST_IPV4 --confirm
sudo python3 -I tools/controller-receiver-maintenance.py status
```

Transfer the JSON envelope privately through the trusted consoles. On the intended Proxmox host, independently confirm the matching controller fence remains active and no remote jobs are outstanding. Run the following as root on the host console, pasting the envelope to stdin and ending input:

```sh
python3 -I tools/host-receiver-migration.py migrate --confirm-controller-fence
```

If interrupted, leave the controller fenced. Inspect or explicitly rollback using the same ticket and console confirmation:

```sh
python3 -I tools/host-receiver-migration.py inspect --confirm-controller-fence
python3 -I tools/host-receiver-migration.py rollback --confirm-controller-fence
```

A terminal host action prints a JSON receipt. Transfer the actual receipt from the trusted host console back to the controller; do not fabricate it or use a stale ticket. The controller checks the matching identity, phase and resolved ledger, configuration, and pinned receiver before and after publishing the selected protocol:

```sh
sudo python3 -I tools/controller-receiver-maintenance.py finish --confirm-host-console
```

Protection remains off. Do not attempt migration on real equipment before independent audit and acceptance. The digest binds the handoff but is not a remotely authenticated attestation. A trusted administrator must maintain exclusive custody of both consoles; never use the old host ticket once the controller fence has been released. Older installed updater utilities must not be used to bypass the fence. If a local check fails, stop and inspect both consoles, do not delete the fence or ledger.

## Receiver request ledger capacity and offline archive (candidate)

Fresh verified v1-to-v2 migration creates and syncs an explicit empty private requests.json before exposing the helper or restoring the key. V2 refuses power requests and verification if the ledger is missing; the request handler never initializes a replacement. An existing v2 installation without a ledger requires trusted-console reconciliation and independently reviewed recovery, not an empty file or automated reset. A v1 rollback may inspect an incomplete staging directory without enabling v2. The compatible v2 helper retains the original 2048 active-record limit and adds 65,536 permanent retired request identities. No automatic deletion. Old helpers refuse the extended ledger schema; do not install an old helper over a compacted ledger. Existing v1 hosts are unaffected. The exact reviewed compatible helper is required before using archival. On the disposable receiver console, with protection disarmed and remote operations independently reconciled, run:

    python3 -I tools/archive-receiver-ledger.py status
    python3 -I tools/archive-receiver-ledger.py export --confirm-disarmed

The root-private export includes only accepted records expired at least seven days; an accepted request is not physical power-off evidence. Copy the exact archive to a separate trusted backup location, verify its SHA-256 and preserve it. Then explicitly compact using the exported digest:

    python3 -I tools/archive-receiver-ledger.py compact DIGEST --confirm-disarmed --confirm-verified-backup

The tool holds the existing receiver request lock, refuses modified/foreign archive or changed record, and atomically retains all retired IDs with the remaining records. Retired IDs always refuse execution (uncertain response), even with a fresh timestamp or clock rollback. Repeated compaction is idempotent. Never delete the active ledger, retired identities, or archives. Status identifies unresolved IDs for private cross-reference with controller evidence, BMC and guest state; uncertain/intent records are intentionally not compacted or reclassified. If they accumulate or permanent capacity is exhausted, stop and independently reconcile; no reset or automatic re-enrollment is permitted. This is code-level capacity recovery for accepted records only, not physical acceptance or a completed unresolved-record disposition workflow.

### Explicit unresolved-record disposition (candidate)

An unresolved entry is never automatically changed into an accepted ACK. When it is at least seven days old, disarm the controller and independently reconcile the exact request ID with controller journals, BMC/guest state and the trusted host console. Inspect it with `python3 -I tools/archive-receiver-ledger.py inspect-unresolved REQUEST_ID`. After verifying no outstanding dispatch or remote/guest jobs, use `python3 -I tools/archive-receiver-ledger.py review-unresolved REQUEST_ID REVIEW_DIGEST --reason "PRIVATE_REVIEW_SUMMARY" --confirm-disarmed --confirm-controller-and-host-review`. The console checks local drain twice under the receiver lock, then writes a separate digest-bound archive containing the unchanged original uncertain/intent record and the explicit operator disposition. Transfer it to independent private backup storage and verify the digest. Use `python3 -I tools/archive-receiver-ledger.py compact-reviewed ARCHIVE_DIGEST --confirm-disarmed --confirm-controller-and-host-review --confirm-verified-backup` after repeating the checks. This releases active ledger capacity, not any controller incident latch, and permanently blocks reexecution of the ID. It never asserts physical shutdown or an accepted transport result. The controller's separate incident evidence reconciliation remains mandatory. Do not apply until independent audit and disposable installed receiver acceptance pass.

## V2 receiver retirement — candidate

The legacy cleanup command refuses all changes when a v2 helper, ledger directory or migration history exists. Before removing a v2 endpoint in the controller, record its trusted source/target IPv4 and host/controller Ed25519 fingerprints privately. Disarm, reconcile all outstanding operations, remove the controller endpoint, independently verify no outstanding remote jobs, and retain console access. From the matching independently reviewed Proxmox checkout (never from the controller):

```sh
python3 -I tools/retire-receiver-v2.py --source CONTROLLER_IPV4 --target HOST_IPV4 --host-fingerprint HOST_PIN --controller-key-fingerprint CONTROLLER_KEY_PIN --confirm-controller-removed --confirm-remote-idle
```

The command verifies exact restricted v2 artifacts and the enrolled key, holds the receiver request lock, saves a root-private retirement plan and original public key before revocation, removes only that authorized key, drains receiver sessions/jobs without killing them, and verifies revoked access. Interrupted retirement resumes with the identical arguments and unchanged plan. Retains all request identities, unresolved records, helper, account, rule and migration evidence; it is a permanent access-revocation workflow, not full host artifact deletion or re-enrollment. Never restore the key or reuse an old migration ticket after retirement. A failed check requires console investigation. No automatic reactivation. Actual installed acceptance and independent review required.

The candidate migration console also refuses old-ticket actions whenever a retirement marker exists (including an interrupted retirement). Do not run obsolete checkout scripts or concurrent console migration commands. Offline regression exercises interruption after key revocation, exact-identity resume, unresolved evidence preservation and unexpected key restoration refusal.

### Host console maintenance exclusion

Current migration/rollback/inspection and retirement commands take the same root-only nonblocking host maintenance lock before their per-ticket or ledger lock. Retirement cannot race a current migration that would restore the revoked key. Never use an obsolete checkout or manually replace the lock inode; the lock is a cooperative exclusion boundary, not protection from an unrestricted root administrator. Real concurrent console and interruption acceptance remains required.

### Retired receiver privilege removal (candidate)

After successful retirement, from the exact reviewed host checkout use `python3 -I tools/remove-retired-receiver-privileges.py` with the same four identity arguments and `--confirm-controller-removed --confirm-remote-idle --confirm-retired-privilege-removal`. This removes the exact reviewed sudo rule first, verifies effective sudo denial, then removes the v2 root helper. It retains the disabled account, restricted shell, empty key directory, original retirement marker and all request/migration evidence. A root-private removal plan binds the exact retirement bytes and artifact hashes; interrupted deletion can resume with the same identity. A restored or changed artifact is refused. No account deletion, legacy re-enrollment, ledger reset or power action is permitted. Independent and installed acceptance required; full host cleanup and fresh v2 enrollment remain separate work.

### Retired account and shell removal (candidate)

After the privilege-removal phase, use `python3 -I tools/remove-retired-receiver-account.py` with the same identity arguments and `--confirm-controller-removed --confirm-remote-idle --confirm-retired-account-removal`. The tool checks the exact retirement and privilege-removal receipts, dedicated local locked account/group and numeric identity, verifies no outstanding jobs and no effective sudo authority, then removes only that account/group and exact forced shell. It deliberately retains the original root-owned home marker and empty key directory as a tombstone to prevent the legacy enrollment path from reinstalling v1 over retained v2 evidence. It never deletes ledger, request IDs or migration evidence. Resume with the identical inputs and reviewed checkout. If any identity or artifact differs, stop. The future fresh-v2 enrollment path must consume this tombstone only under its own durable maintenance transaction. Installed acceptance and independent review remain mandatory.

### Fresh v2 re-enrollment staging (candidate; no activation)

A trusted host-console staging tool now verifies the exact retirement, privilege and account removal receipts, requires the same independently pinned host and network addresses with a different controller key fingerprint, and stages the reviewed receiver artifacts and dedicated locked account. It checks the existing request ledger, refuses missing, unresolved or full evidence, binds its digest to the durable enrollment stage plan and holds the shared maintenance/request locks. It retains the original home marker and all old lifecycle receipts. The new authorized key is **never published** by this tool. The input is a private JSON handoff with source, target, host_pin, key_pin, public_key (two Ed25519 fields without a comment) and enrollment (32 lowercase hex characters), supplied by the future controller handoff workflow. Do not synthesize a production handoff or manually publish the key. This stage currently supports one retired identity and unchanged network addresses; further lifecycle generations, controller fencing, activation/abort and independent installed verification remain required.

### Host activation transaction (offline candidate only)

The staging module now contains a host-side activation/revocation transaction, exercised through inert fixtures only. It binds the exact completed stage bytes, controller revision, new enrollment ID and digest-bound fence identity; rechecks the prior retirement/removal chain, independently pinned host and new key, dedicated account, exact host policy, unchanged resolved ledger and session drain. It persists a root-private plan before publishing the exact new restricted public key, can resume after interruption with the identical handoff, and can revoke that exact key even when the ledger has subsequently changed. Revocation is terminal; retirement/removal evidence and request identities remain untouched. Published key access is not proof of a live controller enrollment or physical shutdown. The function is deliberately NOT exposed by the console CLI until the matching controller fresh-enrollment fence and verification workflow exists. Do not invoke it manually or synthesize a handoff. Further generation retirement and installed acceptance remain pending.

### Controller fresh-enrollment preparation (offline candidate)

The controller adapter prepares a digest-bound plan against a removed target and unused enrollment ID, with matching source route, independently supplied host/retired-key fingerprints, exact artifact inventory, unchanged configuration, absent live key and matching remaining known-host inventory. Maintenance review checks disarmed protection, fresh utility and resolved operations. A persistent fence is published before generating a new Ed25519 key in a separate root-private directory. Exact arguments resume the same fence/plan; partial key generation is refused. The public-only handoff matches the host staging schema, and the host stage receipt now includes the exact stage-file digest. Neither preparation nor activation is exposed through the operational CLI yet. The second handoff, publication and verification of controller inventory/key, abort/release, subsequent generations and installed acceptance remain open. Never clear the fence manually.

### Controller publication and read-only verification (offline candidate)

The controller now binds the host's completed stage receipt, fresh key fingerprint, exact host public key and ledger digest to a durable publication plan under the existing fence. A matching activation receipt is required before publishing the exact private-key candidate, known-host inventory, narrow endpoint firewall and fresh configuration revision. Re-enrollment starts as a remote independent node with automatic policy disabled; existing shutdown evidence is preserved. The publication accepts only the exact original or intended configuration and exact matching partial artifacts for roll-forward. It repeats maintenance review and read-only v2 capability/denial checks with the pinned key and records a verification receipt. No power command is sent. The fence deliberately remains active even on success, and the operational CLI still does not expose the transaction. Explicit release/abort, generation-safe lifecycle history, independent acceptance and real installed tests remain required. Console receipts are digest-bound handoffs, not cryptographic remote attestations.

### Explicit terminal release and abort (offline candidate)

The terminal controller transaction repeats the pinned read-only v2 verification and exact inventory review before releasing the original maintenance fence. An abort after authorization requires the exact trusted host revocation receipt, publishes a durable terminal intent before rollback, removes only matching fresh key copies and restores the reviewed controller inventory/firewall. The host may durably revoke an authorized but not yet published key. Both outcomes keep protection disarmed and archive immutable enrollment-bound public receipts without altering previous request/incident evidence. Terminal intent blocks earlier begin/authorize/publish calls; an interrupted terminal operation retains its fence and resumes only with the matching outcome. The private staged key directory is retained under root-only access pending explicit cleanup. The candidate still supports one fresh generation; CLI wiring, multi-generation host receipt archival, pre-authorization abort, installed acceptance and independent review remain open. Never clear markers manually.

### Controller post-terminal generation cleanup (offline candidate)

A separate post-release cleanup verifies the exact immutable enrollment history, terminal outcome, current disarmed configuration and live or absent endpoint identity. It removes only the redundant root-private staged key copy and matching active receipt pointers; it never removes the live key or incident/request evidence. The terminal pointer is removed last so interruptions are resumable, and a stale cleanup cannot affect a newer transaction. New controller candidates reject previously archived enrollment IDs and retired or staged public-key fingerprints. History is retained permanently; an incompatible reviewed artifact inventory or more than 1,024 histories requires independent review. This permits a subsequent controller plan after explicit cleanup, but the matching host generation transition and operational CLI remain pending. Do not use these helpers manually on a live appliance.

### Host generation transition (offline candidate)

The host can archive the exact five lifecycle receipt byte strings after the fresh enrollment has been permanently revoked and sessions drained, then seed the next revoked retirement record without resetting the request ledger. The archive binds all prior digests, enrollment and public key; older enrollment IDs and public-key pins are refused by future staging. A durable transition marker blocks retirement, artifact removal, staging and activation until the matching transition completes. The new retirement retains the actual revoked key identity and the normal privilege/account removal workflow remains required before another stage. The archived ledger and live request IDs are never changed. Operational CLI wiring, pre-authorization cancellation, installed acceptance and independent review remain pending. No live host transition was performed.

Generation transition regression correction: missing activation/retirement receipts now cause an explicit refusal. Validate the complete digest chain, revoked host policy, resolved ledger and session drain before writing any historical generation receipt, then recheck the original receipt bytes. The regression covers missing, published, unresolved and damaged generation records and requires that none create an archive. No CLI activation is enabled by this correction.
