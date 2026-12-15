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

## Required future transaction

1. Disarm controller protection; block new manual and automatic operations. Verify no ongoing host/guest shutdown. Retain physical console access.
2. Pin controller revision and current host identity; preflight both clocks and compare their offsets. Verify generated artifact digests against the reviewed release.
3. Acquire a host migration lock, persist a root-only recovery record and exact old bytes/modes. Revoke old receiver access before changing any executable or sudo permission. Recheck active sessions after access is revoked.
4. Stage private v2 ledger and root helper; validate the new rule without activating it. Commit the exact restricted rule and forced shell while enrollment remains unavailable. No direct old power verbs or broad sudo grants may coexist with v2.
5. Verify effective sudo includes only the no-argument helper and existing read-only queries; verify negative commands, root ownership, locked account, key restriction, and syntax. Restore restricted key access only after verification.
6. On the controller explicitly select v2 for this enrollment identity, disarmed; verify read-only v2 capability and clock plus old-command rejection. No silent protocol fallback.
7. Run positive/negative tests in a disposable VM with a stubbed power backend before physical acceptance. Verify expiry, duplicate request ID, collision, clock mismatch, crash after intent, full ledger and interrupted migration.
8. Failure must leave receiver disabled or restore the exact verified prior enrollment while controller remains disarmed. Preserve the v2 ledger for inspection. A journal with uncertain execution must never be deleted to force replay.

The migration installer, transaction recovery, explicit controller selection UI, ledger retention/rotation and removal are still pending. The read-only checks are not sufficient to prove race-free migration. No quorum, HA, cluster membership, SSH daemon or package changes are required for this design.

## Transaction sequencing foundation (not deployable)

P0 receiver migration sequencing tranche: added a standalone, non-deployed migration coordinator with private fsynced phase journal, nonblocking exclusive lock, explicit identity-bound rollback, and ordered backup/revoke/drain/stage/verify/enable callbacks. Five local tests use an inert host adapter and real temporary files; interruption scenarios do not replay migration. The actual host filesystem/SSH adapter, controller maintenance lease, safe re-enrollment/removal, ledger reconciliation and disposable VM tests remain mandatory. No runtime bundles, installer pins, live hosts or production channel changed.

## Disposable host-tree integration (not deployable)

P0 migration filesystem tranche: concrete private disposable host-tree adapter uses the actual managed relative paths and generated receiver artifacts. Binds exact original bytes/modes and candidate hashes to an enrollment digest; persists backup, revokes the key before changes, atomically replaces the existing sudo rule (never two rules), checks ownership/link/mode, requires guard/drain/verification callbacks, restores original files without deleting the v2 ledger. Eight regression cases cover real temporary-file transitions, partial stage rollback, denied checks, tampering, unsafe links and live-root refusal. Full CI required. Live host adapter, controller interlock, real SSH/sudo and removal still pending; the fixture deliberately refuses / and has no CLI. No runtime or production changes.
