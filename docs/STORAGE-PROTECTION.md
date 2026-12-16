# Storage protection follow-up

Baseline: `6c889753c53cec0279cca8cc6eb4a001788bc459`. This tranche is an unaccepted development candidate, not a production deployment.

## Preserved sampling and capacity

- Monitoring/automatic decisions: configurable 5–60-second poll, default five seconds.
- History: one-minute samples plus detected source transitions (including communication loss); 14 days by default, 20 UPS and 32 nodes; 6M rows and 1 GiB database page budget.
- Optional history yields below 256 MiB free or 512 free inodes (where reported). No automatic deletion of unresolved evidence.

## ST-01: Disposable preallocated incident capacity

A 256 MiB non-sparse file in the existing private controller state filesystem is allocated with Linux posix_fallocate, fsync and allocation verification. Allocation needs at least 512 MiB initial free space and healthy inode headroom. It is attempted on the maintenance executor after at least 60 seconds of observed utility and no pending automatic worker, at most every five minutes. No deliberate allocation begins on battery; an already-running allocation may finish after a transition. Allocation errors do not disable monitoring. A process crash may leave a partial reserve; only the validated disposable file is eligible for cleanup. A nonblocking cross-process lock serializes reserve writers and releases.

Before startup reconciliation, polling state writes and manual/automatic admission, byte pressure below the existing per-inventory minimum plus 16 MiB may release the disposable file. Releasing does not authorize dispatch: existing actual free-byte/free-inode checks and durable intent remain mandatory. Unknown capacity, unsafe paths, inode exhaustion, external quotas, concurrent writes, mount failures and physical storage faults can still prevent dispatch. The filesystem reservation is not a guarantee of available capacity on a thin-provisioned hypervisor or a snapshot/COW backend. No deadline is reset. Status is included in the authenticated incident-storage telemetry; UI presentation is a separate change.

## Remaining tranches

1. ST-02: supported dedicated telemetry filesystem, mount-identity checks, migration and rollback; never repartition an existing appliance automatically. Optional history must pause if its configured filesystem is missing, not silently spill onto critical storage.
2. ST-03: optional maintenance/retention review and early capacity warnings, without changing five-second polling or the existing historical recording policy.
3. ST-04: browser storage status, reserve state and capacity diagnostics; no arbitrary administrative disk commands.
4. ST-05: independent full-disk, inode exhaustion, allocation failure, simultaneous admission, restart, snapshot/restore and physical/virtual backing tests. Verify exact-head CI and measured storage behavior on isolated appliances before production approval.

This tranche adds synthetic pressure, actual small-file allocation, invalid path and allocation-failure regression cases. Installed-system behavior and exact-commit regression are pending. No production changes.
