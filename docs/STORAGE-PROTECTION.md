# Storage protection follow-up

Baseline: `6c889753c53cec0279cca8cc6eb4a001788bc459`. This tranche is an unaccepted development candidate, not a production deployment.

## Preserved sampling and capacity

- Monitoring/automatic decisions: configurable 5–60-second poll, default five seconds.
- History: one-minute samples plus detected source transitions (including communication loss); 14 days by default, 20 UPS and 10 nodes minimum acceptance baseline; 32-node independent software capacity and stress coverage retained; 6M rows and 1 GiB database page budget.
- Optional history yields below 256 MiB free or 512 free inodes (where reported). No automatic deletion of unresolved evidence.

## ST-01: Disposable preallocated incident capacity

A 256 MiB non-sparse file in the existing private controller state filesystem is allocated with Linux posix_fallocate, fsync and allocation verification. Allocation needs at least 512 MiB initial free space and healthy inode headroom. It is attempted on the maintenance executor after at least 60 seconds of observed utility and no pending automatic worker, at most every five minutes. No deliberate allocation begins on battery; an already-running allocation may finish after a transition. Allocation errors do not disable monitoring. A process crash may leave a partial reserve; only the validated disposable file is eligible for cleanup. A nonblocking cross-process lock serializes reserve writers and releases.

Before startup reconciliation, polling state writes and manual/automatic admission, byte pressure below the existing per-inventory minimum plus 16 MiB may release the disposable file. Releasing does not authorize dispatch: existing actual free-byte/free-inode checks and durable intent remain mandatory. Unknown capacity, unsafe paths, inode exhaustion, external quotas, concurrent writes, mount failures and physical storage faults can still prevent dispatch. The filesystem reservation is not a guarantee of available capacity on a thin-provisioned hypervisor or a snapshot/COW backend. No deadline is reset. Status is included in authenticated incident-storage telemetry and presented on the dashboard.

## Final single-disk scope

The owner chose one resizable VM disk, with 32 GB as a suggested starting size, not a measured minimum. Dedicated history volume and automatic disk provisioning are intentionally excluded (PR #20 closed). Keep existing bounded history: one-minute samples plus observed transitions, 14-day default, automatic pruning and WAL checkpointing. No extra compaction service or adaptive sampling required. Preserve existing unresolved evidence.

The controller filesystem dashboard reports monitor-usable utilization at 75% (warning), 85% (high), and 95% (critical), and reserve state. These advisory thresholds do not change existing byte/inode admission requirements or automatic protection policy. At high utilization expand the virtual disk and guest filesystem or safely free unrelated space; do not delete unresolved evidence. The app never resizes or repartitions disks. VM free space does not prove host thin-pool capacity.

## Remaining acceptance

Synthetic tests cover actual small-file allocation, allocation errors, unsafe paths, release, pressure, unchanged evidence and exact warning boundaries. Full-disk/inode exhaustion, concurrent admissions, restart, snapshot/restore and physical/virtual backing behavior require independent installed acceptance. Verify exact-head CI before merge and measured behavior before production promotion. No production changes.
