# A-06: Signed update final utility admission

Static review of d50e97f08ce1eab44aef54c8ceff1b2938e5350f. The signed updater rechecked utility before preparing the rollback backup, but backup copies, syncs and boot-gate installation can take time. A transition during preparation could therefore be missed before monitor shutdown.

Recheck the existing maintenance preflight and manual-idle gate after durable backup and boot-gate preparation, before publishing the recovery marker or write fence. Refusal leaves original managed bytes and running services unchanged, with only an inert private backup and inactive boot gates. The original preflight and signed-idle checks remain in place.

Offline regression injects utility loss at the final admission callback after plan creation, verifies no managed file mutation, no recovery marker, no write fence, no stop command and no pending-index invalidation. This narrows but cannot eliminate the interval between the last power observation and stopping services. It does not change the installed legacy telemetry contract or permit updates during armed protection. Installed power-transition/rollback acceptance and exact-head CI remain required.

A whole-machine snapshot rollback of receiver state cannot reliably be detected using only data inside the restored VM. Preserve independent controller/receiver evidence and require trusted-console reconciliation before re-enabling after any snapshot restore. No new remote witness or automated snapshot reset is introduced.
