# A-05: Missing receiver ledger must fail closed

Static review of d50e97f08ce1eab44aef54c8ceff1b2938e5350f. Missing requests.json previously produced empty records and retired identities, indistinguishable from first use. A removed file could therefore allow a previously accepted identity to execute again.

The reviewed fresh v1 migration now creates/syncs a private empty ledger before publishing the v2 helper or restoring restricted access. Both pre-enable verification calls require the exact empty preimage. Normal receiver reads, execution, v2 verification and archival refuse a missing ledger. A v1 rollback inspector can read an incomplete never-enabled v2 staging directory without granting v2 access. No request-handler reset or automatic reconstruction.

Offline tests cover fresh initialization, loss before enrollment restoration, and missing ledger before/after an accepted request with the same and a new ID. Existing candidate v2 installations lacking a ledger require an explicit trusted-console review. A consistent but older snapshot of a nonempty ledger is not detected by this change: rollback protection needs external durable evidence or owner reconciliation. No installed receivers modified.

Integration note: PR #24 uses the same receiver protocol/test files, including no-intent fixtures that must now expect the explicit empty preimage; PR #10 fresh re-enrollment must preserve the existing ledger and honor this required-initialization rule. Reconcile changes and run integrated CI before merge. Exact-head CI and installed acceptance pending.
