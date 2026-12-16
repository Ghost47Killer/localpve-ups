# A-03: Validate journal identity before reconciliation

Static review at 6c889753c53cec0279cca8cc6eb4a001788bc459. The startup/manual reconciliation callers checked archived filenames only after operation_reconcile could classify and persist a running journal. A mismatched copied or corrupt journal could therefore be rewritten before the operation was refused. The manual latest-to-archive branch did not check that archive identity at all when the pending index was already initialized.

Bind the record ID to the actual journal filename before owner-lease lookup or mutation, including terminal records. The fixed manual latest-view filename remains supported, with a valid operation ID. Preserve the exact mismatched bytes and pending marker for administrator review. No new power authority or replay behavior.

Synthetic tests cover running and finished mismatches in both indexed modes, retained pending markers, no owner lookup, and a mismatched manual archive linked from the latest view. Exact-head CI and installed acceptance pending.
