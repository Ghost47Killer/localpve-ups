# A-02: shared recovery freshness

Independent static review at 6c889753c53cec0279cca8cc6eb4a001788bc459. The armed automatic planner explicitly discards stale collection intervals before invoking shared per-target recovery. The disarmed monitor calls the same recovery routine without that filter. A delayed utility observation could count as a first recovery sample, then a single fresh poll could release a prior manual/automatic same-outage latch.

Move the freshness constraint into shared recovery as defense in depth. A stale, future or nonfinite supplied collection timestamp cannot count as recovered utility; it resets recovery continuity. Preserve existing post-operation sample ordering, enrollment identity, receipts, target leases, old/current feed union and recovery delay. Legacy pure-test callers without a sample timestamp retain their existing contract; real monitor callers supply the timestamp.

Synthetic regression: disarmed monitor recovery with a delayed successful utility collection, then one fresh sample, future-dated sample, and two fresh samples. Only the last fresh pair releases the latch. No power or network calls. Independent installed acceptance and exact-head CI pending.
