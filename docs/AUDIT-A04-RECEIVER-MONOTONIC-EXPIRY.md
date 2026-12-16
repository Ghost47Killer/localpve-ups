# A-04: Receiver v2 local expiry must not renew

Static review of d50e97f08ce1eab44aef54c8ceff1b2938e5350f. The v2 receiver validated the wall-clock request expiration at entry, before intent and after syncing the ledger. A backward wall-clock adjustment during processing could increase the originally observed remaining lifetime (provided issued time remained within permitted skew).

Anchor an additional monotonic upper bound at receiver entry. Keep the existing wall-clock checks and require both before persisting new intent and before the fixed command. If the bound expires after intent, record uncertain and do not execute; the same identity remains non-replayable. Reject nonfinite clock observations. No wire format, TTL, fixed command, privilege, ledger schema or enrollment changes.

Offline regression fixtures cover expiry during an in-flight backwards clock adjustment, expiry before intent, invalid clock observations and repeated-ID suppression. This does not authenticate wall time before arrival, restore missing ledgers, eliminate the final scheduling race after the last check, or revoke a command accepted by the OS. Existing host-clock validation and isolated installed acceptance remain required. Candidate receiver artifacts must be rebuilt and reviewed; no live helper is replaced by this PR. Exact-head CI pending.
