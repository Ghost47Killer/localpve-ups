# Independent audit: final coordinated shutdown deadline

Baseline: `e52e1c72ee49cdf33c988e875f98f7e6f18ff4a1`.

**Finding A-01 (High; static source review):** `coordinated_dispatch` refreshed the battery cutoff throughout guest verification, but final `live_dispatch` passed only a fixed deadline to `bounded_delivery`. A newly reduced estimate during final SSH readiness could therefore be ignored at the final power request. Native automatic dispatch already supplied a refresh callback.

Correction: supply a group-wide reserve-adjusted fresh cutoff callback for completed automatic coordinated sequences. The existing bounded delivery function retains the minimum deadline before readiness and before power. Missing telemetry cannot extend a previously observed limit. Manual operations and expressly configured emergency fallback retain their existing behavior. No new authority, replay, or quorum override is introduced.

Regression fixture: simulate successful guest barriers, then a fresh cutoff that expires during the first final readiness check; neither host may receive a power request. Synthetic transport and clock only. Exact-commit CI and installed acceptance pending. No production deployment or release-channel change.

## Integration follow-up

The per-delivery minimum was not sufficient for a parallel coordinated group: a later member could see an increased or unavailable estimate after another member observed a shorter cutoff. The final-dispatch callback now serializes the shared group-wide minimum. It never renews the cutoff and does not change the explicitly authorized native fallback. A deterministic regression exercises both an increased estimate and a missing estimate after the first member observes expiry; neither member may send poweroff. This does not revoke a command already accepted by the OS, eliminate all scheduling races, or establish installed acceptance.
