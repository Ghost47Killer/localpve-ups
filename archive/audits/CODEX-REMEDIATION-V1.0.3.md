# v1.0.3 remediation register

This register distinguishes changes on main from independent acceptance. The [roadmap](../../docs/PROJECT-ROADMAP.md) tracks milestone scope. Record future verification against a fixed revision using the [MS-06 checklist](../../docs/NEXT-AUDIT-CHECKPOINT.md).

## Historical evidence

- [Earlier engineering review](AUDIT.md)
- [First independent audit at 5b19a65](CODEX-AUDIT-V1.0.3.md)
- [Second audit findings at 270e553 and the original remediation chronology](https://github.com/Ghost47Killer/localpve-ups/blob/c20e0a3e87f5ec1f6cac5763445e1bc2275d6332/docs/CODEX-REMEDIATION-V1.0.3.md#second-independent-pre-release-audit-2026-12-15)
- [Third independent audit at 7674d338](CODEX-AUDIT-3-V1.0.3-7674d338.md)

Each report describes its own snapshot. The third audit predates the later reliability, UI and lifecycle merges. Preserve those reports unchanged.

## Disposition for the next review

| Findings | Implementation on main | Evidence still needed |
|---|---|---|
| H-01–H-04, M-02, M-05 | Independent admission and recovery, shared manual/automatic delivery reservations, operation ownership and explicit archive compaction | Preserve concurrency, no-replay, restart, interrupted compaction and restored-reference cases |
| H-05–H-07, M-07–M-08 | Per-feed limits, zero-only estimates separated from positive hard cutoffs, telemetry freshness and final deadline refresh | Reproduce mixed zero/positive sequences across redundant feeds, delayed admission, restarts and previously allocated limits |
| H-08, M-03, R-01 | Coordinated minimum raised to 100 seconds, final guest barrier and late identity checks | Verify feasible timing with latency, partial or changed membership, quorum loss, HA changes, Hold and expressly authorized Native fallback |
| M-01, M-04, M-09–M-10 | Indexed charts, transactional history count, pending-operation index, terminal owner cleanup and invalidated legacy evidence cache | Measure live polling and admission at scale, fallback scans, inode pressure and recovery after capacity refusal |
| M-06, L-01, L-02, R-02 | Shared clock provider, separated coordinator modules, deterministic bundles, formatting changes and reboot budget reconstruction | Check clock discontinuities, reboot downtime, independent assembly and source cleanliness |
| M-11–M-12 | Timing range and receiver outcome presentation revised | Compare both themes with backend evidence, including stale data, long estimates and ambiguous outcomes |
| I-01, R-03 | Retirement preserves request identities. Old readers can refuse the retired-ID format. | Exercise installed migration and rollback without losing the ledger or confusing acceptance with physical poweroff |
| R-04–R-05 | Signed recovery, trust provisioning and rotation, firewall boot guard and effective-policy inspectors | Demonstrate interrupted replacement, key and sequence continuity, rollback and effective privileges on isolated installations |

No new finding is closed by this consolidation. Record independent results and outstanding limitations separately from implementation history.
