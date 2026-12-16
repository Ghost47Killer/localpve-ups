# Shutdown stages

## Purpose

UPS Control shutdown stages let operators order shutdown request dispatch across eligible systems during a power outage. They are useful for sequencing dependent services without requiring every server to be sent a request at the same instant.

## Current implementation (v1.0.5)

A stage is a **dispatch-order group**, not a separate UPS battery threshold, a fixed delay, or confirmation of physical power-off.

| Stage | Meaning |
| --- | --- |
| 1 | First remote group (default) |
| 2–7 | Intermediate remote groups, in numerical order |
| 8 | Last remote group |
| 9 | Local controller, if configured and eligible for local shutdown; assigned internally |

- Existing UPS and node protection policies determine which nodes become eligible for shutdown. Staging orders the eligible nodes in a dispatch batch; membership in a stage does not itself trigger a shutdown or override eligibility.
- Empty stages are skipped. Members in the same stage are processed in parallel groups, subject to the dispatch implementation and safety checks.
- Independent nodes use their configured node stage. A coordinated cluster uses its configured cluster stage instead of individual member stages.
- Dispatch moves to the next stage after the current stage's bounded dispatch work returns; it does not necessarily wait for all physical machines to turn off.
- Stage windows and cumulative deadlines are bounded. A delayed stage cannot restart the original cumulative budget; an expired request may be recorded as not sent. Applicable battery-runtime cutoffs can further constrain dispatch. Failed or unreachable targets are subject to existing bounded retry and safety policies.
- A receiver acknowledgment means the request was accepted, not that the host or its guests are physically off. Ordering alone is not proof that dependencies have been drained.
- Local shutdown is ordered last within the eligible dispatch batch, not a guarantee that all remote machines have powered off. It must be explicitly configured and should not be assumed for a controller VM.

## Example: non-HA Proxmox environment

The following is an illustrative logical grouping, not an inventory of independently powered physical machines or a deployment instruction.

| Stage | Example workload or system |
| --- | --- |
| 1 | GhostDev, GhostLab, GhostTest development systems |
| 2 | Plex application server |
| 3 | Production Proxmox cluster |
| 4 | External storage (for example TrueNAS), if a supported, enrolled shutdown target |
| 9 | Local UPS Control controller, if configured |

```mermaid
flowchart TD
    T[Configured protection policy triggers eligible shutdowns]
    T --> S1[Stage 1: development systems]
    S1 --> S2[Stage 2: Plex]
    S2 --> S3[Stage 3: production Proxmox]
    S3 --> S4[Stage 4: external storage if supported]
    S4 --> S9[Stage 9: local controller if configured]
```

For a non-HA Proxmox cluster sharing UPS protection, use a common stage for nodes that should receive shutdown requests together. Use separate stages where there is a real dependency or an operational reason. A coordinated cluster has its own guest-stop and shutdown policy; do not confuse that policy with the global stage number.

If GhostDev, Plex or other examples are VMs on the same physical host, use the host's guest shutdown ordering rather than assuming each VM is a separate UPS Control target. Native TrueNAS support has not been established here. Do not configure a dependent storage system to power off based solely on earlier command acknowledgments; validate the actual dependency and completion behavior before deployment.

## Future enhancement — per-stage runtime thresholds (proposal only)

A separate enhancement could allow earlier shutdown of noncritical equipment during an outage to reduce load and preserve battery for critical infrastructure.

Example: UPS initially estimates 60 minutes of runtime.

| Group | Remaining estimated runtime threshold |
| --- | ---: |
| Development systems | 40 minutes |
| Application servers | 25 minutes |
| Critical infrastructure | 15 minutes |

These thresholds are illustrative, not existing stage settings or recommended production values. Estimated runtime changes with load and battery condition. A future design would need to preserve node/UPS dependency policies, redundant power logic, emergency behavior, persistent incident state, bounded retries, recovery/re-arm rules, and the restricted SSH architecture. It should define safe behavior for stale readings, threshold crossings, runtime changes, recovery during a staged incident, and controller shutdown. Require regression tests and physical acceptance before production use. No change to the application is authorized by this proposal.

## Live cluster shutdown — operator evidence

**Date reported:** December 16, 2026  
**Result:** Successful cluster shutdown, as reported by the operator.

The operator supplied two screenshots in the development conversation as supporting evidence of the cluster shutdown. The original image files were not accessible to the repository-writing session, so the screenshots are not yet archived in GitHub and their detailed contents have not been independently verified.

Evidence status: operator-reported success; screenshot artifacts pending attachment. This is a record of the reported live result, not a substitute for complete physical acceptance. Do not infer exact node counts, guest shutdown completion, timing, power-off state, trigger method, or tested software revision from this record alone. Preserve the existing release and safety acceptance gates.

## Implementation references

- [Stage grouping and effective stage](../src/pveups_modules/stages.py)
- [Dispatch, cumulative deadlines, and runtime safety logic](../src/pveups.py)
- [Stage deadline regression tests](../tools/test-stage-deadlines.py)
- [Project roadmap](PROJECT-ROADMAP.md)

This guide describes inspected source behavior, not a new physical acceptance test or production release approval.
