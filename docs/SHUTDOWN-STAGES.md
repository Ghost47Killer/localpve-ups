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

## Live manual cluster shutdown — virtual lab evidence

**Event:** December 16, 2026, 06:24:33 UTC (01:24:33 EST).  
**Cluster:** Main.  
**Verdict:** PASS for observed manual cluster shutdown in the virtual lab (3/3 accepted requests; three Proxmox test VMs shown stopped; controller shown running).

The operator supplied two screenshots. The first shows UPS Control's "Actual cluster shutdown: Main — Review per-node delivery" receipt:

| Node | Address | Receiver result |
| --- | --- | --- |
| Test 01 | 192.168.3.4 | SENT — ACCEPTED — physical poweroff unverified |
| Test 02 | 192.168.3.5 | SENT — ACCEPTED — physical poweroff unverified |
| Test 03 | 192.168.3.6 | SENT — ACCEPTED — physical poweroff unverified |

All three nodes are displayed as Parallel and Verified for shutdown, assigned to Main and the same Eaton UPS (192.168.3.13). Global thresholds shown are 30% / 10 min; automatic protection is Off in the screenshot.

The second screenshot shows the independent hypervisor inventory: 40001 (UPSController) has a green running indicator; 40002 (Proxmox01), 40003 (Proxmox02) and 40004 (Proxmox03) show gray stopped indicators. Together, the screenshots support successful manual shutdown of the three virtual Proxmox hosts, with the controller remaining online. The screenshot does not independently establish a one-to-one IP-to-VM-ID mapping.

Remaining result verification: inspect host/guest shutdown logs if graceful guest completion needs to be established, and retain the exact installed build identity and independent hypervisor state with the acceptance record. This test does not establish automatic battery-trigger behavior, physical bare-metal power-off, or multistage sequencing. No production acceptance gate is waived.

The screenshots were visually inspected in the conversation; original binary attachments are not yet archived in this repository because the available repository interface cannot transfer the local attachments directly. The text above transcribes the relevant evidence without claiming binary archival.

## Live automatic battery-triggered shutdown — acceptance evidence

**Date:** December 16, 2026.  
**Automatic operation finished:** 01:35:09 AM local time (06:35:09 UTC, using the operator's EST time zone).  
**Configured battery charge threshold:** 98% (operator confirmed).  
**Verdict:** PASS — three of three receiver requests accepted in the application screenshot; all protected equipment shut down successfully according to the operator.

The operator enabled automatic shutdown protection and allowed the UPS to discharge on battery toward the configured threshold. The subsequent Last shutdown activity screenshot contains two finished operations, each with three accepted results:

| Node | Address | Manual (01:24:33 AM) | Automatic (01:35:09 AM) |
| --- | --- | --- | --- |
| Test 01 | 192.168.3.4 | Accepted | Accepted |
| Test 02 | 192.168.3.5 | Accepted | Accepted |
| Test 03 | 192.168.3.6 | Accepted | Accepted |

Both cards state "Accepted; physical poweroff unverified" for each receiver. Six of six requests across the two distinct operations were accepted. This screenshot substantiates completion of the automatic dispatch operation and receiver acceptance, not independent proof of physical shutdown. The operator separately reported that everything shut down without observed problems. The earlier hypervisor screenshot supports only the manual test; it must not be attributed to the automatic test.

The earlier policy screenshot shows a 98% threshold, 10-minute runtime threshold and three consecutive critical readings. It predates the automatic run. Exact triggering telemetry, persisted incident/receiver logs, host/guest shutdown logs, independent final hypervisor state for the automatic run and exact installed build identity are not yet supplied. Physical bare-metal acceptance, other fault/recovery scenarios and formal release gates remain separate.

The 98% threshold was used to expedite testing, not as a recommended normal operating threshold. Restore the intended operational policy and explicitly review/re-arm protection before relying on it.

Screenshot evidence was visually reviewed and transcribed; binary image archival remains pending.

## Implementation references

- [Stage grouping and effective stage](../src/pveups_modules/stages.py)
- [Dispatch, cumulative deadlines, and runtime safety logic](../src/pveups.py)
- [Stage deadline regression tests](../tools/test-stage-deadlines.py)
- [Project roadmap](PROJECT-ROADMAP.md)

This guide describes inspected source behavior, not a new physical acceptance test or production release approval.
