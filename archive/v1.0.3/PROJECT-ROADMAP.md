# UPS Control roadmap

**v1.0.3 is the release candidate on main.** The [approved production channel](../release-channel.json) remains **v0.5.4**. Merging implementation work does not authorize deployment or promotion.

## Milestones

| Milestone | Status on main | Scope |
|---|---|---|
| MS-01 · Reliability | Merged in [#7](https://github.com/Ghost47Killer/localpve-ups/pull/7) | Shared incident reservations, independent scheduling, deadline handling, evidence retention, installer and recovery foundations |
| MS-02 · Operator experience | Merged in [#8](https://github.com/Ghost47Killer/localpve-ups/pull/8) | Responsive dashboard, dependency and stage views, operation cards, history navigation, zoom and pan, settings navigation |
| MS-03 · Lifecycle | Partial, integrated in [#9](https://github.com/Ghost47Killer/localpve-ups/pull/9) | Manual worker and notification runtime removal, retained private state, serialized receiver maintenance and retirement, resumable dual-signed public key rotation |
| MS-04 · Simulation and data | Partial, integrated in #9 | Up to twelve synthetic phases with injected outcomes, bounded raw CSV pages and a scoped read-only HTTPS monitoring API |
| MS-05 · UPS compatibility | Partial, integrated in #9 | Standard RFC 1628 by default, explicit APC PowerNet and CyberPower profiles, read-only discovery |
| MS-06 · Independent and installed acceptance | Pending | [Entry criteria and evidence](NEXT-AUDIT-CHECKPOINT.md) and [deployment readiness matrix](VALIDATION.md) |

## Operating baseline

One dedicated Debian 13 controller protects standalone Proxmox hosts and non-HA clusters. Keep the controller outside any coordinated cluster it protects. Preserve minimal host changes, pinned restricted SSH, explicit enrollment and controller-last ordering. The website and optional services must remain outside the shutdown decision path. HA, Ceph, forced quorum and external notification infrastructure are not prerequisites.

The minimum acceptance baseline is **20 UPS devices and 10 Proxmox nodes**; keep the independent 32-node software capacity and maximum-inventory stress tests. New configurations default to **14 days of history**. Preserve explicit settings, including disabled history, during migration. At one-minute resolution, 14 days across 20 devices requires 403,220 samples including both endpoints. Five-second transitions can require 4,838,420. The shared SQLite budget is 6,000,000 rows and 1 GiB of database pages. Measure WAL separately. Keep the one-second chart query budget and report actual coverage and dropped samples.

Optional history yields to storage pressure below 256 MiB or 512 free inodes where reported. Keep one resizable VM disk (32 GB suggested starting size). A disposable 256 MiB preallocated reserve protects critical evidence; show advisory 75/85/95% utilization warnings. Dedicated telemetry volume and automatic resizing are out of scope. Fresh arming refuses critical or unknown headroom. A warning on an armed system requires attention because loss of durable storage can prevent dispatch. Preserve unresolved evidence and existing deadlines.

## Remaining development

1. **MS-03** Complete transactional removal of receiver v2 artifacts and fresh enrollment while retaining ledger identities and recovery evidence. Retirement revokes access; a separate candidate removes the exact sudo rule and root helper after retirement, followed by dedicated account/group and forced-shell removal. A root-owned enrollment tombstone and all ledgers remain ; candidate fresh-v2 staging recreates exact artifacts without authorizing a key. Controller-side fenced activation, abort and repeated generations remain open. Follow the [receiver lifecycle guide](RECEIVER-V2-MIGRATION.md).
2. **MS-04** Add exact historical decision replay. Retained observations describe a past decision. Synthetic scenarios exercise policy with injected outcomes and cannot recreate actual transport, retries, deadlines or cluster execution.
3. **MS-05** Complete the planned NUT transport and validate the [UPS model and firmware matrix](UPS-RUNTIME-COMPATIBILITY.md) on isolated devices. Keep existing standard SNMP installations independent of NUT.
4. **Scope decisions** Confirm whether integrated setup, help and localization remain in scope. Use [the reference project](https://github.com/ffind-dev/pve-ups) for comparison while preserving the single-controller design.

Track engineering dispositions in the [remediation register](../audits/CODEX-REMEDIATION-V1.0.3.md). Production promotion requires completion of the MS-06 gates and separate owner approval.

### MS-04 historical replay candidate

New automatic incident observations can retain a bounded, credential-free pre-trigger snapshot per planned node, including exact monotonic time, relevant readings (distinguishing missing from malformed), policy overrides, pre-decision counters, recovery gate and latch presence. The offline tool `python3 -I tools/replay-historical-decision.py INCIDENT.json` reuses the original decision kernel and compares trigger reasons and resulting scope state. It refuses a different kernel fingerprint, and explicitly reports missing snapshots or mismatch. The existing observation size cap is preserved; old incidents are not retroactively reconstructed. This implements the node-trigger decision component only: coordinated group selection, admission, readiness retries, runtime/stage deadlines and physical delivery still need separate replay evidence. No replay output can authorize power operations. Installed and independent acceptance remain pending.

The next replay tranche records the shared planner selection gates for every configured node, including nonselected nodes, coordinated group membership and recovery, native retry eligibility, and the planner's ordered targets/attempts/groups before coordinator filtering. It separately records which addresses survived the coordinator availability filter. The offline replay reuses the same pure selection and recovery functions, and clearly labels runtime budget and retry eligibility as recorded inputs. Lease acquisition, external receiver evidence, deadline contraction, actual dispatch and physical shutdown are not reproduced. The existing observation cap remains unchanged.

Stage allocation replay now captures the exact original clock, ordered cumulative windows, retained stage and retry cutoffs, positive-estimate inputs, and expected result for each planned target. Replay calls the shared allocation helper and compares results without any network or state writes. It does not reconstruct per-feed battery estimate retention, reboot translation, later dispatch deadline contraction or physical outcomes. All evidence remains within the existing observation cap; omitted stages report unavailable.

Battery retention replay captures the post-clock-checkpoint, pre-evaluation record for each planned target, with valid readings, ANY/ALL dependencies, historical feed membership, exact sample clocks, positive/zero-only provenance, recovery counters and a normalized epoch-equality flag. The monitor and offline replay share the original per-node update kernel. It verifies nonrenewable limits and recovered records without network or state writes. Clock checkpoint/reboot translation and live admission/transport remain outside this replay scope. The observation cap is unchanged; missing target captures are explicit.

Clock checkpoint replay records bounded pre/post retained limits, exact monotonic and wall samples, prior checkpoint reliability and normalized boot/epoch equality. The offline tool calls the original checkpoint function and compares its output, including reboot translation, backwards wall time expiry and same-boot discontinuity. Real boot IDs are omitted. This captures the checkpoint associated with a recorded incident decision, not every prior reboot or monitoring cycle. Capture may be omitted to respect the observation cap. Admission and actual delivery remain separate evidence.

Admission replay now records stage/unit ordering and the actual busy, worker, lease and coordinator gate outcomes, then reconstructs admitted/deferred addresses from that recorded trace. Recent incident detail also exports closed delivery categories and unique-answer counts; missing and duplicate answers remain uncertain, pending work remains pending, and accepted never proves physical poweroff. The offline tool cross-checks admission and delivery evidence without obtaining locks or sending commands. Capture remains bounded and may be unavailable when the existing observation budget is exhausted. This is recorded-gate reconstruction, not recreation of external receiver behavior, guest barriers or every live dispatch deadline. Consolidated regression and installed/independent acceptance remain pending.
