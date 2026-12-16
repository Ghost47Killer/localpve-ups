# UPS Control roadmap

**v1.0.4 is the release candidate.** The [approved production channel](../release-channel.json) remains **v0.5.4**. Merging implementation work does not authorize deployment or promotion.

## Milestones

| Milestone | Status | Scope |
|---|---|---|
| MS-01 · Reliability | Integrated | Shared incident reservations, independent scheduling, deadline handling, evidence retention, installer and recovery foundations |
| MS-02 · Operator experience | Integrated | Responsive dashboard, dependency and stage views, operation cards, history navigation, zoom and pan, settings navigation |
| MS-03 · Lifecycle | Partial | Manual worker and notification runtime removal, retained private state, serialized receiver maintenance and retirement, resumable dual-signed public key rotation |
| MS-04 · Simulation and data | Partial | Up to twelve synthetic phases with injected outcomes, bounded raw CSV pages and a scoped read-only HTTPS monitoring API |
| MS-05 · UPS compatibility | Partial | Standard RFC 1628 by default, explicit APC PowerNet and CyberPower profiles, read-only discovery |
| MS-06 · Independent and installed acceptance | Pending | [Entry criteria and evidence](NEXT-AUDIT-CHECKPOINT.md) and [deployment readiness matrix](VALIDATION.md) |

## Operating baseline

One dedicated Debian 13 controller protects standalone Proxmox hosts and non-HA clusters. Keep the controller outside any coordinated cluster it protects. Preserve minimal host changes, pinned restricted SSH, explicit enrollment and controller-last ordering. The website and optional services must remain outside the shutdown decision path. HA, Ceph, forced quorum and external notification infrastructure are not prerequisites.

The minimum acceptance baseline is **20 UPS devices and 10 Proxmox nodes**; keep the independent 32-node software capacity and maximum-inventory stress tests. New configurations default to **14 days of history**. Preserve explicit settings, including disabled history, during migration. At one-minute resolution, 14 days across 20 devices requires 403,220 samples including both endpoints. Five-second transitions can require 4,838,420. The shared SQLite budget is 6,000,000 rows and 1 GiB of database pages. Measure WAL separately. Keep the one-second chart query budget and report actual coverage and dropped samples.

Optional history yields to storage pressure below 256 MiB or 512 free inodes where reported. Keep one resizable VM disk (32 GB suggested starting size). A disposable 256 MiB preallocated reserve protects critical evidence; show advisory 75/85/95% utilization warnings. Dedicated telemetry volume and automatic resizing are out of scope. Fresh arming refuses critical or unknown headroom. A warning on an armed system requires attention because loss of durable storage can prevent dispatch. Preserve unresolved evidence and existing deadlines.

## Maintenance and approval

Receiver retirement and re-enrollment, historical decision replay and NUT transport have automated coverage. Installed lifecycle, full incident replay and hardware compatibility remain partial. See the [prior roadmap](../archive/v1.0.3/PROJECT-ROADMAP.md) for history.

Production promotion requires the MS-06 publication checks and separate owner approval. The [v1.0.4 physical testing deferral](RELEASE.md#v104-decision) leaves hardware validation open before automatic protection can be enabled.
