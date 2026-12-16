# Node recovery and dashboard follow-up — isolated development candidate

Based on PR #43 at ac1eb33096bbc93429b6f13463e71164896def4a. Not a production release; do not merge independently into main before the consolidated baseline and release version are settled.

Candidate changes:
- Keep Proxmox sidebar navigation and its Shutdown policy subtab; remove duplicate Protection sidebar link.
- Show Monitoring and Protection as color-coded controls with accessible status labels.
- Use the same current scheduled receiver observation in the inventory, dashboard and dependency diagram. Never promote unverified enrollment or unknown live health to Ready. Transport failure and rejected verification are not currently distinguishable.
- Switch to a target one-second UPS poll cadence after a valid on-battery observation; retain fast cadence through incomplete/invalid readings until all feeds report utility.
- Request a scheduled read-only receiver verification on utility return and retry failed enrolled receivers at a target 15-second delay, retaining the existing outage/dispatch and maintenance executor gates and disabled-check preference.

Not yet validated: regression and security CI, installer/version increment and exact production publication, live receiver recovery, manual refresh initiating a read-only check, distinct transport failure classifications, accurate protection readiness, and effective polling cadence in the telemetry display. Shorter sampling changes the elapsed time represented by the configured confirmation count; verify this deliberately under replay, low-battery emergency, multi-UPS, and communication-loss scenarios. No change to dispatch permissions or automatic arming.

Required tests before integration: verify all three UI views after success, stale/missing health, failed receiver, recovery and network refresh failure; accessible header labels and navigation; failed and recovered UPS sampling, mixed feeds, blocking SNMP, outage/dispatch gating, recovery scheduling, health disabled, configuration revision changes; existing full regression and security workflows. Preserve the automatic main publication path and perform no live shutdown during CI.
