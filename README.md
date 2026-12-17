# UPS Control v1.0.9

PVEUPS monitors network UPS devices from a dedicated Debian 13 controller and requests graceful shutdown of standalone or clustered Proxmox hosts over restricted, pinned SSH. The website is called UPS Control.

**UPS Control can power off real hosts.** Automatic protection starts off. An authorized update can restore previously enabled protection only after fresh safety checks. Shutdown-related edits require disarming first. Monitoring starts after saving the first UPS unless explicitly stopped. Complete [site validation](docs/VALIDATION.md) before enabling protection. See the [live production pin](release-channel.json).

## Getting started

1. [Install on a dedicated controller](docs/INSTALL.md) using a normal sudo administrator. Do not install the controller on Proxmox itself.
2. [Update from GitHub](docs/LOCAL-APPLIANCE.md) using **Update UPS Control** or SSH. Existing v1.0.7 and earlier installations need the verified one-time PowerShell launcher replacement if the browser updater is blocked. Once fixed, compatible future 1.0.x releases can be installed from the approved production channel.
3. Add and test UPS devices; enter cluster IDs/names; add and enroll nodes, pin their host keys and attach UPS devices.
4. Review the [operator guide](docs/UPS-ONLY.md) and [cluster shutdown guide](docs/CLUSTER-SHUTDOWN.md), verify all targets, and enable protection only after reviewing the saved configuration.
5. Complete [physical acceptance](docs/VALIDATION.md) before production use.

## Operator controls

NUT is monitoring-only. Configuring any NUT endpoint blocks automatic protection for the controller. Use the [compatibility guide](docs/UPS-RUNTIME-COMPATIBILITY.md) before changing drivers.

- Free-text cluster IDs/names, existing groups preserved, independent or coordinated shutdown; standalone nodes supported. Assign groups and attached UPS devices directly in the node table and save together. One active controller; multi-controller synchronization is deferred.
- Up to 20 UPS devices and 32 Proxmox nodes, named attachments, ANY/ALL feed policies, global/custom thresholds and monitor-only mode. New configurations default to 14 days of telemetry history; existing explicit settings are preserved.
- Manual individual or group shutdown from Proxmox management; two confirmations, no password re-entry.
- Friendly IPv4/CIDR allowlist editing without password re-entry; two confirmations to remove access; current browser must remain allowed.
- Automatic protection starts off. Enable with one click in an authenticated session after readiness checks. Explicit disable requires the current password. Disarm before editing inventory or shutdown policy.
- Dashboard node inventory, categorized Events, read-only connection testing, offline host cleanup and guarded re-enrollment.

## Documentation

- [Milestones and remaining scope](docs/PROJECT-ROADMAP.md) · [Prior audits and remediation](docs/CODEX-REMEDIATION-V1.0.3.md)
- [UPS profiles and telemetry](docs/UPS-RUNTIME-COMPATIBILITY.md) · [Incident evidence](docs/INCIDENT-RECONCILIATION.md)
- [Receiver migration and retirement](docs/RECEIVER-V2-MIGRATION.md) · [Optional services and trust rotation](docs/OPTIONAL-SERVICES.md)

- [Installation and password recovery](docs/INSTALL.md)
- [Migration, updater and rollback](docs/LOCAL-APPLIANCE.md)
- [Monitoring and protection](docs/UPS-ONLY.md)
- [Clusters, quorum and controller placement](docs/CLUSTER-SHUTDOWN.md)
- [Host cleanup script](tools/pveups-host-cleanup.sh)
- [Security boundaries](docs/SECURITY.md) · [Engineering audit (historical baseline)](docs/AUDIT.md)
- [Physical acceptance checklist](docs/VALIDATION.md) · [Changelog](CHANGELOG.md)
- [Current developer/Codex handoff](ai/ACTIVE-HANDOFF.md) · [GitHub Actions](https://github.com/Ghost47Killer/localpve-ups/actions)

Standard installations trust GitHub and the maintainers. The [installer](docs/INSTALL.md) checks the exact production commit, successful main regression and SHA-256. Existing v1.0.0–v1.0.4 installations need the [one-time bootstrap](docs/LOCAL-APPLIANCE.md#one-time-launcher-bootstrap-for-v100v104). Signed-only installations require verified signed staging and cannot use this standard release without a matching signature. See the [release policy](docs/RELEASE.md).

## Repository layout

- [src/](src/) — canonical controller and HTTPS web source.
- [tools/](tools/) — offline host cleanup, diagnostics and regression tests.
- [updates/](updates/) — migration code and historical ordered updates.
- [archive/](archive/) — retained historical installers and fixtures.
