# UPS Control v1.0.3 (release candidate)

PVEUPS monitors network UPS devices from a dedicated Debian 13 controller and requests graceful shutdown of standalone or clustered Proxmox hosts over restricted, pinned SSH. The website is called UPS Control.

**This candidate can power off real hosts.** Automatic protection is off on a fresh installation and after shutdown-related configuration changes or migration. Monitoring starts after saving the first UPS unless explicitly stopped. Physical acceptance and independent Codex review remain open. The [approved production channel](release-channel.json) remains v0.5.4.

## Getting started

1. [Install on a dedicated controller](docs/INSTALL.md) using a normal sudo administrator. Do not install the controller on Proxmox itself.
2. [Update an existing controller](docs/LOCAL-APPLIANCE.md) using the single Production updater and its approved main revision.
3. Add and test UPS devices; enter cluster IDs/names; add and enroll nodes, pin their host keys and attach UPS devices.
4. Review the [operator guide](docs/UPS-ONLY.md) and [cluster shutdown guide](docs/CLUSTER-SHUTDOWN.md), verify all targets, and enable protection only after reviewing the saved configuration.
5. Complete [physical acceptance](docs/VALIDATION.md) before production use.

## Operator controls

- Free-text cluster IDs/names, existing groups preserved, independent or coordinated shutdown; standalone nodes supported. Assign groups and attached UPS devices directly in the node table and save together. One active controller; multi-controller synchronization is deferred.
- Up to 20 UPS devices and 32 Proxmox nodes, named attachments, ANY/ALL feed policies, global/custom thresholds and monitor-only mode. New configurations default to 14 days of telemetry history; existing explicit settings are preserved.
- Manual individual or group shutdown from Protection or Testing; two confirmations, no password re-entry.
- Friendly IPv4/CIDR allowlist editing without password re-entry; two confirmations to remove access; current browser must remain allowed.
- Automatic protection starts off. Enable with explicit confirmation and readiness checks, no password. Explicit disable requires the current password. Shutdown-related saves reset protection; monitoring reloads the new configuration.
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

The fresh-install and launcher-bootstrap guides select the exact current passing main revision. Existing v1.0.0–1.0.2 launchers hardcode older targets: replace them once using the verified launcher bootstrap before updating to v1.0.3. The single Production updater reads the approved release pin from main and verifies the exact pinned main push regression. A passing candidate is not automatically published. Never bypass this gate; keep real addresses, credentials, keys, enrollment scripts and backups private.

## Repository layout

- [src/](src/) — canonical controller and HTTPS web source.
- [tools/](tools/) — offline host cleanup, diagnostics and regression tests.
- [updates/](updates/) — migration code and historical ordered updates.
- [archive/](archive/) — retained historical installers and fixtures.
