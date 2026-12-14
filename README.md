# UPS Control v1.0.2 (development candidate)

PVEUPS monitors network UPS devices from a dedicated Debian 13 controller and requests graceful shutdown of standalone or clustered Proxmox hosts over restricted, pinned SSH. The website is called UPS Control.

**This candidate can power off real hosts.** Automatic protection is off on a fresh installation and after shutdown-related configuration changes or migration. Monitoring starts after saving the first UPS unless explicitly stopped. Physical acceptance and independent Codex review remain open. The [approved production channel](release-channel.json) remains v0.5.4.

## Getting started

1. [Install on a dedicated controller](docs/INSTALL.md) using a normal sudo administrator. Do not install the controller on Proxmox itself.
2. [Update an existing controller](docs/LOCAL-APPLIANCE.md) using the verified development channel for the latest passing main revision.
3. Add and test UPS devices; enter cluster IDs/names; add and enroll nodes, pin their host keys and attach UPS devices.
4. Review the [operator guide](docs/UPS-ONLY.md) and [cluster shutdown guide](docs/CLUSTER-SHUTDOWN.md), verify all targets, and enable protection only after reviewing the saved configuration.
5. Complete [physical acceptance](docs/VALIDATION.md) before production use.

## Operator controls

- Free-text cluster IDs/names, existing groups preserved, independent or coordinated shutdown; standalone nodes supported. Assign groups and attached UPS devices directly in the node table and save together. One active controller; multi-controller synchronization is deferred.
- Named UPS attachments per node, global/custom thresholds and monitor-only mode. Any assigned UPS can trigger the policy.
- Manual individual or group shutdown from Protection or Testing; two confirmations, no password re-entry.
- Friendly IPv4/CIDR allowlist editing without password re-entry; two confirmations to remove access; current browser must remain allowed.
- Automatic protection starts off. Enable with explicit confirmation and readiness checks, no password. Explicit disable requires the current password. Shutdown-related saves reset protection; monitoring reloads the new configuration.
- Dashboard node inventory, categorized Events, read-only connection testing, offline host cleanup and guarded re-enrollment.

## Documentation

- [Installation and password recovery](docs/INSTALL.md)
- [Migration, updater and rollback](docs/LOCAL-APPLIANCE.md)
- [Monitoring and protection](docs/UPS-ONLY.md)
- [Clusters, quorum and controller placement](docs/CLUSTER-SHUTDOWN.md)
- [Host cleanup script](tools/pveups-host-cleanup.sh)
- [Security boundaries](docs/SECURITY.md) · [Engineering audit (historical baseline)](docs/AUDIT.md)
- [Physical acceptance checklist](docs/VALIDATION.md) · [Changelog](CHANGELOG.md)
- [Current developer/Codex handoff](ai/ACTIVE-HANDOFF.md) · [GitHub Actions](https://github.com/Ghost47Killer/localpve-ups/actions) · [Operator controls PR #2](https://github.com/Ghost47Killer/localpve-ups/pull/2)

The fresh-install and launcher-bootstrap guides select the exact current passing main revision. Existing v1.0.0/1.0.1 launchers hardcode an older target version: replace them once using the verified launcher bootstrap before updating to v1.0.2. Development updates require a successful exact-main push regression. Never bypass this gate; keep real addresses, credentials, keys, enrollment scripts and backups private.

## Repository layout

- [src/](src/) — canonical controller and HTTPS web source.
- [tools/](tools/) — offline host cleanup, diagnostics and regression tests.
- [updates/](updates/) — migration code and historical ordered updates.
- [archive/](archive/) — retained historical installers and fixtures.

The workspace includes dedicated Proxmox and Clusters pages, a dashboard grouped by cluster, and a single tile-based Settings page. Manual shutdown begins with read-only connection checks (one initial attempt plus two retries, two seconds apart), followed by explicit confirmation. A failed check can be overridden using native best-effort shutdown; SSH identity and authentication remain mandatory. See [cluster shutdown](docs/CLUSTER-SHUTDOWN.md).
