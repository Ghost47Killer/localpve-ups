# UPS Control v1.0.1 (development candidate)

The UPS Control website is the management interface for PVEUPS. PVEUPS monitors network UPS devices from a dedicated Debian 13 controller and requests graceful shutdown of standalone or clustered Proxmox hosts over restricted, pinned SSH.

**This build can power off real hosts.** Monitoring starts when you save the first UPS. Automatic protection requires separate authorization. Physical acceptance is pending and the [approved update channel](release-channel.json) remains at v0.5.4.

- [Install on a new VM](docs/INSTALL.md#fresh-installation--copy-and-paste) · [Reset web administrator password](docs/INSTALL.md#reset-the-web-administrator-password)
- [Remove and re-enroll nodes](docs/INSTALL.md#remove-and-re-enroll-a-node) · [Offline host cleanup](tools/pveups-host-cleanup.sh)
- [Upgrade v0.5.4 or an earlier v1.0.0 build](docs/LOCAL-APPLIANCE.md)
- [Configure monitoring and shutdown policy](docs/UPS-ONLY.md)
- [Perform the R620 shutdown and physical acceptance checks](docs/VALIDATION.md)
- [Security boundaries](docs/SECURITY.md) · [Engineering audit](docs/AUDIT.md) · [Changelog](CHANGELOG.md)
- [Verified application run](https://github.com/Ghost47Killer/localpve-ups/actions/runs/49193697616) · [Developer handoff](ai/ACTIVE-HANDOFF.md)

The pinned v1.0.1 application regression passed. Use the [one-time verified launcher bootstrap](docs/LOCAL-APPLIANCE.md#one-time-v100-launcher-bootstrap) for an existing v1.0.0 VM; the approved production channel remains unchanged. Keep deployment keys, enrollment scripts, configuration, backups and operator evidence private.

## Repository layout

- [Current application](src/) contains the controller and HTTPS website.
- [Tools](tools/) includes offline host cleanup, diagnostics and regression tests.
- [Updates](updates/) contains the v1.0.1-compatible migration and the ordered upgrade scripts for older appliances.
- [Archive](archive/) preserves historical installers and test fixtures.

## Cluster development branch

The [cluster shutdown guide](docs/CLUSTER-SHUTDOWN.md) describes the new coordinated shutdown candidate, independent policies and dedicated physical PC option. The pinned installer and approved channel above are unchanged until the candidate is reviewed and merged. Do not use branch artifacts on production hosts before physical acceptance.
