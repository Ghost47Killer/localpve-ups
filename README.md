# PVEUPS — Proxmox UPS Controller

A dedicated Debian VM monitors network UPS devices and communicates with enrolled Proxmox nodes using restricted SSH. The application provides a web dashboard, UPS monitoring, policy configuration, simulation and test history.

**Current verified lab release: v0.5.4.** [Regression results](https://github.com/Ghost47Killer/localpve-ups/actions/runs/49164291676). Physical dry-run command delivery has been verified. Actual poweroff and production approval are not included.

## Fresh installation

[**Install PVEUPS — copy-and-paste command**](docs/INSTALL.md#fresh-installation--copy-and-paste)

## Get started

| What you want to do | Start here |
| --- | --- |
| Install on a fresh Debian VM | [Installation guide](docs/INSTALL.md) · [Fresh installer v0.5.4](pveups-install.sh) |
| Update an existing local appliance | [Update guide](docs/LOCAL-APPLIANCE.md#github-hosted-updater) · [Updater script](pveups-update.sh) |
| See the current approved version | [Release channel](release-channel.json) |
| See what changed | [Changelog](CHANGELOG.md) |
| Check security and testing | [Security](docs/SECURITY.md) · [Validation](docs/VALIDATION.md) |

**Fresh installer candidate:** `pveups-install.sh` builds the complete v0.5.4 application before installing it once. It does not apply intermediate system upgrades. Fresh installer CI and physical acceptance are required. Browser management supports allowlist/SSH changes; changing the management IP/interface is console-only on the reconstructed fresh baseline. Existing appliances continue using their original updater.

## Existing appliance updates

Run from the normal Debian administrator account, after installing the verified updater as described in the [update guide](docs/LOCAL-APPLIANCE.md#github-hosted-updater):

```bash
clear
bash ~/pveups-update.sh
```

The updater downloads sequential migrations from the approved release commit, verifies checksums and CI, restores temporary download access before installation, and preserves existing settings. Earlier launchers remain compatible with the currently pinned release; install the revised launcher before a future release uses the new folder layout.

## Repository layout

- `pveups-install.sh` — one fresh-install entrypoint for v0.5.4.
- `pveups-update.sh` — centralized local-appliance updater.
- `updates/` — versioned local migrations, retained for sequential upgrades.
- `archive/` — historical installers and earlier documentation.
- `docs/` — installation, maintenance, security and validation guides.
- `src/`, `tools/`, `ai/` — application source, test tools and developer handoff.
- `release-channel.json`, `SHA256SUMS` — release metadata and integrity checks.

## Development

[Active handoff](ai/ACTIVE-HANDOFF.md) · [GitHub Actions](https://github.com/Ghost47Killer/localpve-ups/actions) · [Historical README](archive/README-history.md).

Lab only. Do not publish generated node enrollment scripts, credentials, private keys or deployment backups.
