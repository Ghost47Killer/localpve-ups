# PVEUPS — Proxmox UPS Controller

A dedicated Debian VM monitors network UPS devices and communicates with enrolled Proxmox nodes using restricted SSH. The application provides a web dashboard, UPS monitoring, policy configuration, simulation and test history.

**Current verified lab release: v0.5.4.** [Regression results](https://github.com/Ghost47Killer/localpve-ups/actions/runs/49164291676). Physical dry-run command delivery has been verified. Actual poweroff and production approval are not included.

## Fresh installation — copy and paste

Run the entire block in a fresh Debian 13 VM console as a normal sudo-capable administrator (not root and not on the Proxmox host). Temporary Internet access is required. This downloads the pinned v0.5.4 installer, checks its GitHub regression result and SHA-256, then automatically runs it. It stops if CI has not passed. Physical fresh-install acceptance is still required.

```bash
clear
(
    set -euo pipefail
    umask 077
    [[ $EUID != 0 && ! -e /usr/bin/pveversion ]]
    systemd-detect-virt --vm --quiet
    sudo -v
    if ! command -v curl >/dev/null || ! command -v python3 >/dev/null ||
       [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
        sudo apt-get update
        sudo apt-get install -y curl ca-certificates python3
    fi

    REF=143f560e82057c8811adc964838698d91feac3d3
    REPO=Ghost47Killer/localpve-ups
    WORK=$(mktemp -d)
    trap 'rm -rf -- "$WORK"' EXIT
    curl -fsS --proto '=https' --connect-timeout 10 --max-time 60 \
        "https://api.github.com/repos/$REPO/actions/runs/49171994018" \
        -o "$WORK/ci.json"
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("head_sha")==sys.argv[2] and d.get("conclusion")=="success" else "Installer CI has not passed; no installation performed.")' "$WORK/ci.json" "$REF"
    curl -fsS --proto '=https' --connect-timeout 10 --max-time 120 \
        "https://raw.githubusercontent.com/$REPO/$REF/pveups-install.sh" \
        -o "$WORK/pveups-install.sh"
    printf '%s  %s\n' '8b42e58bf3693335f3f57080ce3fa8fefc8a24f5d276a4dcd1e3b76fe1777d13' "$WORK/pveups-install.sh" |
        sha256sum -c -
    bash -n "$WORK/pveups-install.sh"
    bash "$WORK/pveups-install.sh" install
)
```

Follow the prompts for management interface and permitted browser networks. SSH stays enabled by default, restricted to the authorized management network; disable it later in Settings → Network → SSH settings. Save the initial administrator password and verify the printed TLS certificate fingerprint before signing in. The updater is installed automatically for future releases.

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
