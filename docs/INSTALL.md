# Fresh Debian VM installation

> **Latest standalone installer: v0.3.1 (generic lab lineage).** The current local appliance release is v0.5.4; there is not yet a verified fresh-install path to that version. Do not use this installer on an existing local appliance.

## Prerequisites

A fresh dedicated Debian 13 VM with a normal sudo-capable administrator, console access, 1 vCPU, 1 GB RAM recommended, 8 GB disk, and network access to the intended UPS and Proxmox management networks. Configure the VM network externally. Allow temporary Debian repository and GitHub HTTPS access. Install curl and CA certificates if absent.

## Install the generic lab release

Run as the normal Debian administrator, not root. The script is pinned to a reviewed historical commit and checksum. It installs dependencies, runs its embedded self-tests and creates the HTTPS management application.

```bash
clear
(
    set -Eeuo pipefail
    umask 077
    file=pveups-installer-v0.3.1.sh
    curl -fS --proto '=https' --connect-timeout 10 --max-time 120 \
      "https://raw.githubusercontent.com/Ghost47Killer/localpve-ups/31aa4704f4a32be7ee3bdc2334c801c23bd9d765/$file" \
      -o "$HOME/$file"
    printf '%s  %s\n' \
      '5ecad03ca6f74513bdca568892e070563d55e11cee681e5c0037fc45e0392340' \
      "$HOME/$file" | sha256sum -c -
    bash -n "$HOME/$file"
    bash "$HOME/$file" install
)
```

Select the management interface and allowed browser source IP or CIDR. Verify the printed TLS fingerprint, sign in on port 8443, change the initial password, and configure UPS and Proxmox endpoints in the browser.

The installer supports dry runs only. See the [v0.3.1 UPS-only guide](UPS-ONLY.md), [historical installation and recovery instructions](../archive/docs/INSTALL-v0.3.0.md), and [security guidance](SECURITY.md).

## Existing local appliance

Do not run the generic installer. Use the [local appliance update guide](LOCAL-APPLIANCE.md#github-hosted-updater). The updater intentionally refuses the generic v0.3.1 marker, because the local source baseline differs.
