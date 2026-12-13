# PVEUPS (localpve-ups)

**Version 0.2.1 — LAB ONLY. Not approved for production shutdowns.**

PVEUPS monitors network UPS equipment from an isolated Debian VM and sends restricted SSH requests to Proxmox VE nodes. It is an independent implementation, not the upstream PVE-UPS API-based application. It is intended for three non-HA clusters, one independent monitoring VM per cluster, with Eaton, APC and CyberPower UPS support subject to hardware validation.

## Start here

- [Installation and lab testing guide](docs/INSTALL.md)
- [Security model and host changes](docs/SECURITY.md)
- [Production acceptance checklist](docs/VALIDATION.md)
- [Current self-contained installer](pveups-installer-v0.2.1.sh)
- [Release history](CHANGELOG.md)

**Do not run host-arm or vm-arm.** The VM's normal live-arming command is disabled in this revision, but host-arm still exists and can authorize a real remote poweroff. The normal shutdown request is a dry run. Keep all endpoints disarmed until an approved maintenance-window test.

## Architecture

```text
Read-only SNMP UDP/161
Eaton / APC / CyberPower UPS network
                |
       isolated Debian VM
       monitoring + decisions
                |
        SSH TCP/22, per-node key
        /       |       \
     PVE 1    PVE 2    PVE 3
```

Poll all assigned UPS devices concurrently. ANY confirmed critical UPS triggers the entire configured cluster (for distributed, nonredundant power). Dispatch remote-node SSH requests concurrently; contact the VM-hosting node last after bounded retries. No HA handling or automatic quorum manipulation. Do not treat ping failure as proof of poweroff.

## Minimal Proxmox footprint

The host installer adds a dedicated local user, a root-owned key directory and restricted login shell, and one sudoers rule:

```sudoers
pveups ALL=(root) NOPASSWD: /usr/bin/systemctl poweroff
```

No new host service, monitoring agent, Proxmox API token, SSH daemon configuration change or reload, automatic package installation, network change or /etc/pve modification. An incompatible existing SSH policy or missing sudo causes setup to stop. The host receiver is the only custom host code.

## Lab quick start

Download the installer on a trusted workstation, inspect it, verify its SHA-256 against [SHA256SUMS](SHA256SUMS), then transfer the same file to the fresh Debian VM and each lab host using existing administrative access. Do not pipe unreviewed remote scripts into a root shell.

Run on Debian VM (root, or use sudo if configured):

```bash
clear
bash pveups-installer-v0.2.1.sh self-test
bash pveups-installer-v0.2.1.sh vm-init
bash pveups-installer-v0.2.1.sh vm-key PROXMOX_IP
```

Replace PROXMOX_IP with the actual management IPv4. Repeat vm-key for each node. On each Proxmox console as root:

```bash
clear
bash pveups-installer-v0.2.1.sh host-setup
```

Enter the VM source IP and its node-specific public key. Copy the host Ed25519 public key from the trusted console. Back on the VM as root:

```bash
clear
bash pveups-installer-v0.2.1.sh vm-config
bash pveups-installer-v0.2.1.sh vm-test
```

Do not proceed if any check fails. See the full guide for firewall, simulation, monitoring, removal and troubleshooting.

## Status

The current installer passed Bash syntax checks and 22 local regression tests. These are mocked/unit tests, not physical-device, SSH daemon, nftables, or actual Proxmox shutdown validation. The first target is an Eaton 5PX 1500 with an SNMP-capable network card. No production readiness claim is made.

Older versions are retained under archive/ for history and migration only. Do not use them for a new installation.

Never commit actual UPS credentials, private keys, inventory, live configuration or production network details to this public repository.
