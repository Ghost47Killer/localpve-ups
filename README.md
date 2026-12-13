# PVEUPS (localpve-ups)

**v0.2.3 — administrator-first VM lab release. Not approved for production.**

PVEUPS is an independent UPS monitoring appliance for Proxmox VE. Install the complete application only on a dedicated Debian VM. It polls Eaton, APC and CyberPower network UPS devices using read-only SNMP and sends narrowly restricted SSH requests to configured Proxmox nodes. No PVE API token or reboot privilege is required. Real UPS interoperability and production shutdown behavior are not yet validated.

## Start here

- [VM-first installation guide](docs/INSTALL.md)
- [Security boundaries](docs/SECURITY.md)
- [Production acceptance checklist](docs/VALIDATION.md)
- [Current single-file installer](pveups-installer-v0.2.3.sh)
- [Change history](CHANGELOG.md)

## VM-first installation

1. From a normal sudo-capable Debian administrator console, download and verify the installer. Run `bash pveups-installer-v0.2.3.sh install` (no sudo prefix). The interactive workflow automatically installs required dependencies (displaying package names), configures UPS units, generates enrollments, runs diagnostics and offers firewall activation and dry-run monitoring.
2. Run `vm-enroll PROXMOX_IP` in that VM. It creates a unique key for the node and prints a ready-to-paste enrollment script. The script is saved in your home under `pveups-enrollment/` (private directory, administrator-owned).
3. Paste the generated block into the intended Proxmox root or sudo administrator console. Confirm the local account creation; copy the PVE host public key from that trusted console.
4. Back on the VM, run `vm-config` and `vm-test`. Verify the host journal and denied operations before enabling the VM firewall and dry-run monitoring.

No intermediate workstation, root SSH from the VM, or full installer on Proxmox is required. Repeat enrollment for each node. All private keys, UPS credentials, monitoring code, thresholds, firewall and logs stay on the Debian VM. Proxmox receives only a small enrollment utility with public-key material. It installs a restricted local account, root-owned key directory, restricted login shell and exact sudo rule; it does not install packages or change/reload sshd configuration.

**Lab safety:** v0.2.3's generated receiver accepts only check and shutdown (dry run); shutdown-live is explicitly rejected, even if an old arming marker exists. Neither host nor VM arming is available through this version. The sudo rule itself still grants the exact poweroff invocation, so validate the real SSH/PAM and local-account boundaries. Never use the archived versions to enroll a new host.

## Architecture and status

One monitoring VM per independent non-HA cluster. Multiple UPS devices monitored concurrently; ANY confirmed critical UPS triggers the configured cluster. Remote nodes are dispatched in parallel, the VM-hosting node last. No automatic quorum overrides, HA changes or UPS write commands. Defaults: 30% charge, 10-minute runtime, 5-second polling, three critical readings. Confirm the actual power mapping and measured shutdown times before any future live release.

26 embedded regression tests are provided, including administrator identity, private enrollment export, generated shell/Python syntax and rejection of live requests. See CI for actual execution results. Live SSH, SNMP, nftables and shutdown behavior still need physical testing. See the acceptance checklist.

This repository is public: never commit actual generated enrollment scripts, inventory, IPs, private keys, credentials or configuration. Older installers are preserved for migration/removal and history only.
