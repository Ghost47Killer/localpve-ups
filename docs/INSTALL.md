# Installation and lab test guide — v0.2.1

> LAB ONLY. Do not arm either endpoint or install on production clusters until the validation checklist is completed. This guide starts with one home Proxmox node and an Eaton 5PX 1500. It never requests a live shutdown.

## 1. Prerequisites

- Dedicated fresh Debian 13 minimal VM, 1 vCPU, 512 MB RAM, 8 GB disk. No desktop, Docker, web server or inbound SSH required. Use the Proxmox VM console.
- Two vNICs: UPS VLAN (UDP 161 to UPS cards), and management VLAN (TCP 22 to selected PVE nodes). Existing IP addressing, VLANs and routes must be configured by the administrator. Use stable IPv4 addresses; source-IP restrictions will fail if the VM address changes.
- Keep the network switch and UPS card powered throughout an outage. Prefer independent external network ACLs. Ensure IP forwarding is disabled (verify below); the installer firewall blocks forwarding but does not change kernel forwarding sysctls.
- Temporary Debian package repository access during installation. No routine internet access required after the VM firewall is enabled.
- On each PVE node: existing working OpenSSH server on TCP 22, Python 3, sudo/visudo, ssh-keygen, systemctl and an Ed25519 host key. Console/root access. The installer does not install packages on PVE or change sshd configuration.
- Configure the UPS network card with a read-only SNMP account restricted to the monitor's UPS-side IP. Prefer v3 authPriv (SHA or SHA-256 with AES, as supported by the card). v2c is plaintext and supported only if the card permits it. Some Eaton cards support v1/v3 but not v2c; v1 is intentionally unsupported.
- Record the actual UPS-to-cluster power relationships; the current ANY policy assumes a critical UPS warrants stopping every node in that configured cluster, not that UPS feeds are fully redundant.

## 2. Obtain the installer

Download from the repository on a trusted workstation. For reproducibility, select a specific reviewed commit rather than a moving branch. The example below retrieves the current main files; use a trusted commit reference instead when available. Inspect the script before executing it.

```bash
clear
curl -fLO https://raw.githubusercontent.com/Ghost47Killer/localpve-ups/main/pveups-installer-v0.2.1.sh
curl -fLO https://raw.githubusercontent.com/Ghost47Killer/localpve-ups/main/SHA256SUMS
grep '  pveups-installer-v0.2.1.sh$' SHA256SUMS | sha256sum -c -
bash -n pveups-installer-v0.2.1.sh
bash pveups-installer-v0.2.1.sh self-test
```

Expected: 22 tests pass. A checksum checks integrity relative to the manifest; it is not a signature or independent publisher authentication. Transfer the identical installer to the VM and PVE host using your existing trusted administration channel. No internet or Git installation is needed on PVE.

All remaining examples run in a root console on the indicated machine (use sudo if available to obtain a root shell). Replace PROXMOX_IP with the actual address; do not type the placeholder literally.

## 3. Prepare Debian VM

```bash
clear
ip -br -4 addr
ip -4 route
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding
bash pveups-installer-v0.2.1.sh vm-init
```

Both forwarding settings should be 0; correct manually inside the dedicated VM if necessary. The installer prompts for apt access, installs Python 3, OpenSSH client, Net-SNMP utilities and nftables, creates the unprivileged monitor account, and installs the monitor and firewall systemd units. The monitor is not started automatically during initial installation. No DHCP or VLAN changes are made.

```bash
clear
bash pveups-installer-v0.2.1.sh vm-key PROXMOX_IP
```

Repeat once per protected node. Copy each public key and the source IP shown by the route lookup. Never copy the private key to the host or repository. The VM's UPS NIC IP is not necessarily the management-side SSH source IP.

## 4. Prepare each lab Proxmox host

Use the physical host's console as root, not the Debian VM.

```bash
clear
command -v python3 sudo visudo sshd ssh-keygen systemctl
sshd -t
visudo -c
bash pveups-installer-v0.2.1.sh host-setup
```

Enter the management-side source IP from Step 3, then the VM public key for this specific node. Accept creation of the dedicated account. The installer validates effective SSH policy and sudo privileges, refuses conflicting existing account/files and attempts rollback on failure. No sshd reload, packages or PVE API changes are performed. Copy the printed HOST Ed25519 public key from the trusted console, not a network scan.

Verify the local permissions (listing authorization does not execute the command):

```bash
clear
getent passwd pveups
sudo -l -U pveups
sudo -l -U pveups -- /usr/bin/systemctl poweroff
sudo -l -U pveups -- /usr/bin/systemctl reboot
```

The final command must be denied. The only effective sudo command should be the exact poweroff invocation. Keep host disarmed: never run host-arm in this guide. See SECURITY.md for why this is necessary.

## 5. Configure the VM

```bash
clear
bash pveups-installer-v0.2.1.sh vm-config
```

| Prompt | Initial lab choice |
|---|---|
| Number of UPS units | 1 |
| UPS IP | Actual Eaton network card address |
| SNMP version | 3 preferred; 2c only if supported |
| Security name | Read-only SNMP account |
| Authentication | SHA or SHA-256, match card |
| Privacy | AES; match card |
| Number of PVE nodes | 1 for standalone lab |
| Node IP | Actual host management IP |
| Hosting node | Y only for the node running this VM |
| Host public key | Key copied at trusted host console |
| Poll interval | 5 seconds |
| Charge threshold | 30 percent |
| Runtime threshold | 10 minutes |
| Confirmation | 3 consecutive critical readings |
| Communication loss timeout | 0 (disabled for initial lab) |

For multiple nodes, generate keys and set up each host first. For multiple UPSs, enter each UPS separately. Only one hosting node may be marked; mark none only if the VM is outside all protected nodes. Reconfigure if the VM moves to another physical node. Do not enable routine migration of the monitor without a validated placement strategy.

The app stores credentials in /etc/pveups/config.json (root-owned, monitor group readable). Secrets are entered without echo; allowed character restrictions are enforced by the installer. They are written temporarily in a protected Net-SNMP configuration, not passed on its command line. Do not publish these files or terminal output containing secrets.

## 6. Confirm communication before applying firewall

```bash
clear
bash pveups-installer-v0.2.1.sh vm-test
```

Expected UPS response: battery_status, seconds, runtime (minutes), charge (percent), source (3 utility, 5 battery). Manufacturer/model are optional identification fields.

Expected SSH results per host:

- PVEUPS_CHECK_SAFE
- shutdown (always dry-run): ACK
- id, reboot, shutdown --force, pvecm expected 1 and shell: REJECTED

On each PVE host, independently inspect local receipt:

```bash
clear
journalctl -t pveups -n 30 --no-pager
```

Look for "Shutdown request received; DRY RUN; poweroff not executed". The test validates receipt and authorization; it does not prove actual shutdown sequencing. If any test fails, stop here.

## 7. Enable VM-only network isolation

Run from the Debian VM console; the default-deny firewall blocks inbound SSH and Internet access.

```bash
clear
bash pveups-installer-v0.2.1.sh vm-firewall-on
nft list table inet pveups_guard
bash pveups-installer-v0.2.1.sh vm-test
```

The installer owns only the pveups_guard table; it does not flush the ruleset. It permits configured UPS UDP 161, configured host TCP 22, selected ICMP, DHCP and loopback. Validate existing rules coexist, test reboot persistence and check actual outbound/inbound reachability before production. Configure independent hypervisor/network ACLs as defense in depth.

If communication breaks, use the VM console:

```bash
clear
bash pveups-installer-v0.2.1.sh vm-firewall-off
```

This stops monitoring and removes the PVEUPS table. Other rules are not intentionally changed.

## 8. Simulate and observe

```bash
clear
bash pveups-installer-v0.2.1.sh vm-simulate
bash pveups-installer-v0.2.1.sh vm-start
bash pveups-installer-v0.2.1.sh vm-status
journalctl -u pveups -f
```

Simulation sends the dry-run command regardless of UPS battery state. Monitoring runs read-only SNMP polls and dispatches dry-run requests if a real threshold is reached. All remote nodes are dispatched concurrently; the hosting node is last after bounded retries. The first critical event is latched until all UPS readings show normal utility. Failed dispatches have bounded retries and do not automatically repeat indefinitely in the same incident. vm-start resets the incident state.

Do not pull mains on a production UPS to test. For a future controlled lab outage, follow the acceptance checklist and keep endpoints disarmed until a separate live procedure has been reviewed.

## 9. Troubleshooting

| Symptom | Check |
|---|---|
| No SNMP response | Correct card IP/VLAN, route, UDP 161, card access ACL, credentials, SNMP version, authentication and privacy settings |
| Unsupported or inconsistent UPS MIB | Card firmware and RFC 1628 scalar support; collect sanitized readings, do not guess missing values |
| SSH check no ACK | VM source IP, TCP 22 reachability, host key, correct per-node public key, existing sshd account restrictions and server logs |
| SSH policy incompatible | Existing sshd -T output; do not weaken production SSH policy to force installation |
| Missing sudo or Python | Stop and review prerequisites manually; no automatic host package changes |
| Unexpected sudo rights | Inspect sudo -l -U pveups and existing global rules; refuse broad access |
| Host key changed | Verify replacement from trusted host console, then reconfigure known_hosts via vm-config; never disable checking |
| Firewall blocks traffic | Use VM console and vm-firewall-off, inspect routes and other nftables rules |
| Service not running | systemctl status pveups; journalctl -u pveups -n 100 --no-pager |

Do not post real IPs, credentials, full configuration or private keys in public issues.

## 10. Stop, update or remove

Stop/disarm VM and optionally disable its firewall before maintenance:

```bash
clear
bash pveups-installer-v0.2.1.sh vm-disarm
systemctl disable pveups.service
bash pveups-installer-v0.2.1.sh vm-firewall-off
```

vm-disarm stops the service but does not itself disable boot activation. Use the explicit disable above if you want it stopped after reboot. Re-run vm-init for a reviewed VM update, then vm-config if needed, vm-test, firewall-on and dry-run monitoring. This build has no full VM-uninstall command; delete a dedicated disposable test VM only after revoking its keys on all hosts, or preserve it offline.

On each host, from root console:

```bash
clear
bash pveups-installer-v0.2.1.sh host-disarm
bash pveups-installer-v0.2.1.sh host-remove
```

Confirm removal with y. This removes dedicated account, key directory, receiver and sudo rule; it does not reload SSH. Verify getent passwd pveups produces no account, and visudo -c succeeds. If using v0.2.0, remove using that version first because it installed different SSH files; review existing state before cleanup. Do not blindly overwrite or delete unmanaged files.

## Reference material

- RFC 1628 UPS MIB: https://www.rfc-editor.org/rfc/rfc1628
- OpenSSH authorized_keys and restrictions: https://man.openbsd.org/sshd#AUTHORIZED_KEYS_FILE_FORMAT
- Proxmox cluster manager: https://pve.proxmox.com/pve-docs/pvecm.1.html
- Proxmox VM management: https://pve.proxmox.com/pve-docs/qm.1.html
