# VM-first installation — PVEUPS v0.2.3

> Lab release only. The entire PVEUPS application runs on the Debian VM. The generated host receiver acknowledges shutdown requests but rejects all live shutdown requests. No production deployment yet.

## 1. Prepare the dedicated VM

Recommended: Debian 13 minimal, 1 vCPU, 512 MB RAM, 8 GB disk, no desktop or inbound SSH needed. Use the VM console. Add an interface in the UPS VLAN and an interface in the Proxmox management network. Configure stable IPv4 addresses and routes yourself; the installer does not change DHCP or VLANs. Keep the UPS network card and network switches powered during an outage.

Allow temporary Debian repository access and HTTPS to GitHub for installation; routine Internet access is not required. On the network card configure read-only SNMP v3 authPriv where supported (SHA or SHA-256, AES). v2c is plaintext and should only be used with an isolated network and read-only community. SNMP v1 is not supported. Verify your Eaton 5PX network card model and firmware. Manufacturer-specific MIBs may require later development.

On each Proxmox host, the existing OpenSSH service, Python 3, sudo, visudo, ssh-keygen, systemctl and Ed25519 host key must be present. The enrollment script never installs packages on Proxmox and refuses incompatible SSH configuration. Use the host root console or an existing administrator with sudo privileges. No separate workstation or privileged SSH connection from the VM is required.

## 2. Install everything on the Debian VM

Log in to the VM console using your normal Debian administrator account (sudo must already be installed and authorized). Do not use a root login, sudo su, sudo -i, or prefix the installer with sudo. Download from the repository directly on that VM. For repeatable deployment, replace main in both URLs with the same reviewed commit. Inspect the script before execution; the manifest checks integrity, not an independent signature. If wget is absent, install it inside the VM using apt.

```bash
clear
cd "$HOME"
wget -O pveups-installer-v0.2.3.sh https://raw.githubusercontent.com/Ghost47Killer/localpve-ups/main/pveups-installer-v0.2.3.sh
wget -O SHA256SUMS https://raw.githubusercontent.com/Ghost47Killer/localpve-ups/main/SHA256SUMS
grep '  pveups-installer-v0.2.3.sh$' SHA256SUMS | sha256sum -c -
bash -n pveups-installer-v0.2.3.sh
```

Do not proceed if the checksum or syntax check fails. Inspect the installer, then:

```bash
clear
bash pveups-installer-v0.2.3.sh self-test
bash pveups-installer-v0.2.3.sh install
```

Expected: 26 tests pass. The install workflow invokes vm-init, then optionally configures UPS units, generates each node's enrollment, asks for the verified host keys, runs diagnostics, offers firewall activation and dry-run monitoring. Stop if any step fails. The individual maintenance commands below remain available; do not repeat completed steps. Required dependencies are installed automatically without a confirmation prompt; the installer lists each package and its purpose before running apt. Temporary Debian repository access is necessary. vm-init installs Python 3, OpenSSH client, SNMP utilities and nftables; creates the monitor service account, installs the application and systemd units inside this VM only. Monitoring is initially stopped. Both poweroff arming commands are disabled in this revision.

Check VM interfaces and forwarding:
```bash
clear
ip -br -4 addr
ip -4 route
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding
```
Both forwarding sysctls must be 0. The installer writes only its dedicated /etc/sysctl.d/90-pveups-forwarding.conf, applies it and checks both settings; the firewall also blocks forwarding. Verify again after reboot and review conflicting sysctl settings.

## 3. Generate the Proxmox connecting script (VM)

Run on the Debian VM, substituting the actual IPv4 management address of the Proxmox node:

```bash
clear
bash pveups-installer-v0.2.3.sh vm-enroll PROXMOX_IP
```

This automatically generates or reuses a unique Ed25519 key for that node, obtains the VM source IPv4 from its route, embeds the target IPv4 and PUBLIC key in a standalone enrollment script, and saves that script as $HOME/pveups-enrollment/pveups-enroll-PROXMOX_IP.sh on the VM. The private key stays under /etc/pveups/keys/ on the VM. A copy-paste block beginning with bash and a heredoc is printed.

Repeat per node. Review the printed destination/source before enrolling. If the source IP changes, coordinate revocation and re-enrollment rather than bypassing the restriction. Do not expose the generated script publicly.

## 4. Connect the Proxmox host (host console only)

Copy the entire printed bash heredoc block (from its first bash line to the final PVEUPS_HOST_SCRIPT delimiter). Paste it into the intended Proxmox **root or sudo administrator console**, not into the monitoring VM. Review and confirm the Y/n prompt.

Alternatively transfer just the generated enrollment script through your existing trusted administrative channel and run bash on that file. Never copy the full PVEUPS installer or private key to the host.

The script checks that the target IP belongs to the local host and checks prerequisites, existing SSH policy, root-owned files, account properties and sudo authorization. Identical managed enrollments can be verified again. Different or unmanaged enrollments are refused; no overwrite. It attempts rollback of its own additions on failure.

Expected:
- Restricted user pveups created, password locked, no supplemental groups.
- Root-owned authorized key restricted to the actual VM source IPv4.
- Exact sudo command: /usr/bin/systemctl poweroff.
- Lab receiver accepts check and dry-run shutdown; rejects shutdown-live.
- Existing SSH configuration unchanged; no restart/reload or package installation.
- Host Ed25519 PUBLIC key displayed.

Copy the HOST public key from this trusted console for the VM configuration. This is distinct from the VM key embedded in the connecting script.

Optional independent host validation:

```bash
clear
getent passwd pveups
sudo -l -U pveups
sudo -l -U pveups -- /usr/bin/systemctl poweroff
sudo -l -U pveups -- /usr/bin/systemctl reboot
```
The last command must be denied. These sudo listing commands do not execute shutdown. If you enrolled a host using v0.2.0 or v0.2.1, first remove it using that version's documented host removal procedure during maintenance; do not overwrite the old receiver. See the history in commit 486aeb42cc7deaaab225e418265c6b34af324483.

## 5. Configure and test from the Debian VM

```bash
clear
bash pveups-installer-v0.2.3.sh vm-config
bash pveups-installer-v0.2.3.sh vm-test
```

| Prompt | Initial lab choice |
|---|---|
| UPS count | 1 (Eaton 5PX) |
| UPS IP | Actual UPS network-card address |
| SNMP version | 3 preferred |
| Auth/privacy | Card-specific read-only account; SHA or SHA-256, AES |
| Proxmox nodes | 1 for home lab; repeat per actual node |
| Node IP | Same address used for vm-enroll |
| Hosting node | Yes only for physical host running this VM |
| Host public key | Key copied at trusted host console |
| Poll interval | 5 seconds |
| Charge/runtime | 30%, 10 minutes |
| Confirmation | 3 consecutive readings |
| Communication loss timeout | 0 initially |

The VM keeps the root-owned configuration in /etc/pveups/config.json and pinned keys in /etc/pveups/known_hosts. Credentials are entered without echo; conservative allowed-character restrictions apply. The monitor has read access by design. Do not publish config or keys.

Expected SSH check: PVEUPS_CHECK_SAFE; shutdown receives PVEUPS_ACK_DRY_RUN. The tests reject id, reboot, shutdown --force, pvecm expected 1, shutdown-live and empty shell. UPS readings should show battery status, seconds on battery, runtime, charge and output source. Do not proceed if any test fails.

Independently check the physical Proxmox host:
```bash
clear
sudo journalctl -t pveups -n 30 --no-pager
```
Look for "Shutdown request received; DRY RUN; poweroff not executed". This proves receipt, not real poweroff behavior.

## 6. Firewall and dry-run monitoring (VM only)

From the VM console after successful communication tests:
```bash
clear
bash pveups-installer-v0.2.3.sh vm-firewall-on
sudo nft list table inet pveups_guard
bash pveups-installer-v0.2.3.sh vm-test
bash pveups-installer-v0.2.3.sh vm-simulate
bash pveups-installer-v0.2.3.sh vm-start
bash pveups-installer-v0.2.3.sh vm-status
sudo journalctl -u pveups -f
```

Monitoring now requires the firewall unit to be active; vm-start runs diagnostics before enabling monitoring. Default-deny VM firewall permits selected UPS UDP 161 and Proxmox TCP 22, selected ICMP, DHCP and loopback. It blocks inbound SSH and Internet traffic, so use the console. It owns only its own nftables table. Configure independent network/hypervisor ACLs as defense in depth and test actual reboot persistence. Simulation never requests a live shutdown. The incident engine latches the first critical event until all UPS readings show utility; remote nodes dispatch concurrently, the VM-hosting node last. Bounded retries can leave unconfirmed nodes. No automatic quorum override. Confirm cluster power topology and storage/guest shutdown ordering before any future live mode.

If communication breaks, use the VM console to run vm-firewall-off; this stops monitoring and removes only the dedicated table. For troubleshooting, verify routes, source IP, SNMP version/auth and card ACL, host key, journal, existing SSH restrictions and effective sudo policy. Never weaken host SSH policy or disable host-key verification merely to make a test pass.

## 7. Stop, update, remove

All normal upgrades take place on the VM. Stop and disable monitoring for maintenance:
```bash
clear
bash pveups-installer-v0.2.3.sh vm-disarm
sudo systemctl disable pveups.service
bash pveups-installer-v0.2.3.sh vm-firewall-off
```
Re-run vm-init as your normal administrator with a reviewed update, reconfigure if necessary and repeat diagnostics. The VM has no full uninstall command; revoke host credentials before deleting/rebuilding the VM.

For host removal, use the saved node-specific enrollment script. Transfer ONLY that file through a trusted admin channel and run on the corresponding host console:
```bash
clear
bash pveups-enroll-PROXMOX_IP.sh --remove
```
Or use the original printed paste block, replacing its opening bash heredoc line with bash -s -- --remove followed by the same heredoc delimiter. The removal mode checks that source and key match the enrolled account. Confirm removal; verify getent passwd pveups returns nothing and visudo -c succeeds. No sshd reload. For migration, retain the original v0.2.2 enrollment files; if a newly generated payload conflicts with an existing saved file, archive the original privately before regenerating. Save enrollment files securely on the VM and revoke all host keys before disposing of the VM. v0.2.1 enrollments require the old removal script, not this new workflow.

## 8. Acceptance

26 embedded tests are not physical validation. Complete [VALIDATION.md](VALIDATION.md) before production. Live shutdown is unavailable in this release. Do not test mains loss in production or attempt to bypass the lab receiver.

References: [RFC 1628](https://www.rfc-editor.org/rfc/rfc1628), [OpenSSH authorized_keys](https://man.openbsd.org/sshd#AUTHORIZED_KEYS_FILE_FORMAT), [Proxmox cluster manager](https://pve.proxmox.com/pve-docs/pvecm.1.html).
