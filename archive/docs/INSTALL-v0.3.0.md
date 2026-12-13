# Web-first installation — PVEUPS v0.3.0

> Lab only. No live shutdown or host arming. Use a fresh dedicated Debian VM and console access.

## 1. Prepare the VM

Debian 13 minimal, normal administrator with sudo, 1 vCPU, 512 MB RAM (1 GB recommended for initial installation and diagnostics), 8 GB disk. No Docker or external database. Attach UPS and Proxmox management network interfaces. Configure network addressing outside PVEUPS. The installer does not modify DHCP or VLANs. Stable management and source IPv4 addresses are needed. Keep console access; the appliance firewall will block unrelated ingress and egress.

Permit temporary Debian repository access and HTTPS downloads from GitHub. Have wget and trusted system CA certificates available (if absent, install with sudo apt-get install -y wget ca-certificates). Configure read-only SNMP on the UPS card. Prefer v3 authPriv; v2c is plaintext. No SNMP v1 fallback.

## 2. One copy-and-paste installation block

Run as your normal Debian administrator, NOT root and NOT with sudo before bash. For repeatability replace main below with the reviewed release commit. The manifest is an integrity check, not an independent signature. Review the release source before executing it.

```bash
clear
(
    set -euo pipefail
    umask 077
    cd "$HOME"
    VERSION=0.3.0
    REF=31aa4704f4a32be7ee3bdc2334c801c23bd9d765
    BASE="https://raw.githubusercontent.com/Ghost47Killer/localpve-ups/$REF"
    INSTALLER="pveups-installer-v${VERSION}.sh"
    WORK=$(mktemp -d "$HOME/.pveups-download.XXXXXXXX")
    trap 'rm -rf -- "$WORK"' EXIT
    wget -O "$WORK/$INSTALLER" "$BASE/$INSTALLER"
    wget -O "$WORK/SHA256SUMS" "$BASE/SHA256SUMS"
    (
        cd "$WORK"
        awk -v file="$INSTALLER" '$2 == file {print}' SHA256SUMS | sha256sum --strict -c -
        bash -n "$INSTALLER"
    )
    install -m 700 "$WORK/$INSTALLER" "$HOME/$INSTALLER"
    bash "$HOME/$INSTALLER" install
)
```

This automatically bootstraps Python/OpenSSL if absent, runs the embedded core and HTTPS regression tests, installs python3, openssh-client, snmp, nftables and openssl, creates the service accounts and applies VM-only forwarding and firewall restrictions.

Select the active management interface from the displayed IPv4 addresses. For browser access, use your workstation IPv4 (most restrictive) or the management subnet CIDR shown as default. Do not select the UPS VLAN. The installer does not expose a wildcard listener or allow unrestricted 0.0.0.0/0 clients. Choose a range that includes the actual browser source IP, taking routing/NAT into account.

The final output prints an HTTPS URL, username admin, a generated initial password and the SHA-256 TLS certificate fingerprint. Verify the fingerprint against the self-signed certificate before trusting it in your browser. Use the actual IP and port 8443, not a DNS alias. Do not share the password or fingerprint as a substitute for independent verification. Change the password in the dashboard and retain console access. A self-signed certificate may require explicit browser trust; use your organization's approved certificate process in production.

## 3. UPS management in the browser

Open the printed HTTPS URL and sign in. Expand Add UPS — SNMP v3 or v2c. Enter the real device name and address, version and credentials. Select SHA or SHA-256 and AES for v3. Passphrases require at least eight printable ASCII characters; spaces, quotes, # and backslashes are encoded as quoted Net-SNMP tokens. Control characters and non-ASCII are not accepted in this lab release. No credential is sent on the command line or redisplayed. Existing credentials can be retained by leaving edit fields blank.

Save the UPS, then expand its entry and select Test / read battery status. Verify the battery status, charge, runtime, seconds on battery and output source against the UPS management card. Optional manufacturer/model, first-line input/output voltage and load, and active alarm count are requested when supported. Unsupported optional values do not establish a shutdown trigger.

Saving changes stops monitoring. Test the changed configuration before restarting. An IP change creates a new record; remove the old record separately.

## 4. Proxmox enrollment

Add a node in Proxmox management. Mark the physical host running the PVEUPS VM. If the VM is hosted outside the protected cluster, explicitly select that option under Shutdown policy. Exactly one of those conditions is required before monitoring starts.

Generate the connecting script for each node. Copy the entire block or download its .sh file. Save it privately, including for revocation. Only the public key and detected VM source IPv4 are embedded; the private key stays on the monitoring VM. Do not upload the script to GitHub.

Run the block on the intended Proxmox console, either root or an existing authorized sudo administrator. The host needs its existing sshd, Python 3, sudo/visudo, ssh-keygen, systemctl and Ed25519 host key. No packages or services are added, and SSH configuration is not modified/reloaded. The script checks the target address, account restrictions, sudo policy and existing SSH settings; it refuses incompatible settings.

Copy the HOST Ed25519 public key displayed on the trusted console and pin it in the dashboard. Do not accept a key obtained from an untrusted network scan. Test restricted SSH. Expect PVEUPS_CHECK_SAFE, PVEUPS_ACK_DRY_RUN, and explicit rejection of reboot, arbitrary commands, force flags, quorum changes and shutdown-live. Verify the host journal independently.

To revoke, run the saved script on the corresponding host with --remove. Verify the restricted account is gone; then confirm removal of the node in the dashboard. Node removal from the UI alone does not revoke host credentials. Private keys remain on the VM for controlled recovery; never reuse a retired key for a different host without reviewing revocation and rotation.

## 5. Policy and monitoring

Defaults: five-second polling, 30% battery OR 10 minutes runtime, three consecutive critical readings, immediate confirmed low/depleted battery while on battery, communication-loss shutdown disabled. The ANY policy applies to all nodes in this independent cluster. Start with dry-run only. Test all connections and choose Start dry-run monitoring. The monitor requires the firewall and successful diagnostics before activation.

Refresh the dashboard for current battery data and recent logs. Simulation sends dry-run requests to all configured nodes, remote nodes concurrently, VM-hosting node last. No live poweroff path or quorum changes. ACK is not proof of power state.

## 6. Management and recovery

From the VM console:

```bash
clear
sudo systemctl status pveups-web.service pveups-web-broker.socket pveups-firewall.service pveups.service --no-pager
sudo journalctl -u pveups-web.service -n 50 --no-pager
sudo nft list table inet pveups_guard
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding
```

If you lose the web password:

```bash
clear
bash "$HOME/pveups-installer-v0.3.0.sh" reset-web-password
```

The reset generates a new password and invalidates existing sessions. For console maintenance, stop monitoring and web access, then disable the dedicated firewall (only its own table is removed):

```bash
clear
bash "$HOME/pveups-installer-v0.3.0.sh" vm-firewall-off
```

Use only with console access and external network ACLs. To re-enable:

```bash
clear
bash "$HOME/pveups-installer-v0.3.0.sh" vm-firewall-on
```

Web firewall activation should not be used to weaken existing network policies. If management IP changes, adjust settings and certificate only through an approved console maintenance procedure; do not disable TLS or host-key checks.

Create private backups from System & security in the dashboard. Backups are root-only archives in /var/backups/pveups/ containing the configuration, keys, password hash and TLS files. They are not encrypted; protect and export them only through a trusted administrative process. Ten local backups are retained; no automatic deletion. Restoration, updates and certificate replacement are not browser actions in this lab release.

The fresh-install workflow refuses an existing deployment rather than overwriting credentials. If installation is interrupted after creating system files, inspect service status and recover from a VM snapshot or use reviewed console recovery. Revoke any enrolled nodes before deleting a VM. Do not erase a deployed configuration simply to reinstall.

## 7. Acceptance

See [VALIDATION.md](../../docs/VALIDATION.md). Unit and local HTTPS tests are not proof of physical firewall behavior, production safety, or vendor interoperability. No live shutdown testing is enabled in this version.
