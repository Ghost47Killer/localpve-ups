# Installing UPS Control v1.0.1 (development candidate)

## Fresh installation — copy and paste

This block installs the earlier verified v1.0.1 baseline. It does not include the newest numbered-cluster/operator-control changes. After installation, use the verified development updater below to synchronize with current passing main **before enrolling live hosts**. Do not enable protection until the complete candidate is reviewed.

Use a fresh **dedicated Debian 13 VM** with a normal sudo administrator, console access and temporary connectivity to Debian repositories and GitHub. Take a VM snapshot first. Keep a console open through commissioning. This build can initiate real graceful shutdown. The physical acceptance checklist is still open; this is not the approved production channel.

Paste the whole block in Bash. It requires a successful main-branch push run for the specified commit, checks the installer against a pinned SHA-256 digest, and runs it. The installer verifies its own pinned application files before privilege elevation for deployment.

```bash
clear
(
    set -euo pipefail
    umask 077
    [[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]] &&
        systemd-detect-virt --vm --quiet &&
        grep -qx 'VERSION_ID="13"' /etc/os-release && grep -qx 'ID=debian' /etc/os-release ||
        { echo 'Use a normal administrator on a dedicated Debian 13 VM.' >&2; exit 1; }
    sudo -v
    if ! command -v curl >/dev/null || ! command -v python3 >/dev/null ||
       [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
        sudo apt-get update
        sudo apt-get install -y curl ca-certificates python3
    fi
    export PVEUPS_COMMIT=08ad921034bf309aa6aff015b6ae9cc4be809cce
    REPO=Ghost47Killer/localpve-ups
    WORK=$(mktemp -d)
    trap 'rm -rf -- "$WORK"' EXIT
    curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 60 \
        "https://api.github.com/repos/$REPO/actions/runs/49193697616" -o "$WORK/ci.json"
    python3 -I - "$WORK/ci.json" "$PVEUPS_COMMIT" "$REPO" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
if not (d.get("head_sha")==sys.argv[2] and d.get("repository",{}).get("full_name")==sys.argv[3]
        and d.get("head_branch")=="main" and d.get("event")=="push"
        and d.get("path")==".github/workflows/lab-regression.yml"
        and d.get("status")=="completed" and d.get("conclusion")=="success"):
    sys.exit("The pinned regression run has not passed. Installation stopped.")
PY
    curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 120 \
        "https://raw.githubusercontent.com/$REPO/$PVEUPS_COMMIT/pveups-install.sh" \
        -o "$WORK/pveups-install.sh"
    printf '%s  %s\n' 'e500d6af8f7bb2863d3e63b1cc3a90394e0f7e8902f27791f3bf109faffad868' "$WORK/pveups-install.sh" |
        sha256sum --strict -c -
    bash -n "$WORK/pveups-install.sh"
    bash "$WORK/pveups-install.sh" install </dev/tty
)
```

Select the interface bearing the VM management IPv4. Enter the **browser and SSH client source** addresses or networks, separated by commas. A single IPv4 becomes /32. Enter accepts the displayed subnet. Include every client that must retain access. The installer checks the current SSH client when SSH_CONNECTION is present. Confirm SSH from a second session before closing the first. Keep the VM address stable across reboots.

Open the printed HTTPS URL on port 8443 and compare the certificate SHA-256 fingerprint against the trusted console **before** entering credentials. Fresh installations use username `admin` and a unique randomly generated password printed on the VM console. Save it securely. Change it in Settings if desired. Updates retain existing credentials. If an earlier development build still requires a first-login password change, complete it or use the reset command below. SSH is enabled on TCP 22 for the management allowlist. Settings → Network → SSH settings controls firewall access without altering Linux authentication. Management address changes require console maintenance.

### Synchronize the current candidate

From the normal controller administrator account, with console access and protection off:

```bash
clear
bash ~/pveups-update.sh --development --check
bash ~/pveups-update.sh --development
```

The updater refuses pending/failed exact-main CI. Check the resulting revision and services; never bypass the gate. Follow [monitoring setup](UPS-ONLY.md), [cluster configuration](CLUSTER-SHUTDOWN.md) and [acceptance](VALIDATION.md). Use the [migration guide](LOCAL-APPLIANCE.md) for an existing appliance.

### Dedicated physical controller

Current source also supports a dedicated Debian 13 physical PC with explicit local confirmation. The older pinned copy-and-paste block above is VM-only. For physical installation, use a reviewed exact passing current-main source checkout transferred privately, verify its SHA256SUMS and run `bash pveups-install.sh install` as the normal sudo administrator. Never run the controller installer on Proxmox or inside an LXC. Keep the controller, UPS management interfaces and switches powered until shutdown completes.

### Management access

Settings → Network → Edit network lets the signed-in administrator add IPv4 or CIDR rows without re-entering a password. Removing or changing an existing row prompts twice before applying; the current browser must remain authorized. Keep console access and verify a second session. SSH settings still require the current password. The interface/bind address remains console-managed.

## Reset the web administrator password

Run on the dedicated PVEUPS Debian VM as your normal sudo administrator (not on Proxmox):

```bash
clear
sudo /usr/bin/python3 -I /usr/local/libexec/pveups.py reset-web-password
```

The command prints username `admin` and a new randomly generated password and restarts the web service, invalidating existing web sessions. Sign in with the new password. It does not reset the Linux account password, UPS credentials, Proxmox enrollment or shutdown policy. Keep the new password private.

## Recovery

A managed or partially installed appliance is refused. Ordinary fresh deployment errors trigger cleanup of newly created application files, accounts, units and firewall, with forwarding restored where possible. Packages and SSH may remain installed. Interruption, reboot or failed cleanup can leave partial state. Inspect from the VM console with `sudo systemctl status pveups-firewall pveups-web pveups-web-broker.socket pveups` and `sudo nft list table inet pveups_guard`. A monitor with no UPS can be inactive.

For a lost web password use the [reset command above](#reset-the-web-administrator-password). To recover a mistaken allowlist use the VM console, stop the web service and monitor, back up `/etc/pveups-web/settings.json` privately, correct its clients field with sudoedit, then run `sudo /usr/bin/python3 -I /usr/local/libexec/pveups.py firewall-apply` and start the web service. Review protection before resuming monitoring. On incomplete deployment, restore the pre-install snapshot instead of deleting management markers or flushing nftables.

## Remove and re-enroll a node

1. Open **Protection → Nodes → Manage** for the intended IPv4 address. If the enrollment dialog is open, expand **Other node settings**. Click **Remove node**, review the name, IP and warning in the confirmation popup, then select **Confirm removal** or **Cancel**. This works even if the host is offline, enrollment failed or no pin exists. UPS polling keeps its current state. Automatic protection turns off for the whole inventory.
2. Check the result. A shutdown already dispatched may still power off the host. Check its console or BMC and Testing history before taking further action. If removal is pending, check controller storage and firewall health and refresh to resume. Leave the removal marker in place.
3. **The host can still have authorized files.** Under **Protection → Nodes → Host cleanup**, use **Copy cleanup command** or **Download cleanup script**, even with no nodes. Transfer the [standalone script](../tools/pveups-host-cleanup.sh) privately. On the intended Proxmox root console paste the complete command or run the following from the download directory.

```bash
bash pveups-host-cleanup.sh
```

4. Verify the physical host identity before typing `REMOVE`. The script has no controller address or target binding. It checks both ordinary and old lab enrollments. It needs the installed Python 3 and local system tools only. Review all conflicts, including missing validators. Resolve unexpected contents manually and rerun after an interruption. Validate SSH access from a second session before leaving the console.
5. Add the same hostname and IPv4 again. PVEUPS generates a fresh dedicated controller key pair. Run the new connecting script on that host. For an interrupted attempt, clean partial host files and retry **Generate connecting script**. Remove and add the record again to discard a damaged controller key.
6. Copy only the value line from each numbered section of the trusted console: 1. HOST ED25519 PUBLIC KEY (starts with `ssh-ed25519`); 2. HOST SHA256 FINGERPRINT (starts with `SHA256:`). Do not copy the headings or metadata. For older enrollment scripts copy only the fingerprint token from the ssh-keygen output. Independently compare the fingerprint using the command below. Confirm it and choose **Pin & verify**. After OS replacement treat the key as new. Investigate any unexplained change before accepting it.

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Review all remaining nodes and re-enable automatic protection explicitly when ready. Retire obsolete downloaded enrollment scripts securely. Do not reinstall an old authorization from a backup.
