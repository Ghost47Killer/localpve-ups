# Installing UPS Control — latest approved production

## Before you start

**Check the production version first.** A passing build or draft release alone cannot enable installation. Check the [live channel](https://raw.githubusercontent.com/Ghost47Killer/localpve-ups/main/release-channel.json). The channel identifies the approved release. The installer checks its migration history, exact commit, GitHub Actions receipts and installer checksum.

If you see **No compatible approved production release**, the channel names another version or lacks a valid commit. The command stops before running the UPS Control installer. It may already have installed download prerequisites. Reinstalling Debian will not change this result. Keep the checks in place and retry after [publication](RELEASE.md). If the error persists, report the channel version and commit.

**Already running UPS Control?** Leave the existing installation in place. For older blocked launchers see the [one-time launcher replacement](LOCAL-APPLIANCE.md#one-time-verified-launcher-bootstrap). Keep protection off during maintenance and verify receiver readiness and utility power before considering rearming. A controller configured for signed-only updates requires the signed procedure in that guide.

## Fresh installation — copy and paste

Use a fresh dedicated Debian 13 VM or physical PC with a normal sudo administrator, trusted console and temporary internet access. Do not use a Proxmox host or container. Take a snapshot or backup first. A physical PC requires an additional DEDICATED confirmation in the installer.

The following block selects the latest compatible approved production commit, requires its successful push regression, obtains its installer and SHA-256 manifest from that same immutable revision, and runs the verified installer. This trusts GitHub and repository maintainers; it is not an independent signature.

```bash
clear
(
    set -euo pipefail
    umask 077
    [[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]] &&
        ! systemd-detect-virt --container --quiet &&
        grep -qx 'VERSION_ID="13"' /etc/os-release && grep -qx 'ID=debian' /etc/os-release ||
        { echo 'Use a normal administrator on dedicated Debian 13.' >&2; exit 1; }
    sudo -v
    if ! command -v curl >/dev/null || ! command -v python3 >/dev/null ||
       [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
        sudo apt-get update
        sudo apt-get install -y curl ca-certificates python3
    fi
    REPO=Ghost47Killer/localpve-ups
    WORK=$(mktemp -d)
    trap 'rm -rf -- "$WORK"' EXIT
    curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 60 \
        "https://raw.githubusercontent.com/$REPO/main/release-channel.json" -o "$WORK/head.json"
    identity=$(python3 -I - "$WORK/head.json" <<'PY'
import json,re,sys
d=json.load(open(sys.argv[1]))
s=d.get("commit","")
v=d.get("version","")
if not isinstance(v,str) or not re.fullmatch(r"1\.0\.(0|[1-9][0-9]?)",v) or not re.fullmatch(r"[a-f0-9]{40}",s):
    sys.exit("No compatible approved production release")
anchors=([f"0.3.{i}" for i in range(2,6)]+[f"0.4.{i}" for i in range(11)]+
         [f"0.5.{i}" for i in range(5)]+[f"1.0.{i}" for i in range(int(v[4:])+1)])
if len(anchors)>100 or d.get("migrations")!=anchors: sys.exit("Invalid migration history")
if type(d.get("run_id")) is not int or d["run_id"] <= 0: sys.exit("Invalid regression run")
print(s,d["run_id"],v)
PY
)
    read -r PVEUPS_COMMIT run_id target_version <<< "$identity"
    export PVEUPS_COMMIT
    curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 60 \
        "https://api.github.com/repos/$REPO/actions/workflows/lab-regression.yml/runs?branch=main&event=push&head_sha=$PVEUPS_COMMIT&per_page=20" -o "$WORK/ci.json"
    python3 -I - "$WORK/ci.json" "$PVEUPS_COMMIT" "$REPO" "$run_id" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
runs=[r for r in d.get("workflow_runs",[]) if r.get("head_sha")==sys.argv[2]
      and r.get("head_branch")=="main" and r.get("event")=="push"]
if not runs:
    sys.exit("No exact-main regression. Installation stopped.")
r=max(runs,key=lambda r:r["id"])
if not (r.get("id")==int(sys.argv[4]) and r.get("repository",{}).get("full_name")==sys.argv[3]
        and r.get("path")==".github/workflows/lab-regression.yml"
        and r.get("status")=="completed" and r.get("conclusion")=="success"):
    sys.exit("Exact-main regression not successful. Installation stopped.")
PY
    if (( ${target_version##*.} >= 7 )); then
        curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 60 \
            "https://api.github.com/repos/$REPO/actions/workflows/security.yml/runs?branch=main&event=push&head_sha=$PVEUPS_COMMIT&per_page=20" -o "$WORK/security.json"
        python3 -I - "$WORK/security.json" "$PVEUPS_COMMIT" "$REPO" <<'PYSEC'
import json,sys
runs=[r for r in json.load(open(sys.argv[1])).get("workflow_runs",[])
      if r.get("head_sha")==sys.argv[2] and r.get("head_branch")=="main"
      and r.get("event")=="push" and type(r.get("id")) is int and r["id"]>0
      and r.get("name")=="PVEUPS security checks" and r.get("path")==".github/workflows/security.yml"
      and r.get("repository",{}).get("full_name")==sys.argv[3]]
if not runs: sys.exit("No exact-main security receipt.")
r=max(runs,key=lambda r:r["id"])
if r.get("status")!="completed" or r.get("conclusion")!="success": sys.exit("Exact-main security check not successful.")
PYSEC
    fi
    for file in SHA256SUMS pveups-install.sh; do
        curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 120 \
            "https://raw.githubusercontent.com/$REPO/$PVEUPS_COMMIT/$file" -o "$WORK/$file"
    done
    (cd "$WORK"; python3 -I - <<'PY'
import pathlib,re,hashlib
lines=pathlib.Path("SHA256SUMS").read_text().splitlines()
matches=[m.group(1) for line in lines if (m:=re.fullmatch(r"([a-f0-9]{64})  pveups-install\.sh",line))]
if len(matches)!=1 or hashlib.sha256(pathlib.Path("pveups-install.sh").read_bytes()).hexdigest()!=matches[0]:
    raise SystemExit("Installer checksum mismatch")
PY
    )
    bash -n "$WORK/pveups-install.sh"
    bash "$WORK/pveups-install.sh" install </dev/tty
)
```

Select the stable management IPv4 interface. Keep console access. For SSH, enter trusted source IPv4 addresses or CIDRs separated by commas. Enter accepts the displayed subnet. Verify a second SSH session before closing the first.

On fresh interactive installations, configure HTTPS separately. Enter one IPv4 address or CIDR at a time (up to 16 networks). A host becomes /32. Confirm **y** to add another. Enter finishes. For another entry, Enter accepts the displayed SSH peer if offered. Check it carefully because a jump host may be the peer. Type another address to override it. If the peer is excluded, Enter returns to the list and **y** proceeds without granting web access. Without a valid peer there is no suggestion or warning.

The launcher passes SSH_CONNECTION through sudo as an argument. Existing shared configurations and scripted input keep a single list for both ports. On split configurations the browser editor affects HTTPS only. Review SSH sources under SSH settings and manage them from the console via `ssh_clients` using the recovery procedure below.

Open the printed HTTPS URL on port 8443 and compare the certificate SHA-256 fingerprint against the trusted console **before** entering credentials. Fresh installations use username `admin` and a unique randomly generated password printed on the VM console. Save it securely. Change it in Settings if desired. Updates retain existing credentials. If an earlier development build still requires a first-login password change, complete it or use the reset command below. SSH is enabled on TCP 22 for the management allowlist. Settings → Network → SSH settings controls firewall access without altering Linux authentication. Management address changes require console maintenance.

### Check the installed version

The fresh installer installs the approved version directly and configures the single Production updater without a channel preference file. It does not install 0.5.4 first or silently retain an incompatible home-directory launcher. Protection starts off. The candidate does not advance the production channel; use only after publication.

From the normal controller administrator account, with console access and protection off:

```bash
clear
bash ~/pveups-update.sh --check
```

The updater refuses pending/failed exact-main CI. Check the resulting revision and services; never bypass the gate. Follow [monitoring setup](UPS-ONLY.md), [cluster configuration](CLUSTER-SHUTDOWN.md) and [acceptance](VALIDATION.md). Use the [migration guide](LOCAL-APPLIANCE.md) for an existing appliance.

### Dedicated physical controller

The same verified installer supports a dedicated Debian 13 physical PC with explicit local confirmation. Alternatively transfer the approved, CI-verified production source checkout privately, verify its SHA256SUMS and run `bash pveups-install.sh install` as the normal sudo administrator. Never run the controller installer on Proxmox or inside an LXC. Keep the controller, UPS management interfaces and switches powered until shutdown completes.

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

A fresh installation using the immutable `PVEUPS_COMMIT` launcher records that revision atomically during installation, before web setup. Local source-only installs without an immutable revision do not invent a provenance marker; establish the exact reviewed revision by the existing verified synchronization workflow before provisioning signed maintenance. This provenance marker is not an owner signature.
