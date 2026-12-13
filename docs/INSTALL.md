# Installing PVEUPS v1.0.0

## Fresh installation — copy and paste

Use a fresh **dedicated Debian 13 VM** with a normal sudo administrator, console access and temporary connectivity to Debian repositories and GitHub. Take a VM snapshot first. Keep a console open through commissioning. This build can initiate real graceful shutdown. The physical acceptance checklist is still open.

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
    export PVEUPS_COMMIT=ae0f62b7704ec20a985f8100bc8616a5569ee029
    REPO=Ghost47Killer/localpve-ups
    WORK=$(mktemp -d)
    trap 'rm -rf -- "$WORK"' EXIT
    curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 60 \
        "https://api.github.com/repos/$REPO/actions/runs/49179620502" -o "$WORK/ci.json"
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
    printf '%s  %s\n' '3866fe191a5a6c977d238f83ae693b492a6a51104375b840fc61d7ce74fe8f6e' "$WORK/pveups-install.sh" |
        sha256sum --strict -c -
    bash -n "$WORK/pveups-install.sh"
    bash "$WORK/pveups-install.sh" install </dev/tty
)
```

Select the interface bearing the VM management IPv4. Enter the **browser and SSH client source** addresses or networks, separated by commas. A single IPv4 becomes /32. Enter accepts the displayed subnet. Include every client that must retain access. The installer checks the current SSH client when SSH_CONNECTION is present. Confirm SSH from a second session before closing the first. Keep the VM address stable across reboots.

Open the printed HTTPS URL on port 8443 and compare the certificate SHA-256 fingerprint against the trusted console **before** entering the generated password. Change the admin password in Settings. SSH is enabled on TCP 22 for the management allowlist. Settings → Network → SSH settings controls firewall access without altering Linux authentication. Management address changes require console maintenance.

Follow [monitoring setup](UPS-ONLY.md) and [acceptance](VALIDATION.md). Use the [migration guide](LOCAL-APPLIANCE.md) for an existing appliance.

## Recovery

A managed or partially installed appliance is refused. Ordinary fresh deployment errors trigger cleanup of newly created application files, accounts, units and firewall, with forwarding restored where possible. Packages and SSH may remain installed. Interruption, reboot or failed cleanup can leave partial state. Inspect from the VM console with `sudo systemctl status pveups-firewall pveups-web pveups-web-broker.socket pveups` and `sudo nft list table inet pveups_guard`. A monitor with no UPS can be inactive.

For a lost web password use `sudo /usr/bin/python3 -I /usr/local/libexec/pveups.py reset-web-password`. To recover a mistaken allowlist use the VM console, stop the web service and monitor, back up `/etc/pveups-web/settings.json` privately, correct its clients field with sudoedit, then run `sudo /usr/bin/python3 -I /usr/local/libexec/pveups.py firewall-apply` and start the web service. Review protection before resuming monitoring. On incomplete deployment, restore the pre-install snapshot instead of deleting management markers or flushing nftables.
