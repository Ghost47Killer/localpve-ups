# PVEUPS fresh install — v0.5.4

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

## Fresh installer candidate — v0.5.4

A single `pveups-install.sh` downloads hash-pinned build inputs from GitHub, reconstructs the local v0.5.4 core and web source before any application installation, executes the existing migration and self-tests without sudo, and installs the final source once on a fresh Debian VM. It refuses existing installations. The earlier local baseline was not checked into GitHub; the fresh build implements the documented network policy with default-deny, SSH enabled initially, editable allowlist/SSH access, and management address changes reserved for console maintenance. No live poweroff path. This candidate is distinct from the already verified local-update release and needs physical fresh-install acceptance.

## Start here

Use a fresh Debian 13 VM, normal sudo administrator, console access, and temporary Debian repository/GitHub HTTPS access. Download the root [pveups-install.sh](../pveups-install.sh) from a reviewed commit, verify its SHA-256 against that commit's manifest, then run `bash pveups-install.sh`. Do not run as root. The installer prepares the final version before installing, prompts for the management interface and browser allowlist, and prints the HTTPS URL, one-time administrator password and TLS fingerprint. Verify that fingerprint before signing in. Configure UPS and nodes in the website. No actual poweroff is enabled.

Existing appliances: [update guide](LOCAL-APPLIANCE.md#github-hosted-updater). Historical installers are in [archive/installers](../archive/installers/). Use the fresh-install candidate only after its CI passes; the physical install has not yet been validated.
