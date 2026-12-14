# Updating a PVEUPS controller

## GitHub-hosted updater

For ordinary approved updates use the current, verified launcher from the normal VM administrator account.

```bash
clear
bash ~/pveups-update.sh
```

The production channel remains at **0.5.4** until physical acceptance. To explicitly opt into development synchronization on a v1 controller, run `bash ~/pveups-update.sh --development`. Successful selection is saved for subsequent normal runs. Use `--production` to select the approved channel (downgrades are refused). `--check` compares without installing; `--repair` uses the normal verified synchronization path. Development requires the exact current main commit to have a successful push regression; pending or failed CI blocks updates. Same-version code and unit changes are refreshed transactionally; application and launcher bytes are verified after deployment. Configuration and secrets are not synchronized from GitHub. A real migration disables protection and requires explicit re-enablement. A missing/unsafe firewall or configuration requires console recovery. The root-owned revision marker prevents older or divergent revisions once established. The v1.0.0 development launcher hardcodes that version and cannot install v1.0.1. Use the one-time bootstrap below. A v1 installation ahead of that channel will refuse to downgrade. Older historical launchers may restrict versions to 0.x; use the direct deployment path below. The updater requires direct IPv4 DNS and GitHub HTTPS. It temporarily permits the invoking UID to use configured DNS servers and two resolved GitHub destinations. A timer reapplies the managed firewall after abnormal termination. Verify cleanup from the console if interrupted. Local DNS proxies that need separate outbound access can require administrator configuration.

The launcher validates ordered version history, a 40-character commit, successful push workflow and checksums from that commit. It closes download access before migration. Historical migrations in [updates](../updates/) remain available for local versions from 0.3.2 through 0.5.4. Upgrade and verify the old appliance at 0.5.4 before moving to 1.0.1. Future production releases must include a complete payload and a migration that explicitly supports their incoming versions.

## One-time v1.0.0 launcher bootstrap

Use a maintenance window, take a private VM snapshot, disable automatic protection, and keep independent console access. From a trusted Windows workstation with authorized SSH access and OpenSSH client installed, paste the following into PowerShell. Verify the VM's SSH host key independently before accepting it. The launcher is pinned to the passing application commit, not mutable main. Its SHA-256 is checked before transfer and again on the VM. The managed firewall is not relaxed for this transfer.

```powershell
Clear-Host
& {
    $ErrorActionPreference = 'Stop'
    $repo = 'Ghost47Killer/localpve-ups'
    $commit = '08ad921034bf309aa6aff015b6ae9cc4be809cce'
    $digest = '2ff69a18bbbcdf7d5e14f34814eaa40772dcf679d76f0895efac07b5069f814b'
    $ci = Invoke-RestMethod "https://api.github.com/repos/$repo/actions/runs/49193697616"
    if ($ci.head_sha -ne $commit -or $ci.conclusion -ne 'success' -or $ci.status -ne 'completed' -or $ci.event -ne 'push' -or $ci.head_branch -ne 'main' -or $ci.path -ne '.github/workflows/lab-regression.yml' -or $ci.repository.full_name -ne $repo) { throw 'Pinned regression not verified.' }
    $target = Read-Host 'VM administrator SSH destination (user@address)'
    if ($target -notmatch '^[a-z_][a-z0-9_-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*

This is the controlled deployment path before channel promotion. Use a maintenance window, a tested private VM snapshot, a trusted VM console and independent access to each host. Keep UPS monitoring available elsewhere during service interruption. Disable automatic protection and finish any pending controller removal. Do not enroll live hosts from a legacy controller.

1. Verify the [pinned regression run](https://github.com/Ghost47Killer/localpve-ups/actions/runs/49193697616) passed on commit `08ad921034bf309aa6aff015b6ae9cc4be809cce`. On a trusted workstation obtain [that exact source archive](https://github.com/Ghost47Killer/localpve-ups/archive/08ad921034bf309aa6aff015b6ae9cc4be809cce.tar.gz). Extract and transfer the repository privately to the VM. Keep the default-deny firewall in place.
2. From the extracted directory, run the following block as the normal sudo administrator. It verifies the pinned manifest, tests the new application, migrates either supported 0.5.4 lineage or upgrades an earlier v1.0.0 installation to v1.0.1 and installs the launcher for future updates.

```bash
clear
(
    set -euo pipefail
    umask 077
    [[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]]
    systemd-detect-virt --vm --quiet
    grep -qx 'VERSION_ID="13"' /etc/os-release
    grep -qx 'ID=debian' /etc/os-release
    echo '3ffd0bb07167fe0f460a2161fbf78310008d596660d9c61386772a3e681bf616  SHA256SUMS' | sha256sum --strict -c -
    sha256sum --strict -c SHA256SUMS
    bash pveups-install.sh --self-test
    previous=$(sudo cat /etc/pveups/.managed)
    sudo -- /usr/bin/python3 -I updates/pveups-upgrade.py "$previous" 1.0.1
    if [[ -f ~/pveups-update.sh ]]; then
        cp --backup=numbered ~/pveups-update.sh ~/pveups-update.sh.previous
    fi
    install -m 700 pveups-update.sh ~/pveups-update.sh
    sudo cat /etc/pveups/.managed
)
```

3. Check the management URL, firewall, SSH, certificate, accounts and logs. Existing TLS, password hash, private keys, host pins, network policy, incident state, tests and backups remain in place. The migration checks data and file safety rather than matching historical Python text. Unknown layouts may fail preflight. A previously stopped, configured monitor stays stopped because historical state cannot distinguish an explicit stop from an old save action. Start monitoring from Dashboard if needed. Empty configurations default to automatic monitoring on first save.
4. **Protection is off.** Saved receiver verification is cleared. Existing valid pins and keys remain; use Testing → Connection tests to verify the receiver again. A legacy receiver has no live capability and needs replacement. Follow the receiver steps below only if required and the [physical acceptance checklist](VALIDATION.md).

## Receiver replacement

Use the [removal and re-enrollment procedure](INSTALL.md#remove-and-re-enroll-a-node). Controller removal works independently of the host. Run the standalone cleanup on the trusted host console even if the original enrollment script is lost. Generate a fresh enrollment, verify the fingerprint and check the receiver before enabling protection.

## Rollback

The updater saves copies of replaced files under a root-only `/var/backups/pveups-pre-*` directory. On ordinary activation failure it restores originals, the previous guard and service settings. Do not assume crash-atomic rollback across power loss or recovery failure. Verify the marker, firewall, web listener, service health, host enrollments and monitoring independently. Restore the pre-update snapshot for an incomplete migration. Reconcile live host enrollments separately before reconnecting an older controller. A configuration backup contains secrets and does not replace the VM snapshot.
) { throw 'Use user@hostname or user@IPv4.' }
    $work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $file = Join-Path $work 'pveups-update.sh'
        Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/$repo/$commit/pveups-update.sh" -OutFile $file
        if ((Get-FileHash -Algorithm SHA256 $file).Hash.ToLowerInvariant() -ne $digest) { throw 'Launcher checksum mismatch.' }
        $name = '.pveups-bootstrap-' + [Guid]::NewGuid().ToString('N')
        & scp $file "$($target):$name"
        if ($LASTEXITCODE -ne 0) { throw 'SSH transfer failed.' }
        $remote = @'
set -eu
umask 077
f="$HOME/BOOTNAME"
trap 'rm -f -- "$f"' EXIT
test "$(id -u)" -ne 0
test ! -e /usr/bin/pveversion
test ! -d /etc/pve
systemd-detect-virt --vm --quiet
grep -qx 'VERSION_ID="13"' /etc/os-release
grep -qx 'ID=debian' /etc/os-release
printf '%s  %s\n' DIGEST "$f" | sha256sum --strict -c -
bash -n "$f"
bash "$f" --self-test
sudo -v
case "$(sudo cat /etc/pveups/.managed)" in 1.0.0|1.0.1) ;; *) echo 'Unexpected installed version.' >&2; exit 1;; esac
if [ -f "$HOME/pveups-update.sh" ] && [ ! -L "$HOME/pveups-update.sh" ]; then
    cp --backup=numbered "$HOME/pveups-update.sh" "$HOME/pveups-update.sh.previous"
fi
chmod 700 "$f"
mv -fT -- "$f" "$HOME/pveups-update.sh"
bash "$HOME/pveups-update.sh" --development
'@
        $remote = $remote.Replace('BOOTNAME',$name).Replace('DIGEST',$digest).Replace("`r`n","`n")
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($remote))
        & ssh -t $target "printf %s $encoded | base64 -d | bash"
        if ($LASTEXITCODE -ne 0) { throw 'Update stopped; review the VM output.' }
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
```

If the current main workflow is pending or failed, the new launcher refuses to deploy; after it passes, run the normal development updater from the VM. If SSH transfer is unavailable, use a trusted SFTP or console transfer of the exact launcher and verify the same SHA-256 before replacing it. Never disable the firewall to obtain the launcher.

After the first successful update, run the normal updater as the same administrator. Same-version changes, including subsequent launcher revisions, synchronize automatically from passing main. A future version beyond v1.0.1 is not supported by this launcher until an appropriate migration-aware launcher is published. The approved production channel stays unchanged.

## Direct deployment from v0.5.4 or an earlier v1.0.0 build

This is the controlled deployment path before channel promotion. Use a maintenance window, a tested private VM snapshot, a trusted VM console and independent access to each host. Keep UPS monitoring available elsewhere during service interruption. Disable automatic protection and finish any pending controller removal. Do not enroll live hosts from a legacy controller.

1. Verify the [pinned regression run](https://github.com/Ghost47Killer/localpve-ups/actions/runs/49193697616) passed on commit `08ad921034bf309aa6aff015b6ae9cc4be809cce`. On a trusted workstation obtain [that exact source archive](https://github.com/Ghost47Killer/localpve-ups/archive/08ad921034bf309aa6aff015b6ae9cc4be809cce.tar.gz). Extract and transfer the repository privately to the VM. Keep the default-deny firewall in place.
2. From the extracted directory, run the following block as the normal sudo administrator. It verifies the pinned manifest, tests the new application, migrates either supported 0.5.4 lineage or refreshes an earlier v1.0.0 installation and installs the launcher for future updates.

```bash
clear
(
    set -euo pipefail
    umask 077
    [[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]]
    systemd-detect-virt --vm --quiet
    grep -qx 'VERSION_ID="13"' /etc/os-release
    grep -qx 'ID=debian' /etc/os-release
    echo '3ffd0bb07167fe0f460a2161fbf78310008d596660d9c61386772a3e681bf616  SHA256SUMS' | sha256sum --strict -c -
    sha256sum --strict -c SHA256SUMS
    bash pveups-install.sh --self-test
    previous=$(sudo cat /etc/pveups/.managed)
    sudo -- /usr/bin/python3 -I updates/pveups-upgrade.py "$previous" 1.0.0
    if [[ -f ~/pveups-update.sh ]]; then
        cp --backup=numbered ~/pveups-update.sh ~/pveups-update.sh.previous
    fi
    install -m 700 pveups-update.sh ~/pveups-update.sh
    sudo cat /etc/pveups/.managed
)
```

3. Check the management URL, firewall, SSH, certificate, accounts and logs. Existing TLS, password hash, private keys, host pins, network policy, incident state, tests and backups remain in place. The migration checks data and file safety rather than matching historical Python text. Unknown layouts may fail preflight. A previously stopped, configured monitor stays stopped because historical state cannot distinguish an explicit stop from an old save action. Start monitoring from Dashboard if needed. Empty configurations default to automatic monitoring on first save.
4. **Protection is off.** Every node must be verified again. A legacy receiver has no live capability. Follow the receiver steps below and the [physical acceptance checklist](VALIDATION.md).

## Receiver replacement

Use the [removal and re-enrollment procedure](INSTALL.md#remove-and-re-enroll-a-node). Controller removal works independently of the host. Run the standalone cleanup on the trusted host console even if the original enrollment script is lost. Generate a fresh enrollment, verify the fingerprint and check the receiver before enabling protection.

## Rollback

The updater saves copies of replaced files under a root-only `/var/backups/pveups-pre-*` directory. On ordinary activation failure it restores originals, the previous guard and service settings. Do not assume crash-atomic rollback across power loss or recovery failure. Verify the marker, firewall, web listener, service health, host enrollments and monitoring independently. Restore the pre-update snapshot for an incomplete migration. Reconcile live host enrollments separately before reconnecting an older controller. A configuration backup contains secrets and does not replace the VM snapshot.
