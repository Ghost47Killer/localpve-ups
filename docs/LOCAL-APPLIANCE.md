# Updating a PVEUPS controller

## GitHub-hosted updater

For ordinary approved updates use the current, verified launcher from the normal VM administrator account.

```bash
clear
bash ~/pveups-update.sh
```

The production channel remains at **0.5.4** until physical acceptance. To explicitly opt into development synchronization on a v1 controller, run `bash ~/pveups-update.sh --development`. Successful selection is saved for subsequent normal runs. Use `--production` to select the approved channel (downgrades are refused). `--check` compares without installing; `--repair` uses the normal verified synchronization path. Development requires the exact current main commit to have a successful push regression; pending or failed CI blocks updates. Same-version code and unit changes are refreshed transactionally; application and launcher bytes are verified after deployment. Configuration and secrets are not synchronized from GitHub. A real migration disables protection and requires explicit re-enablement. A missing/unsafe firewall or configuration requires console recovery. The root-owned revision marker prevents older or divergent revisions once established. The v1.0.0 development launcher hardcodes that version and cannot install v1.0.1. After the exact main regression is successful, obtain pveups-update.sh from that immutable commit and verify its SHA256SUMS entry on a trusted workstation, then transfer it privately over SSH/SFTP to the VM administrator home. Run bash ~/pveups-update.sh --development. Do not use an unverified launcher or relax the firewall. Older launchers require this one-time trusted transfer.  A v1 installation ahead of that channel will refuse to downgrade. Older historical launchers may restrict versions to 0.x. Replace them by trusted transfer using the instructions below. The updater requires direct IPv4 DNS and GitHub HTTPS. It temporarily permits the invoking UID to use configured DNS servers and two resolved GitHub destinations. A timer reapplies the managed firewall after abnormal termination. Verify cleanup from the console if interrupted. Local DNS proxies that need separate outbound access can require administrator configuration.

The launcher validates ordered version history, a 40-character commit, successful push workflow and checksums from that commit. It closes download access before migration. Historical migrations in [updates](../updates/) remain available for local versions from 0.3.2 through 0.5.4. Upgrade and verify the old appliance at 0.5.4 before moving to 1.0.0. Future production releases must include a complete payload and a migration that explicitly supports their incoming versions.

## Direct deployment from v0.5.4 or an earlier v1.0.0 build

This is the controlled deployment path before channel promotion. Use a maintenance window, a tested private VM snapshot, a trusted VM console and independent access to each host. Keep UPS monitoring available elsewhere during service interruption. Disable automatic protection and finish any pending controller removal. Do not enroll live hosts from a legacy controller.

1. Verify the [pinned regression run](https://github.com/Ghost47Killer/localpve-ups/actions/runs/49184706305) passed on commit `0b90eb0243866dbc9c7563addd4c3a35cbde6f06`. On a trusted workstation obtain [that exact source archive](https://github.com/Ghost47Killer/localpve-ups/archive/0b90eb0243866dbc9c7563addd4c3a35cbde6f06.tar.gz). Extract and transfer the repository privately to the VM. Keep the default-deny firewall in place.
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
    echo '604b45ad65777f0f55e74e49f6e7ef5434fddca2a7a310b6dfeb00ca7226cb10  SHA256SUMS' | sha256sum --strict -c -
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
