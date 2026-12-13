# Updating a PVEUPS controller

## GitHub-hosted updater

For ordinary approved updates use the current, verified launcher from the normal VM administrator account.

```bash
clear
bash ~/pveups-update.sh
```

The channel remains at **0.5.4** until physical acceptance. A v1 installation ahead of that channel will refuse to downgrade. Older launchers restrict versions to 0.x. Replace them by trusted transfer using the instructions below. The updater requires direct IPv4 DNS and GitHub HTTPS. It temporarily permits the invoking UID to use configured DNS servers and two resolved GitHub destinations. A timer reapplies the managed firewall after abnormal termination. Verify cleanup from the console if interrupted. Local DNS proxies that need separate outbound access can require administrator configuration.

The launcher validates ordered version history, a 40-character commit, successful push workflow and checksums from that commit. It closes download access before migration. Historical migrations in [updates](../updates/) remain available for local versions from 0.3.2 through 0.5.4. Upgrade and verify the old appliance at 0.5.4 before moving to 1.0.0. Future production releases must include a complete payload and a migration that explicitly supports their incoming versions.

## Direct v0.5.4 to v1.0.0 deployment

This is the controlled deployment path before channel promotion. Use a maintenance window, a tested private VM snapshot, a trusted VM console and independent access to each host. Keep UPS monitoring available elsewhere during service interruption. Disable old cluster protection and save the original connecting and rollback scripts. Do not enroll live hosts from a legacy controller.

1. Verify the [pinned regression run](https://github.com/Ghost47Killer/localpve-ups/actions/runs/49178938642) passed on commit `55f8d595199a0d463ab29434b110df4aeb355fb8`. On a trusted workstation obtain [that exact source archive](https://github.com/Ghost47Killer/localpve-ups/archive/55f8d595199a0d463ab29434b110df4aeb355fb8.tar.gz). Extract and transfer the repository privately to the VM. Keep the default-deny firewall in place.
2. From the extracted directory, run the following block as the normal sudo administrator. It verifies the pinned manifest, tests the new application, migrates both supported 0.5.4 lineages and installs the launcher for future updates.

```bash
clear
(
    set -euo pipefail
    umask 077
    [[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]]
    systemd-detect-virt --vm --quiet
    grep -qx 'VERSION_ID="13"' /etc/os-release
    grep -qx 'ID=debian' /etc/os-release
    echo 'a843fb50d932e0262cca80d84dab9d72104da1b141c8cf4670684cf95747c157  SHA256SUMS' | sha256sum --strict -c -
    sha256sum --strict -c SHA256SUMS
    bash pveups-install.sh --self-test
    sudo -- /usr/bin/python3 -I updates/pveups-upgrade.py 0.5.4-local-lab-web 1.0.0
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

In Protection → Proxmox nodes → Manage, retain the original scripts. Use **Rollback / disconnect** on the correct trusted host console. The new rollback checks the target, source, key, account, directory contents, sudo rule and known receiver contents. If the installation differs, stop and inspect it with the original enrollment material. Keep the controller record for re-enrollment.

Generate **Install / connecting script** on the upgraded controller, inspect it and execute on that same Proxmox console. Confirm authorization for real shutdown. Save the new rollback script. Pin the host Ed25519 public key from the console and verify again. No SSH daemon reload, HA edit or quorum change is required. To reverse a receiver upgrade disable protection, disconnect the new enrollment, then use the saved original script if restoring the original controller.

## Rollback

The updater saves copies of replaced files under a root-only `/var/backups/pveups-pre-*` directory. On ordinary activation failure it restores originals, the previous guard and service settings. Do not assume crash-atomic rollback across power loss or recovery failure. Verify the marker, firewall, web listener, service health, host enrollments and monitoring independently. Restore the pre-update snapshot for an incomplete migration. Reconcile live host enrollments separately before reconnecting an older controller. A configuration backup contains secrets and does not replace the VM snapshot.
