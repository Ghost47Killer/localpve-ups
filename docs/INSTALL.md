# PVEUPS fresh install — v0.5.4

## Fresh installer candidate — v0.5.4

A single `pveups-install.sh` downloads hash-pinned build inputs from GitHub, reconstructs the local v0.5.4 core and web source before any application installation, executes the existing migration and self-tests without sudo, and installs the final source once on a fresh Debian VM. It refuses existing installations. The earlier local baseline was not checked into GitHub; the fresh build implements the documented network policy with default-deny, SSH disabled initially, editable allowlist/SSH access, and management address changes reserved for console maintenance. No live poweroff path. This candidate is distinct from the already verified local-update release and needs physical fresh-install acceptance.

## Start here

Use a fresh Debian 13 VM, normal sudo administrator, console access, and temporary Debian repository/GitHub HTTPS access. Download the root [pveups-install.sh](../pveups-install.sh) from a reviewed commit, verify its SHA-256 against that commit's manifest, then run `bash pveups-install.sh`. Do not run as root. The installer prepares the final version before installing, prompts for the management interface and browser allowlist, and prints the HTTPS URL, one-time administrator password and TLS fingerprint. Verify that fingerprint before signing in. Configure UPS and nodes in the website. No actual poweroff is enabled.

Existing appliances: [update guide](LOCAL-APPLIANCE.md#github-hosted-updater). Historical installers are in [archive/installers](../archive/installers/). Use the fresh-install candidate only after its CI passes; the physical install has not yet been validated.
