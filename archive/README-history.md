## GitHub-hosted updater

The verified release channel currently points to v0.5.4 and successful CI run 49164291676. `pveups-update.sh` reads the installed local marker, checks the channel and exact commit CI result, downloads only needed sequential migrations with SHA-256 verification and removes temporary egress before installation. Run as a normal administrator in the dedicated VM. Install a reviewed copy of the launcher in your home directory once, then run `bash ~/pveups-update.sh` for future updates. The launcher never downgrades or installs a fresh appliance. Its own code is pinned at bootstrap; future approved versions extend the ordered release-channel migration list without changing known history. Each migration is verified from the exact CI-passed commit before execution. GitHub HTTPS and manifest integrity are not independent signatures. Live shutdown is not included in this release.

## v0.5.4 candidate — standalone shutdown delivery

Testing → Test shutdown delivery selects one pinned node and requires confirmation. Existing UPS-only monitoring may remain active. Firewall active and no live marker are mandatory. The monitor account performs the existing restricted `check` followed by exactly one `shutdown` request; PASS requires exit zero and exact `PVEUPS_ACK_DRY_RUN`. No retries or negative security probes in this shortcut, no changes to incident state, receiver, credentials, or cluster settings. Full low-battery simulation remains separate. History records PASS/FAIL. v0.5.3 full CI passed (run 49153426070).

Operator physical evidence on 2026-12-13: controller `web-test-node` returned safe check, dry-run ACK, and six rejected unauthorized requests. Independent RFam01 journal at 14:31:13 confirmed `Shutdown request received; DRY RUN; poweroff not executed`, followed by six rejection entries. This establishes physical command receipt for the existing receiver, not yet for the new website button or full battery simulation. Full CI and live dashboard/browser acceptance remain required. Live shutdown disabled.

## v0.5.3 candidate — Testing Center redesign

Approved layout implemented as responsive theme-aware policy cards, a compact virtual simulation, real SSH dry-run controls, locked physical shutdown, optional existing Proxmox journal verification and history. Current top navigation retained. No echo operation or receiver modification. Custom inputs activate only for Custom readings; real SSH action is disabled until monitoring is stopped and required nodes are pinned; server confirmation, CSRF and transport restrictions remain unchanged. Stop action returns to Testing. The v0.5.2 regression run 49152056891 passed. v0.5.3 requires v0.5.2, and requires full CI and physical acceptance before stable designation.

## v0.5.2 candidate — low-battery physical acceptance panel

Testing → Low-battery shutdown simulation displays saved policy thresholds, a virtual critical battery test, the existing confirmed real SSH dry run, and a read-only Proxmox journal-follow command. The existing receiver logs `Shutdown request received; DRY RUN; poweroff not executed` before acknowledging. No receiver update, new SSH command, sudo change or reenrollment is required. The real report now includes the synthetic values and actual decision-engine reason. Stop monitoring first; restart UPS-only after testing. Live shutdown remains locked. v0.5.1's complete CI passed (run 49151028408); physical telemetry acceptance is still required. v0.5.2 requires v0.5.1 and remains a candidate until validated.

## v0.5.1 candidate — controller-side telemetry freshness

Browser diagnostics showed valid authenticated HTTP 200 telemetry, one rendered UPS card and a browser-calculated age of 36.05 seconds against a 25-second limit. The controller previously reported fresh readings. The candidate sends controller time with each telemetry response, uses retry-aware read-only RPC, retains the existing freshness threshold and rejects missing/invalid timestamps. No SNMP or Proxmox changes. Real browser regression uses a synthetic broker and genuine HTTPS/login. CI and physical acceptance are required before stable designation.

# Current local appliance status — v0.5.0 lab

**Known issue:** physical UPS polling and fresh telemetry generation are verified on the test appliance, but dashboard readings are not displaying correctly after the upgrade. Root cause is unconfirmed; v0.5.1 telemetry repair is the next priority. No production shutdown approval.

[Active development handoff](../ai/ACTIVE-HANDOFF.md) · [Local appliance migration guide](../docs/LOCAL-APPLIANCE.md) · [Validation checklist](../docs/VALIDATION.md)

The generic fresh-install lineage below is older than the current local appliance migration series. Do not run a generic installer over an existing appliance.

---

## Local appliance migration (v0.3.3)

For existing **0.3.2-local-lab-web** appliances, use [the source-pinned local updater](../docs/LOCAL-APPLIANCE.md), not the older generic installer. This preserves local management and SSH settings. The generic installation lineage remains below.

# PVEUPS — local Proxmox UPS controller

**v0.3.1 — independent UPS monitoring lab release. Not approved for production.**

[UPS-only monitoring and in-place update guide](../docs/UPS-ONLY.md). Test credentials before saving, monitor UPS devices without Proxmox nodes, and enable cluster dry-run protection separately. The original v0.3.0 install guide remains available; use the v0.3.1 installer for new deployments.

PVEUPS runs in a dedicated Debian VM. It monitors network UPS devices using read-only SNMP and sends restricted SSH requests to Proxmox nodes. No Proxmox API token, host agent, new host service, SSH daemon changes or quorum override. All actual shutdown execution remains disabled.

## Quick start

Use a fresh Debian 13 minimal VM, a normal sudo-capable administrator, and the VM console. The installer automatically installs its dependencies, runs regression tests, creates isolated service accounts, and starts an authenticated HTTPS dashboard on port 8443. Select the management interface (not the UPS VLAN) and allowed browser IPv4 address or CIDR. No UPS or Proxmox configuration questions in the terminal.

[Complete one-block installation guide](../docs/INSTALL.md) · [Security](../docs/SECURITY.md) · [Validation](../docs/VALIDATION.md) · [Changelog](CHANGELOG.md)

## Browser management

- Add, edit, remove and test SNMP v3 authPriv (SHA/SHA-256, AES) or v2c read-only UPS endpoints.
- View battery charge, runtime and power source from recent monitor polls; obtain optional manufacturer/model, voltage, load and alarm count from diagnostics.
- Manage Proxmox nodes, generate/download node-specific public-key enrollment scripts, pin host keys, and test exact SSH permissions.
- Configure the ANY-UPS cluster shutdown policy, thresholds, monitoring and dry-run simulations.
- View recent logs and incidents; create root-only local configuration backups; change the web password.
- Application updates, certificate management, backup restoration and recovery remain console-maintenance operations. No browser-triggered package installation or arbitrary privileged shell.

One dedicated unprivileged monitor, one separate unprivileged web account and a restricted Unix-socket maintenance broker. HTTPS binds only to the selected management IPv4, protected by the VM firewall and client allowlist. The installer creates a self-signed lab certificate and one-time printed initial password; verify the certificate fingerprint before signing in.

The web release is designed for fresh lab installation. Do not overwrite an existing deployment or discard existing keys without revoking them. Physical UPS, SSH/PAM, firewall and shutdown validation still required. Never commit generated scripts, live IPs, credentials or private keys to this public repository.
