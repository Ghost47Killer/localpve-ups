## Fresh installer SSH default correction

Fresh installs keep SSH enabled on TCP 22 from the selected management interface and authorized browser IP/CIDR only. The installer installs OpenSSH server if missing and enables ssh.service before applying the firewall; no SSH authentication configuration is altered. Settings → Network → SSH settings can disable/re-enable the firewall permission. Existing settings are not automatically changed. The console prompt shares the allowlist parser, strips bracketed paste markers and reports validation errors. Tests cover actual generated prompt, CIDR, single address, default, paste markers, unrestricted rejection and disabling SSH. Physical acceptance pending. The cause of the previously rejected valid terminal input is not confirmed.

## Fresh installer candidate — v0.5.4

A single `pveups-install.sh` downloads hash-pinned build inputs from GitHub, reconstructs the local v0.5.4 core and web source before any application installation, executes the existing migration and self-tests without sudo, and installs the final source once on a fresh Debian VM. It refuses existing installations. The earlier local baseline was not checked into GitHub; the fresh build implements the documented network policy with default-deny, SSH enabled initially, editable allowlist/SSH access, and management address changes reserved for console maintenance. No live poweroff path. This candidate is distinct from the already verified local-update release and needs physical fresh-install acceptance.

## GitHub-hosted updater

### Organized repository layout

Versioned migration scripts now live in [updates/](../updates/). The release channel still points to the earlier successful v0.5.4 commit, so the previously distributed launcher continues to install that release. The revised launcher supports both old root paths and the new updates/ layout. Before publishing a later release using the new layout, update older launcher copies using a reviewed, checksum-pinned download or trusted offline transfer. Existing installed configurations are not changed by this repository reorganization.


The verified release channel currently points to v0.5.4 and successful CI run 49164291676. `pveups-update.sh` reads the installed local marker, checks the channel and exact commit CI result, downloads only needed sequential migrations with SHA-256 verification and removes temporary egress before installation. Run as a normal administrator in the dedicated VM. Install a reviewed copy of the launcher in your home directory once, then run `bash ~/pveups-update.sh` for future updates. The launcher never downgrades or installs a fresh appliance. Its own code is pinned at bootstrap; future approved versions extend the ordered release-channel migration list without changing known history. Each migration is verified from the exact CI-passed commit before execution. GitHub HTTPS and manifest integrity are not independent signatures. Live shutdown is not included in this release.

# Local appliance development — v0.3.3

The installed local v0.3.2-local-lab-web appliance diverged from the public v0.3.1 installer. Do not downgrade or overwrite its source with the public installer. The repository now includes the exact source-pinned local migration, updates/pveups-local-update-v0.3.3.sh.

The updater verifies both installed source hashes and the local marker, checks Bash/Python and application regressions, validates the actual nftables configuration, saves private root-only rollback files on the appliance, stops monitoring, applies the targeted patch and restarts web management. Existing management subnets, SSH toggle, UPS and node settings, credentials, and TLS files are preserved. Monitoring remains stopped until explicitly enabled. No live poweroff is supported.

Run from the normal sudo-enabled Debian administrator account on the VM console after taking a snapshot. Verify SHA256SUMS at the same pinned commit before running. If the source hash differs, stop and reconcile the exact local source rather than editing the marker or bypassing the checks.

The appliance firewall blocks ordinary Internet access. Use a trusted offline transfer, or temporary DNS/HTTPS egress with automatic restoration of the managed firewall before running the updater. No secrets, private keys, local IP configurations, or backup archives should be published.

This patch is not a fresh installation image. Full authoritative local application source has not yet been synchronized, since only selected function excerpts and source hashes were supplied. The local updater is the reproducible delta against that baseline. Future changes should build from the verified local source and keep GitHub main synchronized. The physical VM update and real Eaton SNMP communication remain unverified until tested locally.

Future UI reference: compact UPS status cards with charge bars, runtime, source and last-query time, plus a UPS-to-host relationship diagram. Visual redesign is deferred.

## v0.3.4 — legacy SNMPv3 compatibility

A local Eaton 5PX 1500 diagnostic succeeded with MD5 authentication and DES privacy, while SHA/AES, SHA-256/AES, SHA/DES and MD5/AES timed out. The local migration `updates/pveups-local-update-v0.3.4.sh` targets v0.3.3-local-lab-web. It adds explicit per-UPS authentication (SHA, SHA-256, MD5) and encryption (AES-128, DES) settings to the editor, pre-save probe, monitoring and cluster validation. Existing profiles without a privacy field retain AES. No profile is automatically downgraded. MD5 and DES are legacy algorithms; use them only if required, on an isolated trusted management network. Prefer a card/firmware supporting modern algorithms.

Run the checksum-verified updater from the normal VM administrator account, then edit the existing UPS, select MD5 and DES, leave stored credentials blank to retain them, test the connection, save and start UPS-only monitoring. Read-only SNMPv3 Auth Priv remains in use; live shutdown remains disabled. The updater checks exact source anchors and runs the actual installed self-tests before writing, detects concurrent source changes, and creates a local rollback backup. It does not replace the local management or SSH settings. The full local source remains unsynchronized; CI uses the common source plus v0.3.3 migration anchors, and deployment and complete UPS MIB readings must still be verified on the appliance.

## v0.3.5 — dedicated browser connection test

On the physical Eaton, all 17 individual OIDs and the combined required UPS query passed with MD5/DES. The installed v0.3.4 core probe and the real Unix-socket broker probe also passed without modifying configuration. The remaining browser failure was not reproduced remotely. The v0.3.5 local migration isolates connection tests from dashboard rendering: authenticated `/probe` requests are forced into the existing read-only UPS probe, respond with plain text, retain exact Origin and CSRF enforcement, and retry only explicit pre-dispatch broker-busy responses. The browser pauses new telemetry refreshes during a probe and awaits an outstanding refresh. Normal Save UPS remains separate. No SNMP algorithm, firewall policy or credentials are changed. The patch checks local source anchors, runs the installed regression tests and retains a rollback backup; physical browser verification remains required.

## v0.4.0 — compact dashboard and appearance

The v0.4.0 local migration targets 0.3.5-local-lab-web. It reorganizes the existing web UI into Dashboard, UPS, Protection (nodes, policy, simulation), Events and Settings (network, security, monitoring, backup/update information). Device and network management use dialogs with the existing server-side forms. Dark is the default; light/dark appearance is persisted in browser local storage and applies to sign-in as well as authenticated pages. UPS cards and device-table readings update through the existing telemetry endpoint; unavailable/stale data is identified. The topology shows the logical dry-run order, not electrical wiring. SNMP credentials, firewall rules, network and SSH settings, and the existing read-only probe endpoint are preserved. Monitoring is briefly stopped during migration; previously active UPS-only monitoring resumes after success, while cluster protection is not automatically restarted. A private rollback backup is created and source anchors plus the installed self-tests must pass before applying changes.

Events use the existing recent-log retrieval and client-side filtering; browser-driven updates, log export, extended sensor telemetry and physical UPS-to-node wiring assignments are not implemented in this visual migration. Full authoritative local source synchronization is still pending; CI reconstructs the relevant UI from checked-in migration stages and exercises a synthetic local network-form fixture. Physical browser acceptance on the installed VM remains required.

## v0.4.1 — settings tiles

Settings is now a single responsive two-column grid (one column on narrow screens): Network, System & security, Monitoring preferences, and Backup & updates. All four are visible without selecting subtabs; network and SSH editing retain their confirmation dialogs, monitoring policy is inline, and backup actions are directly accessible. Prior settings hashes route to the consolidated page. Ordinary action results are scoped to the originating main page and can be dismissed. Both themes use the same layout. Existing service behavior and permissions are unchanged; the v0.4.0-to-v0.4.1 migration retains the private rollback backup and resumes previously active UPS-only monitoring after a successful update. Actual VM/browser acceptance remains necessary.

## v0.4.2 — website audit

Supports local 0.4.0 and 0.4.1. The prior result banner was rendered outside page containers and relied on client-side visibility; the new server routes results to the owning page or protection subpage. Logs load in Events through a fixed-action POST endpoint with existing Host, Origin, session and CSRF validation. Search and severity filters run locally, with newest-first display. Telemetry polling pauses on unrelated pages; stale states are indicated in cards and device table. Dialog closure clears entered password fields. Busy-only retries do not replay ambiguous mutating failures. Both themes and four settings tiles remain. No change to the monitor engine, firewall policies or live shutdown safety. Full installed source and physical Firefox acceptance remain pending; CI reconstructs the common UI and exercises an isolated Chromium fixture with mocked telemetry/logs plus server endpoint tests.

## v0.4.3 — UPS inventory metadata

Brand and physical location are optional free-text inventory fields, up to 80 printable characters each. Add/edit forms for SNMP v3 and v2c, UPS management tables, device details and live dashboard cards include them. Existing records remain valid without any migration defaults; blank values display as not set. Explicit blank input clears a value, omitted fields preserve existing values, and credentials remain unchanged when blank during editing. Probe actions do not save metadata. Inventory metadata is never used in protection decisions. Saving an UPS retains existing configuration-save behavior (monitoring stops until explicitly restarted). The cumulative updater supports 0.4.0, 0.4.1 and 0.4.2 local installations and includes the website audit changes. Actual installed VM/browser acceptance remains required.

## v0.4.4 — adaptive Proxmox enrollment

Generate a fresh connecting script for each target from Protection → Nodes → Manage. Run it on the target Proxmox root console, or from an administrator already authorized to sudo. The script detects hostname, PVE version, target address, return route and SSH listener on TCP 22, and checks required tools. If sudo and visudo are missing, it automatically updates the existing APT indexes and installs only sudo and required dependencies, refusing package removals. It does not change repositories or perform a general upgrade. Missing or incompatible prerequisites produce an actionable error; enterprise repository access and host reachability are not bypassed. The targeted enrollment no longer asks for a redundant install confirmation. Existing restricted account and sudo policy checks, pinned host keys, dry-run receiver and removal confirmation remain intact. The current lab receiver still cannot execute a live shutdown. Physical Proxmox enrollment and real APT installation remain to be verified; CI mocks package operations and tests generated scripts. The cumulative VM updater supports local 0.4.0–0.4.3.

## v0.4.5 — one-run Proxmox enrollment

Add the node in PVEUPS and generate its personalized script. Run it once on the intended Proxmox console; it detects prerequisites, installs missing sudo, creates the dedicated restricted account and key, configures the exact sudo rule, verifies receiver access and prints the public host key. Copy that key from the trusted console into Pin & verify. The controller pins the key and automatically runs the restricted SSH dry-run tests. The permanent connection is controller-to-node TCP 22, not node-to-controller. No controller login, private key transfer, reverse tunnel or persistent host agent is required. No automatic trust-on-first-use: the administrator must verify the host identity. A failed SSH test does not enable protection; the verified-out-of-band host key remains pinned and testing can be retried. The lab receiver cannot execute live shutdown. Existing node installations may be retained if matching. A fully unattended trust exchange using an authenticated one-time enrollment channel is not implemented. Actual host installation and cluster validation remain required. The cumulative updater accepts local 0.4.0–0.4.4.

## v0.4.6 — guided enrollment and Debian 13 compatibility

Requires local 0.4.5. Debian 13's standard AcceptEnv LANG LC_* COLORTERM NO_COLOR is accepted; arbitrary variables remain rejected. No SSH daemon configuration changes. Save & generate script opens the enrollment dialog automatically, with copy/download, syntax colors and pin & verify. Existing unpinned nodes have a direct Generate connecting script button. A failed script-generation attempt retains the saved node and offers retry. Color-coded installer output is enabled only on a terminal without NO_COLOR; host public key remains plain text. Script copying preserves original text and no commands are added by the highlighting layer. Actual RFam01 rerun and live SSH tests remain required.

## v0.4.7 — enrollment rollback

Requires local 0.4.6. Stop monitoring/protection before revoking a node. From its Manage dialog generate install / rollback scripts, expand Rollback / disconnect this host, and copy the rollback block into the same physical Proxmox root console. Alternatively run the matching downloaded enrollment script with `--remove`. The removal checks the target address, source, public key, root-owned files, exact receiver and sudo rule, account properties and directory contents, then asks for confirmation. It removes the dedicated authorized key, sudo rule, receiver, account and managed home, without editing SSH or cluster settings or uninstalling shared dependencies. If any managed artifacts differ or removal fails, inspect the error rather than force deletion. After confirming host removal, remove the node in the controller. A completely absent enrollment is a no-op. Shared APT packages, package metadata, logs and parent directories are deliberately retained. Controller VM upgrades have separate private pre-update backups. Actual rollback on a physical node remains unverified.

## v0.4.8 — separate web enrollment actions

Requires local 0.4.7. Protection → Nodes → Manage offers separate Install / connecting script and Rollback / disconnect buttons. Rollback opens its own dialog with copy and download options, requires an existing controller enrollment key and stopped monitoring, and never runs the removal on the remote host. Execute the generated script in the intended Proxmox root console and confirm removal before deleting the node record. An earlier saved rollback script remains usable offline, so stopping protection before execution is still the operator's responsibility. The existing host receiver cannot self-uninstall or execute arbitrary privileged commands. Controller application-version rollback is not exposed through these node actions. Physical rollback remains to be tested.

## v0.4.9 — copy entire script

Requires local 0.4.8. Both connecting and rollback dialogs display full-copy controls above their scrollable previews. Clipboard text includes the complete unformatted shell block and final newline, regardless of scrolling or syntax coloring. If the browser blocks Clipboard API, the application tries legacy plain-text clipboard copying, then selects the entire preview for Ctrl+C; download remains available. No enrollment or host security policy changes.

## v0.4.10 — session-aware login routing

Requires local 0.4.9. The login page is available at `/login` and `/` when signed out. Stale browser URLs redirect to `/login` without authentication; authenticated visits to `/action` or `/login` redirect to the dashboard. Expired form submissions redirect with HTTP 303, never replaying privileged actions. Telemetry, probe and log endpoints return HTTP 401 on expired sessions; the active UI sends the browser to login. Valid-session CSRF violations remain HTTP 403 and authenticated unknown pages remain HTTP 404. Host and Origin validation are unchanged. No changes to SSH or physical hosts.

## v0.5.0 — Test & Simulation Center

Requires local 0.4.10. Use Testing in the primary navigation. Virtual simulation uses the current saved policy, synthetic addresses and mock transport through the real incident decision and dispatch functions. Custom readings use numeric charge and runtime. Run all safe tests exercises 13 preset scenarios including utility, thresholds, emergency, recovery, loss, invalid data, retry, wrong ACK, duplicate incidents and UPS-only mode. Real SSH dry run requires monitoring stopped, all nodes pinned, complete configuration and explicit confirmation; it uses the existing unprivileged monitor account, checks every node, and only then sends dry-run shutdown commands with the hosting node last. No production telemetry or incident state is written by tests. Root-only separate history retains up to 20 reports subject to a size bound. Physical poweroff remains locked. Real network tests still require an actual deployment. Virtual wrong ACK/unreachable scenarios are simulated, not real host-key failures. No host modifications required.

## Physical deployment update — 2026-12-13

v0.5.0 is installed on the physical lab controller. The corrected v0.4.10 migration resolved a local HTTPS test source-anchor mismatch by using AST function bounds. Direct SNMP, five-second monitor polls and fresh telemetry are verified; dashboard display is not. Do not reinstall the UPS or enrolled host. See [active handoff](../ai/ACTIVE-HANDOFF.md) for sanitized evidence, known limitations, source pins and v0.5.1 acceptance criteria. A guarded cleanup of an already absent enrollment and subsequent physical enrollment/host-key pinning passed; actual web-generated removal of an enrolled host remains unverified. The physical Testing Center and live shutdown are not yet accepted.

## v0.5.1 candidate — controller-side telemetry freshness

Browser diagnostics showed valid authenticated HTTP 200 telemetry, one rendered UPS card and a browser-calculated age of 36.05 seconds against a 25-second limit. The controller previously reported fresh readings. The candidate sends controller time with each telemetry response, uses retry-aware read-only RPC, retains the existing freshness threshold and rejects missing/invalid timestamps. No SNMP or Proxmox changes. Real browser regression uses a synthetic broker and genuine HTTPS/login. CI and physical acceptance are required before stable designation.


## v0.5.2 candidate — low-battery physical acceptance panel

Testing → Low-battery shutdown simulation displays saved policy thresholds, a virtual critical battery test, the existing confirmed real SSH dry run, and a read-only Proxmox journal-follow command. The existing receiver logs `Shutdown request received; DRY RUN; poweroff not executed` before acknowledging. No receiver update, new SSH command, sudo change or reenrollment is required. The real report now includes the synthetic values and actual decision-engine reason. Stop monitoring first; restart UPS-only after testing. Live shutdown remains locked. v0.5.1's complete CI passed (run 49151028408); physical telemetry acceptance is still required. v0.5.2 requires v0.5.1 and remains a candidate until validated.


## v0.5.3 candidate — Testing Center redesign

Approved layout implemented as responsive theme-aware policy cards, a compact virtual simulation, real SSH dry-run controls, locked physical shutdown, optional existing Proxmox journal verification and history. Current top navigation retained. No echo operation or receiver modification. Custom inputs activate only for Custom readings; real SSH action is disabled until monitoring is stopped and required nodes are pinned; server confirmation, CSRF and transport restrictions remain unchanged. Stop action returns to Testing. The v0.5.2 regression run 49152056891 passed. v0.5.3 requires v0.5.2, and requires full CI and physical acceptance before stable designation.


## v0.5.4 candidate — standalone shutdown delivery

Testing → Test shutdown delivery selects one pinned node and requires confirmation. Existing UPS-only monitoring may remain active. Firewall active and no live marker are mandatory. The monitor account performs the existing restricted `check` followed by exactly one `shutdown` request; PASS requires exit zero and exact `PVEUPS_ACK_DRY_RUN`. No retries or negative security probes in this shortcut, no changes to incident state, receiver, credentials, or cluster settings. Full low-battery simulation remains separate. History records PASS/FAIL. v0.5.3 full CI passed (run 49153426070).

Operator physical evidence on 2026-12-13: controller `web-test-node` returned safe check, dry-run ACK, and six rejected unauthorized requests. Independent RFam01 journal at 14:31:13 confirmed `Shutdown request received; DRY RUN; poweroff not executed`, followed by six rejection entries. This establishes physical command receipt for the existing receiver, not yet for the new website button or full battery simulation. Full CI and live dashboard/browser acceptance remain required. Live shutdown disabled.

