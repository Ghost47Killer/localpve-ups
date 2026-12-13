## Fresh installer SSH default correction

Fresh installs keep SSH enabled on TCP 22 from the selected management interface and authorized browser IP/CIDR only. The installer installs OpenSSH server if missing and enables ssh.service before applying the firewall; no SSH authentication configuration is altered. Settings → Network → SSH settings can disable/re-enable the firewall permission. Existing settings are not automatically changed. The console prompt shares the allowlist parser, strips bracketed paste markers and reports validation errors. Tests cover actual generated prompt, CIDR, single address, default, paste markers, unrestricted rejection and disabling SSH. Physical acceptance pending. The cause of the previously rejected valid terminal input is not confirmed.

## Fresh installer candidate — v0.5.4

A single `pveups-install.sh` downloads hash-pinned build inputs from GitHub, reconstructs the local v0.5.4 core and web source before any application installation, executes the existing migration and self-tests without sudo, and installs the final source once on a fresh Debian VM. It refuses existing installations. The earlier local baseline was not checked into GitHub; the fresh build implements the documented network policy with default-deny, SSH enabled initially, editable allowlist/SSH access, and management address changes reserved for console maintenance. No live poweroff path. This candidate is distinct from the already verified local-update release and needs physical fresh-install acceptance.

## v0.5.4 candidate — standalone shutdown delivery

Testing → Test shutdown delivery selects one pinned node and requires confirmation. Existing UPS-only monitoring may remain active. Firewall active and no live marker are mandatory. The monitor account performs the existing restricted `check` followed by exactly one `shutdown` request; PASS requires exit zero and exact `PVEUPS_ACK_DRY_RUN`. No retries or negative security probes in this shortcut, no changes to incident state, receiver, credentials, or cluster settings. Full low-battery simulation remains separate. History records PASS/FAIL. v0.5.3 full CI passed (run 49153426070).

Operator physical evidence on 2026-12-13: controller `web-test-node` returned safe check, dry-run ACK, and six rejected unauthorized requests. Independent RFam01 journal at 14:31:13 confirmed `Shutdown request received; DRY RUN; poweroff not executed`, followed by six rejection entries. This establishes physical command receipt for the existing receiver, not yet for the new website button or full battery simulation. Full CI and live dashboard/browser acceptance remain required. Live shutdown disabled.

## v0.5.3 candidate — Testing Center redesign

Approved layout implemented as responsive theme-aware policy cards, a compact virtual simulation, real SSH dry-run controls, locked physical shutdown, optional existing Proxmox journal verification and history. Current top navigation retained. No echo operation or receiver modification. Custom inputs activate only for Custom readings; real SSH action is disabled until monitoring is stopped and required nodes are pinned; server confirmation, CSRF and transport restrictions remain unchanged. Stop action returns to Testing. The v0.5.2 regression run 49152056891 passed. v0.5.3 requires v0.5.2, and requires full CI and physical acceptance before stable designation.

## v0.5.2 candidate — low-battery physical acceptance panel

Testing → Low-battery shutdown simulation displays saved policy thresholds, a virtual critical battery test, the existing confirmed real SSH dry run, and a read-only Proxmox journal-follow command. The existing receiver logs `Shutdown request received; DRY RUN; poweroff not executed` before acknowledging. No receiver update, new SSH command, sudo change or reenrollment is required. The real report now includes the synthetic values and actual decision-engine reason. Stop monitoring first; restart UPS-only after testing. Live shutdown remains locked. v0.5.1's complete CI passed (run 49151028408); physical telemetry acceptance is still required. v0.5.2 requires v0.5.1 and remains a candidate until validated.

## v0.5.1 candidate — controller-side telemetry freshness

Browser diagnostics showed valid authenticated HTTP 200 telemetry, one rendered UPS card and a browser-calculated age of 36.05 seconds against a 25-second limit. The controller previously reported fresh readings. The candidate sends controller time with each telemetry response, uses retry-aware read-only RPC, retains the existing freshness threshold and rejects missing/invalid timestamps. No SNMP or Proxmox changes. Real browser regression uses a synthetic broker and genuine HTTPS/login. CI and physical acceptance are required before stable designation.

# Changelog

## 0.5.0 (local appliance lab)

Testing Center with 13 virtual presets and custom readings, shared incident decision engine, guarded real SSH dry run, and separate bounded history. CI passed; operator installed successfully and verified direct UPS polling and fresh telemetry. Dashboard display regression remains open; see [active handoff](ai/ACTIVE-HANDOFF.md). Physical Testing Center acceptance pending. No live poweroff.

## 0.4.10 (local appliance lab)

Session-aware login redirects; expired form actions are not replayed; protected APIs retain unauthorized responses. Corrected the public theme-asset test assertion and then replaced strict local HTTPS self-test source anchors with AST-based replacement. Corrected CI passed and physical migration succeeded.

## 0.4.4–0.4.9 (local appliance lab)

Adaptive minimal Proxmox enrollment, automatic missing sudo dependency, restricted SSH verification upon trusted host-key pinning, Debian 13 AcceptEnv compatibility, separate guarded rollback action, and complete-script copy/download. Physical enrollment and eight restricted SSH checks passed on one hosting node. Physical web-generated rollback of a fully enrolled node remains pending.

## 0.4.0–0.4.3 (local appliance lab)

Dashboard layout and themes, settings tiles, scoped feedback, logs/password UI and optional UPS inventory fields.

## 0.3.3–0.3.5 (local appliance migrations)

UPS-only monitoring and telemetry, legacy SNMP compatibility, and dedicated browser probe migration. See [local appliance guide](docs/LOCAL-APPLIANCE.md) for exact supported upgrade paths.

## 0.3.0 (web-first lab)

Self-contained web-first installer, automatic dependencies including OpenSSL, no terminal UPS or node credential questions. Scoped HTTPS dashboard, generated initial password, isolated web and monitor accounts, socket-activated allowlisted root broker, UPS/node CRUD and diagnostics, host enrollment/pinning, policy, monitor controls, simulation, recent telemetry and logs, password management and root-only local backups. SNMP printable ASCII secrets use quoted config tokens. Core and web regression suites include loopback TLS/HTTP session checks. Live shutdown remains disabled; physical testing, independently audited security, signed browser updates, restore and certificate lifecycle remain pending. Fresh VM required.

## 0.2.3 (lab, development)

Automatic dependency installation with package names and purposes displayed, including Python bootstrap; no confirmation prompt. Normal sudo administrator entry point and guided install workflow; admin-owned private enrollment output; host root or sudo administrator support; repeat matching host enrollment; explicit forwarding sysctls and required firewall service; live dispatch removed from monitor and legacy markers cannot arm it. 26 embedded tests provided; CI and physical validation status must be checked separately. No new host packages, SSH configuration or API access.

## 0.2.2 (older lab version)

VM-first workflow: vm-enroll generates a node-specific standalone connecting script with a public key and detected source IP, saves it on the VM, and prints a paste-ready block for the Proxmox root console. Host receiver no longer has a live poweroff code path; shutdown-live rejected and host-arm disabled. Full application is not installed on Proxmox. Old host-setup/remove modes replaced by generated enrollment scripts. 23 local regression tests passed, including payload syntax and isolation. Physical validation pending.

## 0.2.1 (older lab version)

Minimal Proxmox footprint: custom restricted login shell, root-owned local key directory, exact sudo rule; no sshd configuration edits or reload. Existing policy is checked; incompatible configurations refuse installation. VM live arming disabled; host-arm remains available and must not be used during dry-run tests. 22 local regression tests passed when republished. Physical validation pending.

## 0.2.0 (archived, not recommended)

Initial integrated VM installer: concurrent multi-UPS polling, ANY cluster threshold policy, parallel remote dispatch, hosting node last, per-node SSH credentials, dry-run and live arming, VM nftables and systemd hardening. Host installation changes sshd configuration. Retained only for migration/removal and development history.

## 0.1 (archived, not recommended)

Initial read-only UPS diagnostic and restricted SSH receipt test. No monitoring daemon. Retained for development history.
