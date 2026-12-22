# Changelog

## 1.0.11 — candidate (publication pending)

- Isolate login throttling from authenticated power/administrative controls; restore full fast-poll electrical history within bounded read-only budgets.

## 1.0.10 — candidate (publication pending)

- Separate interactive HTTPS sources from SSH, validate multiple IPv4 networks and warn about excluded SSH peers. Streamline operator documentation and archive prior audits.

## 1.0.9 — candidate (publication pending)

- Replace the UPS inventory table with responsive measurement tiles, 24-hour recorded history previews, configured cluster/node assignments, and grouped UPS details. Retain actual output voltage in a separate rollback-compatible table, with missing legacy samples shown as gaps. Add wide history comparison rows, shared duration/scales and filters.
- Redesign events and recorded incidents with severity counters, duplicate grouping, local timestamp display, per-node delivery evidence and collapsed technical records.
- Persist recovered verification automatically through a fresh restricted probe and a revision check under the broker lock. Keep SSH identities, assignments and protection unchanged.
- Check the production channel on dialog open. Require administrator installation authorization and restore prior protection only after a successful upgrade and fresh controller, power, incident, policy and receiver checks. Rollback remains disarmed.
- Require the administrator password for disarming. Keep one-click protection enable subject to CSRF, revision and readiness checks.
- Accelerate polling on battery and retain the configured policy clock. Align comparison graphs to a common endpoint. Parse journal timestamps without guessing severity or grouping nonconsecutive messages.
- Restore post-update receiver verification with the restricted monitor account; add batch refresh and current node evidence in the dashboard.
- Illuminate dependency nodes independently; align dashboard tiles and simplify status controls.

## 1.0.8 — candidate (publication pending)

- Separate the full application update guard from the v1.0.5 theme-only guard; retain all maintenance and firewall checks.
- Support later compatible 1.0.x releases directly, with ordered migration history, downgrade refusal and exact-main security receipts for CLI updates.
- Remove fixed version checks in installation and bootstrap instructions. Add single-command release preparation and immediate trusted publication reconciliation on channel PR regression completion.
- Existing blocked installations require a verified launcher replacement once. Publish v1.0.7 first; installed and physical acceptance remain separate.

## 1.0.7 — candidate (publication pending)

- Consolidates PRs #21, #41 and #43: measured electrical history, coverage-aware output energy and peak values, authenticated electrical CSV, shutdown evidence and outage requalification.
- Adds private backup controls, optional console-only age-encrypted export, effective security inspection and exact application security receipts for standard automatic publication and updated browser verification.
- Supports v1.0.6 migration and v1.0.7 repair; existing SSH launchers require a verified replacement, while the standard dashboard uses the published compatible payload.
- Production remains pinned to v1.0.6 until exact PR/main checks and automatic publication succeed. Independent review, installed and physical acceptance remain separate.

## 1.0.6 — candidate (publication pending)

- Consolidates PRs #37 and #39: responsive Proxmox management, History navigation, separated settings categories, protection readiness review, measured watts/voltage and a routine telemetry log filter.
- Removes the separate UI updater from normal browser navigation; the legacy theme-only maintenance path remains limited to the v1.0.5 baseline. Full widescreen multi-UPS history, rear-panel catalog, automatic update checks and structured event storage are not included yet.
- Supports migration from v1.0.5 and prior supported versions, plus v1.0.6 repair. The old SSH launcher needs a verified replacement; the existing standard dashboard updater supports the next published 1.0.x version.
- No change to the production channel until exact-commit regression and publication requirements pass.

## 1.0.5 — standard release

- Adds optional dashboard checks and confirmed updates from the approved GitHub production channel. Enable once from the trusted console. SSH remains available. No browser file upload is required.

- Adds the v1.0.4 migration anchor and v1.0.5 repair. Earlier v1 installations need the [verified launcher replacement](docs/LOCAL-APPLIANCE.md#one-time-launcher-bootstrap-for-v100v104).
- Standard publication uses owner approval, exact GitHub Actions checks and SHA-256. Signed-only installations still require an independently signed bundle. Physical validation remains open and protection defaults to off.

- Fixes fresh Proxmox enrollment when sudo renders the expected unit argument with an escaped equals sign. Exact restricted permission verification and negative authorization checks remain mandatory; generated enrollment payloads use the same verifier.
- Labels MD5 and DES as Legacy in SNMPv3 forms without changing stored protocol values or compatibility.

## 1.0.4 — unpublished production candidate

- Consolidates the integrated v1.0.3 work, including NUT monitoring, receiver lifecycle, incident replay and shutdown reliability updates.
- Supports v0.5.4 and v1.0.0 through v1.0.3 migration plus v1.0.4 repair. Checks each v1 migration anchor and the pinned regression run ID. Rejects the legacy development option and restricts signed preparation, provisioning and verification to production.
- Uses the approved application revision for installation, bootstrap and theme updates. Signed discovery accepts a separate publication commit only with matching pin, ancestry, signature and CI.
- Establishes permanent [release rules](docs/RELEASE.md). Physical acceptance remains open.

## 1.0.3 — development on main, unreleased

- Merged reliability work (#7), the operator workspace (#8) and the partial lifecycle, simulation and device milestones (#9). Closed #6 as superseded without merging it.
- Added dependency and stage views, operation diagnostics, history zoom and pan, bounded raw CSV pages, synthetic delivery outcomes and a scoped read-only HTTPS monitoring API.
- Added optional worker and notification runtime removal, serialized receiver maintenance and retirement, and resumable dual-signed trust rotation.
- Added explicit APC PowerNet and CyberPower candidate profiles and read-only discovery. Standard RFC 1628 remains the default.

- Shared manual/automatic incident reconciliation, independent shutdown scopes, durable evidence retention, bounded receiver deadlines, late cluster verification, signed update recovery and console receiver lifecycle tools.
- Twenty UPS devices, 32 nodes, 14-day default telemetry history, six-million-row budget, bounded storage headroom and graph/export improvements.
- Same-inventory offline policy export and restore, receiver-specific diagnostics and legacy evidence scan invalidation.
- Migration from 0.5.4 and all supported v1 predecessors; existing explicit history preferences remain unchanged. Coordinated settings below 100 seconds must be corrected before migration. All migrations disarm protection.
- Production channel remains 0.5.4. No release promotion or physical acceptance is implied.

## 1.0.2 — development candidate, physical acceptance pending

- Single-controller UI refinement: dashboard-only legend removal, clickable UPS/node summary tiles, free-text cluster IDs/names, explicit UPS attachments and atomic table-wide assignments. New inline groups default to independent mode until coordinated prerequisites are explicitly reviewed. Multi-controller synchronization deferred.

- Correct the legacy migration-target guard to accept v1.0.2 (index 22) and reject unsupported later targets. Fresh candidate installs select verified development updates and refuse stale or symlinked home launchers. Self-tests exercise the actual guard and installer launcher setup.
- Version refresh of merged v1.0.1 operator controls (PR #2). Application, website, installer, development updater, migration and documentation agree on 1.0.2.
- Accept migration from 0.5.4, 1.0.0 and 1.0.1, plus same-version repair. Existing older v1 launchers need the verified one-time replacement because their target versions are hardcoded.
- Fresh installation and launcher-bootstrap documentation select an immutable exact-main revision only after successful CI and verify its manifest. Production channel remains 0.5.4; Codex review and physical acceptance remain open.

## 1.0.1 — consolidated development candidate, physical acceptance pending

- Integrate coordinated clusters, independent shutdown scopes, guest-first barrier, deadline/runtime reserve, native emergency mode, external controller support and per-target operation leases.
- Add named per-node UPS attachment controls with explicit All or Selected scope, reject empty selected assignments and prevent removal of an attached UPS. Saving shutdown-related inventory or policies resets protection to off, reloads the configuration and requires explicit reauthorization. Management-only allowlist changes do not change shutdown settings.

- Operator controls candidate: numbered cluster creation (1–9999, existing named groups preserved), direct manual node and group shutdown actions, two-step manual shutdown confirmation without password re-entry, and per-entry management IPv4/CIDR allowlist editing without password re-entry (removing allowed access requires two confirmations; authenticated session and CSRF required; SSH changes still require password). Existing broker, quorum, firewall and revision checks remain. Automatic protection defaults off; enabling requires confirmation and readiness checks but no password or typed phrase. Explicit disabling requires current administrator password; stopping monitoring while armed requires disabling protection first. Existing safety disarming on inventory/policy changes is retained. Independent audit and physical acceptance required.

- Support migration from both v1.0.0 and historical v0.5.4, and same-version synchronization. Upgrade the older launcher once before using v1.0.1. Keep production channel unchanged.

- Simplify UPS management actions, refresh telemetry on Details or Refresh, align actions right, add a red trash icon, categorize and automatically load Events logs, and make all configured nodes selectable for confirmed actual shutdown with safe receiver verification.

- Add a compact dashboard tile listing all configured Proxmox nodes, IPs, enrollment verification and direct management actions. Do not imply live reachability.

- Add a self-contained battery-and-lightning SVG favicon to the UPS Control website.

- Rename the website header, browser title and user-facing prompts to UPS Control without changing internal service names or installation paths.

- Replace the node removal checkbox with a dedicated confirmation dialog; show target identity and consequences, retain authenticated backend checks.

- Separate enrollment public key and fingerprint into numbered, blank-line-delimited copy sections and match web form labels; omit fingerprint metadata.

- Retain unique randomly generated initial and recovery passwords; document console reset. Preserve existing passwords and credential-bound session invalidation, including the mandatory-change guard for earlier development installations.

- Default the generated host enrollment confirmation to Yes; retain explicit confirmation for actual shutdown and protection activation.

- Added opt-in development synchronization against the exact passing main commit, same-version file comparisons, repair, revision tracking, check-only mode and atomic launcher refresh. Production channel remains unchanged.

- Added confirmed controller removal with dispatch synchronization, recovery on interruption and key deletion. UPS monitoring continues. Protection turns off.
- Added standalone offline Proxmox cleanup, empty-inventory copy and download, fresh keys on re-enrollment and required SHA256 verification for new or changed pins. Earlier v1.0.0 builds can use the direct upgrade.
- Added authorized real graceful poweroff for one selected node or all verified nodes under the ANY UPS policy. New receiver protocol, harmless capability checks, legacy detection, optional host-last delivery and durable intent before dispatch.
- Separated default-on monitoring from explicit protection. Unified SNMP configuration and read-only probing across security levels and ports. Consolidated Testing, added dashboard shortcuts and improved telemetry expiry.
- Replaced the fresh source reconstruction chain with canonical Python files. Added a version-aware launcher, 0.5.4 migration, rollback and service checks. Scoped firewall access and added CI checks.
- See the [audit](docs/AUDIT.md) and [physical checklist](docs/VALIDATION.md). The approved channel is unchanged.

## 0.5.1–0.5.4 — historical appliance line

Controller-clock telemetry, browser regression coverage, revised Testing Center and standalone receipt verification. The historical receiver acknowledged requests without poweroff. Re-enroll before using v1 shutdown.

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
