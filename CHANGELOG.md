# Changelog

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
