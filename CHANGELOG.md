# Changelog

## 0.2.1 (lab, current)

Minimal Proxmox footprint: custom restricted login shell, root-owned local key directory, exact sudo rule; no sshd configuration edits or reload. Existing policy is checked; incompatible configurations refuse installation. VM live arming disabled; host-arm remains available and must not be used during dry-run tests. 22 local regression tests passed when republished. Physical validation pending.

## 0.2.0 (archived, not recommended)

Initial integrated VM installer: concurrent multi-UPS polling, ANY cluster threshold policy, parallel remote dispatch, hosting node last, per-node SSH credentials, dry-run and live arming, VM nftables and systemd hardening. Host installation changes sshd configuration. Retained only for migration/removal and development history.

## 0.1 (archived, not recommended)

Initial read-only UPS diagnostic and restricted SSH receipt test. No monitoring daemon. Retained for development history.
