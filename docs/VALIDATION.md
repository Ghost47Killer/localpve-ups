# PVEUPS production acceptance checklist

**Status: lab only, not production approved.** CI runs historical baseline and candidate regression suites, including actual loopback HTTPS login, cookies, origin/CSRF and logout checks with a mocked maintenance broker. CI does not prove physical device or operating system service behavior.

## Gate 1 — fresh isolated VM
- [ ] Verify pinned installer and SHA-256 manifest; run complete embedded suites.
- [ ] Install from normal Debian administrator, no root login; verify package progress and no UPS questions in terminal.
- [ ] Verify chosen management interface and client CIDR, TLS fingerprint, initial password, password change/reset and login throttling.
- [ ] Verify web and monitor service accounts, groups, filesystem modes, root broker peer checks and denial of arbitrary actions.
- [ ] Verify firewall syntax, persistence, client range/interface restrictions, blocked forwarding and unrelated traffic; confirm external network ACLs.
- [ ] Verify reboot persistence of HTTPS, firewall and configured monitoring; test console recovery.
- [ ] Verify invalid form values do not overwrite valid configuration; inspect credential encoding with actual card.
- [ ] Verify UPS add/edit/remove, no secret redisplay, read-only v3 authPriv, optional telemetry, communication failures and v2c restrictions.
- [ ] Verify Proxmox enrollment generated/downloaded, trusted host-key pinning, wrong source/key and changed-key refusal, actual SSH/PAM/sudo boundaries, SFTP/SCP/PTY/forwarding denial, shutdown-live rejection and matching host removal.
- [ ] Verify monitoring remains stopped when configuration incomplete, firewall fails, host key invalid or any diagnostics fail.
- [ ] Verify policies, simulated critical battery, incident logging, concurrent remote dispatch, hosting node last, bounded retries and no quorum override.
- [ ] Verify root-only backup contents/mode, recovery from backup on a disposable VM, revoke old keys before VM deletion.
- [ ] Verify restart/incident recovery, stale telemetry, malformed requests, broker concurrency and interrupted configuration writes.

## Gate 2 — controlled live lab, separate approval
- [ ] Implement and independently review explicit live controls; current version must reject actual shutdown.
- [ ] Schedule maintenance and backups; validate QEMU guest agent/ACPI and LXC shutdown.
- [ ] Measure worst-case guest and host shutdown timing, storage/service dependencies and runtime threshold safety margin.
- [ ] Verify actual physical power state independently of ACK or ping.
- [ ] Test utility restoration mid-incident and recovery without automatic quorum manipulation.

## Gate 3 — cluster interoperability
- [ ] Test Eaton 5PX card model/firmware and real APC/CyberPower cards, auth methods and MIBs.
- [ ] Validate simultaneous cluster shutdown, VM hosting node last, quorum behavior, no HA, redundant PSUs and shared storage.
- [ ] Validate network infrastructure survival and failure of the PVEUPS VM.

## Gate 4 — production change control
- [ ] Independent security/code audit, including web authentication, TLS, broker privilege boundaries, SSH/PAM, sudo and secret handling.
- [ ] Implement reviewed signed update, backup restoration, certificate lifecycle, alerting and recovery procedures.
- [ ] Validate one isolated VM per independent cluster; no shared credentials.
- [ ] Pilot dry-run and sign off measured thresholds and fallback plans before live approval.
