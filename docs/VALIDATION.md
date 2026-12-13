# PVEUPS production acceptance checklist

**Status: lab only, not production approved.** CI runs historical baseline and candidate regression suites, including actual loopback HTTPS login, cookies, origin/CSRF and logout checks with a mocked maintenance broker. CI does not prove physical device or operating system service behavior.

## Current lab evidence — 2026-12-13

These are operator-reported observations, not complete production gates.

- [x] Local v0.5.0 upgrade completed.
- [x] One physical Eaton 5PX UPS read successfully; five-second monitoring and fresh telemetry confirmed.
- [x] One physical controller-hosting Proxmox node enrolled, pinned, restricted check/dry-run ACK and six unauthorized commands rejected.
- [x] CI virtual scenario and browser Testing page checks passed.
- [ ] Resolve dashboard telemetry regression and verify authenticated end-to-end rendering with live appliance readings.
- [ ] Physical Testing Center execution/history, state isolation, real dry-run through new UI.
- [ ] Complete multi-node tests and full enrolled-host rollback, independent security review and all production gates below.

See [active handoff](../ai/ACTIVE-HANDOFF.md) for details and next actions.

## v0.5.4 candidate — standalone shutdown delivery

Testing → Test shutdown delivery selects one pinned node and requires confirmation. Existing UPS-only monitoring may remain active. Firewall active and no live marker are mandatory. The monitor account performs the existing restricted `check` followed by exactly one `shutdown` request; PASS requires exit zero and exact `PVEUPS_ACK_DRY_RUN`. No retries or negative security probes in this shortcut, no changes to incident state, receiver, credentials, or cluster settings. Full low-battery simulation remains separate. History records PASS/FAIL. v0.5.3 full CI passed (run 49153426070).

Operator physical evidence on 2026-12-13: controller `web-test-node` returned safe check, dry-run ACK, and six rejected unauthorized requests. Independent RFam01 journal at 14:31:13 confirmed `Shutdown request received; DRY RUN; poweroff not executed`, followed by six rejection entries. This establishes physical command receipt for the existing receiver, not yet for the new website button or full battery simulation. Full CI and live dashboard/browser acceptance remain required. Live shutdown disabled.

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
