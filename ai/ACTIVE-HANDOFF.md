# UPS Control / PVEUPS v1.0.1 development handoff

The repository main branch is the source of truth. v1.0.1 is a development candidate, not a production-approved release. The approved channel remains v0.5.4. The pinned v1.0.1 application commit is `08ad921034bf309aa6aff015b6ae9cc4be809cce`; [regression run 49193697616](https://github.com/Ghost47Killer/localpve-ups/actions/runs/49193697616) passed. Installation and migration docs refer to that immutable payload. Documentation-only descendants must also pass their own exact-main workflow before the development updater accepts them.

## Current work
- Website branding UPS Control, local favicon, compact Dashboard Proxmox inventory with management buttons and enrollment status (not live power status).
- Random initial and recovery passwords; reset command in installation guide. Existing credentials preserved.
- Enrollment confirmation defaults Yes; separate copyable host Ed25519 key and SHA256 fingerprint. Node removal uses a confirmation popup, keeps offline removal and standalone host cleanup.
- UPS table Details requests the latest monitor snapshot; Refresh requests the same read-only telemetry. Remove uses a red trash icon, actions align right; diagnostics remain in Testing. No forced extra SNMP poll.
- Events loads on navigation and category change; UPS monitoring, shutdown/protection (filtered monitor journal), web/management, firewall and all application logs. Existing search/level filters retained.
- Actual shutdown always lists configured nodes, including unverified nodes. Confirm dialog replaces repeated password, typed IP and checkbox. Authenticated session, CSRF, pinned key, firewall, revision consumption, broker lock and live receiver checks remain. Missing pin or failed verification prevents dispatch. Automatic activation still requires password and explicit authorization. No physical tests run by CI.
- v1.0.1 migration accepts v0.5.4 and v1.0.0/v1.0.1. Existing v1.0.0 launcher must be replaced once by trusted transfer of the new verified launcher. Migration disables automatic protection and clears saved receiver verification; no re-enrollment needed if pin/keys remain valid. Manual testing can verify before dispatch.
- Individual node UPS assignments and runtime/charge thresholds are on hold by operator request. Current global ANY UPS policy remains unchanged.

## Next steps
The pinned regression passed and the one-time verified launcher bootstrap is in docs/LOCAL-APPLIANCE.md. Check the latest exact-main regression before updates; do not bypass it. Verify the actual bootstrap, same-version normal updater and physical acceptance on a disposable VM; no physical shutdown has been executed by CI. Test disposable host actual graceful shutdown once with independent BMC confirmation; test recovery and automatic controlled outage. Do not promote production until physical acceptance. See docs/VALIDATION.md and docs/SECURITY.md.

## Development
Canonical src/pveups.py, src/pveups-web.py, pveups-install.sh, pveups-update.sh, updates/pveups-upgrade.py. Keep archived installers and migrations. Run tools/checksums.py after changes, verify manifest, self-tests, tools/test-release.py, tools/test-removal.py, tools/test-telemetry-browser.py and full GitHub workflow. Never expose real host addresses, keys, credentials or raw journals in public repository. Do not modify quorum, HA or guest configuration. Use minimal host receiver and no automatic retry of ambiguous shutdown.

## Cluster/node policies — development branch only
First implementation adds operator-defined cluster inventory, manual whole-group native shutdown, per-node UPS selection and threshold overrides, disabled individual automatic triggers, durable per-node incident state and tests. Coordinated guest-first receiver work and bare-metal controller support are not yet included in this commit. Do not merge or deploy until the complete development candidate passes regression and physical acceptance.
