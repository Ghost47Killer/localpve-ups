# UPS Control development handoff

Work from **main**. The development version is **v1.0.3**. The approved [production channel](../release-channel.json) remains **v0.5.4** at `2a97fdf4d77d97263c0333dd11bb4cae131fcd46` (run 49164291676).

## Integration record

| PR | Outcome |
|---|---|
| [#6](https://github.com/Ghost47Killer/localpve-ups/pull/6) | Closed unmerged as superseded. Keep the newer implementations on main. |
| [#7](https://github.com/Ghost47Killer/localpve-ups/pull/7) | MS-01 merged at `9ca06fe` |
| [#8](https://github.com/Ghost47Killer/localpve-ups/pull/8) | MS-02 merged at `535132e` |
| [#9](https://github.com/Ghost47Killer/localpve-ups/pull/9) | MS-03 through MS-05 integration merged at `c20e0a3` |

The [roadmap](../docs/PROJECT-ROADMAP.md) owns milestone status and remaining scope. MS-03 through MS-05 are partial. MS-06 remains pending. Preserve the 20 UPS / 32 Proxmox node baseline and 14-day history default.

## Working agreements

- Preserve the independent controller, disarmed migration, enrollment and maintenance locks, durable evidence, restricted receiver and no automatic replay after ambiguous delivery. An ACK never proves physical poweroff.
- Maintain extracted Python sources in `src/pveups_modules/` and use `tools/build-modules.py` for assembled core and web sources. Keep installer pins, generated payloads and SHA256SUMS synchronized when changing executable sources.
- Follow [security boundaries](../docs/SECURITY.md), [incident reconciliation](../docs/INCIDENT-RECONCILIATION.md) and [optional service recovery](../docs/OPTIONAL-SERVICES.md). Never publish credentials, private backups, signing keys or enrollment material.
- Use [the remediation register](../docs/CODEX-REMEDIATION-V1.0.3.md) for prior findings and [the acceptance checklist](../docs/NEXT-AUDIT-CHECKPOINT.md) for future evidence. Earlier results apply only to their recorded revisions. Installed and physical work requires separate authorization.

See the [changelog](../CHANGELOG.md) for version history and [development log](DEVELOPMENT-LOG.md) for historical context.

MS-05 continuation: standalone read-only NUT transport and probe candidate with offline parser/loopback regression. Not connected to shutdown policy, firewall, installed monitoring or configuration. MS-03 receiver lifecycle and MS-04 exact replay remain open; no deployment or release promotion.

MS-03 continuation: retired v2 privilege removal candidate with a durable exact-identity plan, ordered sudo rule/root helper deletion and effective sudo-denial check. Account, shell and evidence intentionally retained; full removal and fresh enrollment still pending. Corrected workflow checksum omission from the NUT tranche. No live actions.

MS-03 continuation: retired receiver account/group and exact forced-shell removal candidate, with resumable identity-bound plan and old-UID drain. Retains root-owned enrollment tombstone to block legacy v1 re-enrollment; all request and migration evidence preserved. Fresh v2 enrollment still pending. Prior NUT/privilege-removal push regression 49681755104 passed. No live changes.

MS-03 continuation: host-only fresh v2 staging candidate binds retired identity, fresh controller key and enrollment, exact removal receipts and unchanged resolved request ledger; recreates restricted account and reviewed artifacts without publishing an authorized key. Controller handoff, activation/abort and repeated lifecycle generations remain pending. No live changes.

Parallel UI-01 main changes at 64724678 integrated without overwriting lifecycle work. Restored consistency of the embedded fresh-installer web source pin with the updated web bytes and manifest (main run 49683169736 failed at that pin). No change to approved channel or main. Previous account-removal regression 49682818180 passed.
