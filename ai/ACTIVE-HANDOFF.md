## Fresh installer SSH default correction

Fresh installs keep SSH enabled on TCP 22 from the selected management interface and authorized browser IP/CIDR only. The installer installs OpenSSH server if missing and enables ssh.service before applying the firewall; no SSH authentication configuration is altered. Settings → Network → SSH settings can disable/re-enable the firewall permission. Existing settings are not automatically changed. The console prompt shares the allowlist parser, strips bracketed paste markers and reports validation errors. Tests cover actual generated prompt, CIDR, single address, default, paste markers, unrestricted rejection and disabling SSH. Physical acceptance pending. The cause of the previously rejected valid terminal input is not confirmed.

## Fresh installer candidate — v0.5.4

A single `pveups-install.sh` downloads hash-pinned build inputs from GitHub, reconstructs the local v0.5.4 core and web source before any application installation, executes the existing migration and self-tests without sudo, and installs the final source once on a fresh Debian VM. It refuses existing installations. The earlier local baseline was not checked into GitHub; the fresh build implements the documented network policy with default-deny, SSH enabled initially, editable allowlist/SSH access, and management address changes reserved for console maintenance. No live poweroff path. This candidate is distinct from the already verified local-update release and needs physical fresh-install acceptance.

## GitHub-hosted updater

### Organized repository layout

Versioned migration scripts now live in [updates/](../updates/). The release channel still points to the earlier successful v0.5.4 commit, so the previously distributed launcher continues to install that release. The revised launcher supports both old root paths and the new updates/ layout. Before publishing a later release using the new layout, update older launcher copies using a reviewed, checksum-pinned download or trusted offline transfer. Existing installed configurations are not changed by this repository reorganization.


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

# Active development handoff — 2026-12-13

**Installed lab version:** `0.5.0-local-lab-web`. **Next milestone:** v0.5.1, repair dashboard telemetry. **Production approval:** NOT granted. Live poweroff remains disabled.

This is a public, sanitized record. Real appliance IPs, hostnames, VM IDs, administrator names, keys, session tokens and credentials are intentionally omitted. Use the operator's private conversation for those details. Example IPs below are RFC 5737 documentation addresses, not deployment settings.

## Start here

The operator successfully upgraded to v0.5.0 after the v0.4.10 migration compatibility fix. Physical UPS polling works, but the website no longer displays UPS readings correctly. Fix this first; do not add unrelated features or change working SNMP/Proxmox configuration.

### Physical diagnostic evidence (operator-reported)

- Installed marker: `0.5.0-local-lab-web`.
- UPS: Eaton 5PX 1500, legacy card with SNMPv3 MD5/DES on isolated LAN. Existing read-only SNMP settings work.
- Direct `web-test-all-ups` returned battery_status 2, seconds 0, runtime 55 min, charge 100%, source 3 (utility); PASS, no SSH requests.
- `web-telemetry` returned the following (address replaced):

```json
{"at":1797187452.53512,"readings":{"192.0.2.18":{"battery_status":2,"seconds":0,"runtime":55,"charge":100,"source":3}},"metrics":{"192.0.2.18":{"input_voltage":119,"output_voltage":119,"load":11}}}
```

- Current epoch at diagnostic: 1797187455; sample age 2.46488 seconds.
- `pveups.service` loaded, enabled and active, monitor process running as expected. Logs show successful readings every five seconds, charge 100%, source 3, runtime 52–59 minutes. No SNMP errors in the supplied journal.
- Web journal showed only normal restarts associated with updates, no useful browser/broker error evidence.
- Direct telemetry command succeeds as the unprivileged monitor account. This does NOT prove the authenticated HTTPS endpoint, broker RPC, JSON delivery or DOM rendering works.
- Exact root cause is **not yet identified**. There is no deployed fix for this bug.

### v0.5.1 investigation and acceptance

1. Inspect actual deployed code or a safe sanitized excerpt if the repository reconstruction differs. Check `Handler.do_GET` for `/pveups-local-telemetry` and JS routes, `LOCAL_DASHBOARD_JS`, `local_telemetry()`, `local_telemetry(d)`, `perform()`, `rpc()`, `ui_rpc()`, `monitor_command()` and broker locking. Check actual browser Network/Console and response status, content type, JSON structure, cookie/session handling, JS asset delivery, selectors, timing, freshness and hidden-page behavior.
2. Compare v0.4.9, v0.4.10 and v0.5.0. The session redirect change and new Testing layout are suspects, not established causes.
3. Reproduce with an authenticated endpoint delivering realistic fresh telemetry, and a browser consuming that response. Verify battery 100%, runtime 55, utility source, voltage 119 and load 11 render. Verify repeated refresh, navigation to/from Testing, stale data, SNMP failure, broker failure, session expiry and invalid CSRF. Avoid a test that merely injects a canned successful DOM or checks JS syntax.
4. If more appliance evidence is needed, provide one read-only diagnostic script; do not repeat already successful SNMP checks without a specific reason. Never print credentials, cookie values, private keys or full config.
5. Publish a checksum-pinned v0.5.1 local migration only after verifying regression results. Preserve actual configuration, enrollment keys, TLS, auth, network/firewall and incident state. Keep live shutdown locked. Check installed version and service health; physically confirm fresh dashboard readings.
6. Only then finish physical Testing Center acceptance: run all safe virtual tests; real SSH dry run with monitoring stopped and explicit confirmation; verify real ACKs and saved history; verify production telemetry and incident state unchanged. Restart UPS-only monitoring when finished. Multi-physical-node coordination, actual host-key mismatch rejection and production shutdown approval are still pending.

## Architecture and operator constraints

- Dedicated Debian 13 VM, normal sudo administrator installer entry (never root invocation of VM installer). HTTPS 8443, management network allowlist. Separate unprivileged monitor/web accounts and restricted root Unix-socket broker. Default-deny nftables table `inet pveups_guard`; preserve forwarding restrictions and existing rules.
- All UPS application logic inside VM; only minimal restricted SSH enrollment on Proxmox. No persistent host agent, SSH daemon configuration changes/reloads, cluster edits, HA assumptions or quorum override. The tested cluster is non-HA.
- UPS-only mode never sends SSH shutdown requests. Cluster dry-run requests: non-hosting nodes concurrently, bounded retries/ACK collection, controller-hosting node last.
- Host receiver only recognizes check and dry-run shutdown. The narrow sudo rule for systemctl poweroff exists, but the lab receiver checks permission only, never invokes poweroff. Actual live shutdown remains disabled. Do not arm or test real poweroff.
- One paste-ready updater, starts with clear, temporary download egress only when necessary, verify pinned commit and SHA-256, restore firewall before running update. Local self-tests and rollback backup required. Do not automatically resume cluster protection after update. Keep human input minimal.

## Physical host verification (operator-reported)

One physical Proxmox host running PVE 9.2.24 / kernel 7.0.14-26-pve, OpenSSH 10.0p2 Debian, hosts the controller VM. The SSH policy accepts LANG, LC_*, COLORTERM and NO_COLOR. Initial enrollment on older v0.4.5 refused COLORTERM/NO_COLOR; rollback removed its artifacts. v0.4.6 corrected the allowlist. Operator performed a read-only audit and guarded cleanup, confirmed no account/group/home/receiver/sudo rule/runtime marker or legacy SSH configuration remained, then re-enrolled successfully. Existing sudo package was retained; existing SSH and cluster settings were not changed. This validates the observed cleanup state, not the web-generated rollback script for a fully enrolled host.

Successful installation completed all four stages (prerequisites, sudo dependency, restricted enrollment, local verification). Out-of-band public host key was pinned in web UI. Real remote verification returned:
```
Host key pinned and restricted SSH verified (dry run only).
Monitoring remains stopped.
SSH check: PVEUPS_CHECK_SAFE
Dry-run shutdown: ACK
id: REJECTED
reboot: REJECTED
shutdown --force: REJECTED
pvecm expected 1: REJECTED
shutdown-live: REJECTED
shell: REJECTED
```
Do not remove/reinstall that working enrollment to fix the dashboard. Physical multi-node tests, source/key mismatch, PTY/forwarding/SFTP denial and rollback of a fully enrolled node remain to be verified separately.

## Release lineage and test evidence

- 0.4.0–0.4.3: web layout/themes/settings tiles, result routing, logs, password modal, optional inventory metadata.
- 0.4.4–0.4.5: guarded enrollment, automatic missing sudo install, single-run host setup, trusted key pinning then immediate restricted SSH verification.
- 0.4.6: Debian AcceptEnv compatibility, guided enrollment dialog and script highlighting.
- 0.4.7–0.4.9: guarded rollback, separate web actions, full-script copy controls.
- 0.4.10: login redirection, safe HTTP 303 on expired forms, 401 for protected API calls, CSRF/Origin/Host checks retained. Initial CI failure was public theme asset test expectation; corrected. Actual appliance initially rejected a strict self-test anchor; AST-based named HTTPS-test replacement fixed migration. Successful corrected CI: https://github.com/Ghost47Killer/localpve-ups/actions/runs/49147704671
- 0.5.0: shared `incident_step()` with existing evaluate/dispatch; 13 virtual presets plus custom readings, confirmed real dry run, root-only bounded test history (up to 20). Virtual tests use mock transport, synthetic nodes and isolated state. Real dry run requires stopped monitoring, pinned nodes and explicit confirmation. Production shutdown locked. CI passed 29 core, 10 web, 14 virtual scenarios, browser Testing page and safety guards: https://github.com/Ghost47Killer/localpve-ups/actions/runs/49147055066
- CI reconstructs common baseline; actual installed source is not fully synchronized in the repo. Do not confuse fixture tests with deployment acceptance.

Successful deployed update source pin: `286906bb070a5a159ea4140b7b1297fb7d183c1e`.
SHA-256:
- `updates/pveups-local-update-v0.4.10.sh`: `d43b7ae86cf160c7475f157f80c017e101bdf957b3f177559630fc54b0b8c422`
- `updates/pveups-local-update-v0.5.0.sh`: `cc4b27140c8c573a88d3cef42259291b63b63686b7f39b598040984e56b0f755`

Installed paths: `/usr/local/libexec/pveups.py`, `/usr/local/libexec/pveups-web.py`, `/etc/pveups/config.json`, `/etc/pveups/.managed`, `/etc/pveups-web/settings.json`. Services: `pveups.service`, `pveups-web.service`, `pveups-web-broker.socket`, `pveups-firewall.service`.

## Development handoff

Read this file and [local appliance migration guide](../docs/LOCAL-APPLIANCE.md) first. Inspect current GitHub source before editing. Commit directly to main per operator authorization, preserve checksums, update docs and regression workflow. Report actual CI status and physical blockers. Do not call the release production-ready. Do not publish live network details, keys, credentials or raw config to this public repository.
