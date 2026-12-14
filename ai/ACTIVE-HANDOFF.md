# PVEUPS v1.0.0 handoff

The application commit is `0b90eb0243866dbc9c7563addd4c3a35cbde6f06`. The [regression run 49184706305](https://github.com/Ghost47Killer/localpve-ups/actions/runs/49184706305) passed. The [approved channel](../release-channel.json) is still v0.5.4. No production-stable designation or promotion until the administrator supplies [physical evidence](../docs/VALIDATION.md).

The new controller and receiver are live-capable. Restrict requests to the dedicated receiver and graceful systemctl operation. No SSH-based rehearsal, automatic ambiguous retry, quorum edits, forced poweroff or infrastructure changes. Keep virtual cases isolated. Never use hardware in automated tests.

## Removal and recovery

Controller removal rolls forward on broker or firewall startup. Preserve the journal until cleanup completes. Do not restore old enrollment keys. The [offline cleanup source](../tools/pveups-host-cleanup.sh) is embedded by tools/checksums.py. Review receiver hashes against all historical installers when changing it. Verify recovery, key rotation and independent console fingerprint checks as part of physical acceptance.

## Source of truth

- [Core](../src/pveups.py) contains the monitor, incident latch, isolated simulations, generated restricted receiver, firewall, installation and embedded tests.
- [Web](../src/pveups-web.py) contains the HTTPS application, browser assets, broker, policy and authorization. The [legacy web sources](../archive/src/) are regression fixtures.
- [Installer](../pveups-install.sh) pins canonical sources. [Updater](../pveups-update.sh) retains approved channel checks. [Production migration](../updates/pveups-upgrade.py) replaces both historical 0.5.4 lineages and earlier v1.0.0 builds using saved state. Preserve older migrations and archived assertions.
- Run `python3 tools/checksums.py` after payload or workflow changes, then verify `sha256sum --strict -c SHA256SUMS`, `bash pveups-install.sh --self-test`, `python3 tools/test-release.py`, `python3 tools/test-removal.py` and `python3 tools/test-telemetry-browser.py`. Run the full [workflow](../.github/workflows/lab-regression.yml) as well. Update immutable download references only to a successful push run.
- Read the [audit](../docs/AUDIT.md), [security notes](../docs/SECURITY.md) and [migration guide](../docs/LOCAL-APPLIANCE.md). No real addresses, hostnames, keys, credentials, generated scripts, journal dumps or raw backups in public updates.

## Next physical work

Test fresh Debian 13 and both appliance lineages from snapshots. Verify the SSH allowlist and browser management before relying on the VM. Replace the old receiver on the disposable host, pin its console key and verify. Perform the real website shutdown once and independently confirm the host is off. Validate recovery and controlled automatic low battery shutdown. The operator's earlier Eaton polling and acknowledged receipt establish the historical baseline only.
