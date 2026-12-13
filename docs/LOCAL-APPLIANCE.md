# Local appliance development — v0.3.3

The installed local v0.3.2-local-lab-web appliance diverged from the public v0.3.1 installer. Do not downgrade or overwrite its source with the public installer. The repository now includes the exact source-pinned local migration, pveups-local-update-v0.3.3.sh.

The updater verifies both installed source hashes and the local marker, checks Bash/Python and application regressions, validates the actual nftables configuration, saves private root-only rollback files on the appliance, stops monitoring, applies the targeted patch and restarts web management. Existing management subnets, SSH toggle, UPS and node settings, credentials, and TLS files are preserved. Monitoring remains stopped until explicitly enabled. No live poweroff is supported.

Run from the normal sudo-enabled Debian administrator account on the VM console after taking a snapshot. Verify SHA256SUMS at the same pinned commit before running. If the source hash differs, stop and reconcile the exact local source rather than editing the marker or bypassing the checks.

The appliance firewall blocks ordinary Internet access. Use a trusted offline transfer, or temporary DNS/HTTPS egress with automatic restoration of the managed firewall before running the updater. No secrets, private keys, local IP configurations, or backup archives should be published.

This patch is not a fresh installation image. Full authoritative local application source has not yet been synchronized, since only selected function excerpts and source hashes were supplied. The local updater is the reproducible delta against that baseline. Future changes should build from the verified local source and keep GitHub main synchronized. The physical VM update and real Eaton SNMP communication remain unverified until tested locally.

Future UI reference: compact UPS status cards with charge bars, runtime, source and last-query time, plus a UPS-to-host relationship diagram. Visual redesign is deferred.

## v0.3.4 — legacy SNMPv3 compatibility

A local Eaton 5PX 1500 diagnostic succeeded with MD5 authentication and DES privacy, while SHA/AES, SHA-256/AES, SHA/DES and MD5/AES timed out. The local migration `pveups-local-update-v0.3.4.sh` targets v0.3.3-local-lab-web. It adds explicit per-UPS authentication (SHA, SHA-256, MD5) and encryption (AES-128, DES) settings to the editor, pre-save probe, monitoring and cluster validation. Existing profiles without a privacy field retain AES. No profile is automatically downgraded. MD5 and DES are legacy algorithms; use them only if required, on an isolated trusted management network. Prefer a card/firmware supporting modern algorithms.

Run the checksum-verified updater from the normal VM administrator account, then edit the existing UPS, select MD5 and DES, leave stored credentials blank to retain them, test the connection, save and start UPS-only monitoring. Read-only SNMPv3 Auth Priv remains in use; live shutdown remains disabled. The updater checks exact source anchors and runs the actual installed self-tests before writing, detects concurrent source changes, and creates a local rollback backup. It does not replace the local management or SSH settings. The full local source remains unsynchronized; CI uses the common source plus v0.3.3 migration anchors, and deployment and complete UPS MIB readings must still be verified on the appliance.

## v0.3.5 — dedicated browser connection test

On the physical Eaton, all 17 individual OIDs and the combined required UPS query passed with MD5/DES. The installed v0.3.4 core probe and the real Unix-socket broker probe also passed without modifying configuration. The remaining browser failure was not reproduced remotely. The v0.3.5 local migration isolates connection tests from dashboard rendering: authenticated `/probe` requests are forced into the existing read-only UPS probe, respond with plain text, retain exact Origin and CSRF enforcement, and retry only explicit pre-dispatch broker-busy responses. The browser pauses new telemetry refreshes during a probe and awaits an outstanding refresh. Normal Save UPS remains separate. No SNMP algorithm, firewall policy or credentials are changed. The patch checks local source anchors, runs the installed regression tests and retains a rollback backup; physical browser verification remains required.
