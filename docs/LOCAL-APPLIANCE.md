# Local appliance development — v0.3.3

The installed local v0.3.2-local-lab-web appliance diverged from the public v0.3.1 installer. Do not downgrade or overwrite its source with the public installer. The repository now includes the exact source-pinned local migration, pveups-local-update-v0.3.3.sh.

The updater verifies both installed source hashes and the local marker, checks Bash/Python and application regressions, validates the actual nftables configuration, saves private root-only rollback files on the appliance, stops monitoring, applies the targeted patch and restarts web management. Existing management subnets, SSH toggle, UPS and node settings, credentials, and TLS files are preserved. Monitoring remains stopped until explicitly enabled. No live poweroff is supported.

Run from the normal sudo-enabled Debian administrator account on the VM console after taking a snapshot. Verify SHA256SUMS at the same pinned commit before running. If the source hash differs, stop and reconcile the exact local source rather than editing the marker or bypassing the checks.

The appliance firewall blocks ordinary Internet access. Use a trusted offline transfer, or temporary DNS/HTTPS egress with automatic restoration of the managed firewall before running the updater. No secrets, private keys, local IP configurations, or backup archives should be published.

This patch is not a fresh installation image. Full authoritative local application source has not yet been synchronized, since only selected function excerpts and source hashes were supplied. The local updater is the reproducible delta against that baseline. Future changes should build from the verified local source and keep GitHub main synchronized. The physical VM update and real Eaton SNMP communication remain unverified until tested locally.

Future UI reference: compact UPS status cards with charge bars, runtime, source and last-query time, plus a UPS-to-host relationship diagram. Visual redesign is deferred.
