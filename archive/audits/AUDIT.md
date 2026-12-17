# v1.0.0 engineering and security review

Baseline [9dc74c5](https://github.com/Ghost47Killer/localpve-ups/commit/9dc74c5b47ade921c911c339725aa761c56834cb) included archived installers, two historical web sources, 19 incremental migrations, a reconstructed fresh installer and a channel pinned independently of main. The production payload at [0b90eb0](https://github.com/Ghost47Killer/localpve-ups/commit/0b90eb0243866dbc9c7563addd4c3a35cbde6f06) replaces the runtime build chain. This review covers the public repository. Neither the private appliance filesystem nor physical infrastructure was available for inspection.

## Findings and disposition

Severity describes impact before correction. Several findings were risks created by transitioning to real shutdown, rather than demonstrated failures of the former receiver.

| Severity | Finding | Disposition |
| --- | --- | --- |
| Critical | The previous receiver never powered off. Reusing its shutdown request would make old diagnostic and retry paths destructive. | A distinct forced-command verb calls one exact noninteractive sudo operation. The v1 receiver rejects both former shutdown verbs. Explicit console authorization is required at enrollment. |
| Critical | Old connection diagnostics transmitted power, reboot and quorum-related strings while testing restrictions. | Verification uses only safe check, capability, an unknown harmless command and empty shell request. No live or administrative probes. Legacy status blocks dispatch. |
| Critical | Incident state was written after dispatch. Restart or retry after lost acknowledgment could repeat destructive operations. | Persist intent before I/O, fsync file and directory, serialize the monitor, send once per target, rearm after two all-utility polls. A crash can leave undelivered nodes. Operators must reconcile uncertain results. |
| High | A browser retry, stale page or legacy arming marker could be mistaken for current authorization. | New actions require current credentials, confirmation and revision. Manual submission consumes the revision. Arming rechecks all receivers. The monitor requires an explicit protection flag and authorization value. Legacy modes and markers cannot arm it. |
| High | Saving configuration disabled monitoring. An operator could assume protection or polling had resumed. | Persist preference independently. Reconcile systemd after changes, preserve UPS polling for node edits, disarm on policy/inventory changes, show readiness and monitoring separately. |
| High | Fixed SNMP port, broad endpoint egress, unrestricted temporary DNS and forced legacy algorithms in a diagnostic. | Per-address and port rules scoped to monitor UID, timed probe pairs, resolver and user limits, updater cleanup timer, saved SNMP profiles only. The current browser must remain in the allowlist. |
| High | Invalid, old or unavailable data could be mistaken for current readings. | Validate readings, consume controller timestamps, expire stale values and hide readings during refresh failures. Separate telemetry generations across monitor reconfiguration. |
| High | Reconstructing the application from historical patches was fragile across installation lineages. The old updater rejected production versions. | Install canonical files. Upgrade known 0.5.4 data layouts under locks with backups, nftables preflight, service checks and rollback. The launcher accepts ordered major releases and rejects unknown or descending paths. |
| High | Removing the wrong enrollment or trusting mutable host identity would expose real power control. | Per-node Ed25519 keys, strict host pins, exact source and target, root-managed forced login shell and narrowly checked sudo policy. Offline cleanup verifies managed artifacts independently of the controller. |
| High | Removing a record previously retained credentials and required prior remote cleanup. A running monitor could retain stale targets. | Journal removal, block dispatch, wait for active sends, remove both key files and the pin, rebuild the firewall and require a fresh fingerprint after replacement. |
| Medium | Duplicate request headers, unbounded interpretation of malformed CSRF values and management lock placement warranted hardening. | Reject duplicate Host, Origin and length headers and transfer encodings. Compare CSRF as bytes. Use a root-directory broker lock and constrain status fields. |
| Medium | The Testing panel mixed simulations and SSH delivery, and exposed raw protocol output. | Separate connection checks, isolated virtual cases and an explicit actual-shutdown form. Technical details expand on demand. Test reports and real incidents remain separate. |
| Medium | Host placement was required for unrelated operations. | Optional host-last ordering. Other targets receive concurrent requests. Standalone operation needs no cluster changes. |

## Reviewed controls and remaining exposure

- Checked the HTTPS handler, session/token generation, password storage, login throttling, cookie flags, CSRF, content types, CSP, HTML escaping, text-only DOM updates, request limits, concurrency and timeout handling. Browser tests use a synthetic broker. Independent security review remains open.
- Reviewed fixed broker actions, Unix peer checks, subprocess arguments, generated enrollment and rollback payloads, UID separation, root-owned configuration directories, atomic file replacement, narrow sudo and private backup permissions. Backup and snapshot encryption remain administrator responsibilities. Privileged users and deployment paths are trusted. Do not permit ordinary accounts to modify system code or parent directories.
- Checked the tracked tree for common private key blocks and GitHub/cloud access token patterns. No matches were found. Removed a site-specific address and a forced weak profile from the active diagnostic. A pattern scan cannot prove that all historical data is safe. Review repository history privately before any wider distribution.
- The updater depends on GitHub, protected main and trusted release approval. Hashes detect file differences. Independent signatures, automatic certificate rotation and cross-file crash recovery remain open. An unclean interruption requires console recovery. Verify any custom local network or service changes before migration.
- The controller cannot independently prove power loss. Infrastructure survival, routing, real SSH policy, SNMP card behavior, guest termination, service startup, update rollback and recovery require the [physical gates](../../docs/VALIDATION.md). A compromised monitor account or a forged weak SNMP response can have serious availability consequences.

## Regression evidence

[GitHub workflow for the application commit](https://github.com/Ghost47Killer/localpve-ups/actions/runs/49184706305). The push run passed. The workflow uses checkout v6.1.0 pinned by commit with Node 24. It validates the generated firewall in an isolated network namespace. No physical shutdown is part of CI.

| Scope | Local result |
| --- | --- |
| Core self-tests, including generated receiver with inert sudo and logger | 29 passed |
| Web self-tests, including real loopback TLS and broker protocol isolation | 10 passed |
| Release tests for authorization, monitoring, saved profiles, persistence, migration and rollback | 23 passed |
| Controller removal and offline host recovery, including interrupted and overlapping operations | 12 passed |
| Historical test executions across successive builds | 677 passed, including repeated tests |
| Virtual scenarios | 14 checked within the release tests |
| Authenticated browser suites | 5 passed across 0.5.1 through 1.0.0 |
| Manifest | 43 files verified |
| Remote installer | Download matched local bytes and pinned payload self-tests passed. The source archive passed all 43 manifest entries. The installer gate accepted a matching success and rejected seven mismatched workflow fixtures |

## Additional local integration checks

- The Debian 13 Net-SNMP client polled a temporary read-only loopback agent on a nonstandard UDP port. A synthetic UPS-MIB returned battery status, seconds, 55 minutes runtime, 100% charge, utility source, 119 V input/output and 11% load. All five profiles passed, covering v2c, v3 noAuthNoPriv, SHA authNoPriv, SHA-256/AES authPriv and MD5/DES authPriv. The temporary harness substituted the local binary path, library path and loopback address.
- The installed OpenSSH client connected to a loopback test server on an ephemeral port. A mismatched server key prevented execution. The correct pin enabled the two harmless checks and verified command and shell rejection. The live protocol invoked the receiver once with sudo replaced by an inert argument recorder. This cannot verify the physical OpenSSH server, systemd, PAM or sudoers.
- A separate launcher harness used local GitHub fixtures and inert system commands to check the 0.5.4 → 1.0.0 path. It accepted the verified fixture, rejected a missing checksum, wrong commit, failed CI, downgrade and unordered migration list, and invoked egress cleanup on all six paths.
- Browser navigation at 390 and 1360 pixels covered Dashboard, UPS, Proxmox nodes, Shutdown policy, Testing, Events and Settings. The regression checks that content clears the sticky header and the viewport has no horizontal page overflow.

The root launcher refusal and kernel nftables checks require a privileged runner. The local workspace lacked sudo. GitHub ran both checks successfully. Migration tests exercise two synthetic source variants and temporary files with system operations substituted. They do not establish compatibility with undocumented local modifications. The receiver uses inert executables in tests. No host was contacted or powered off.
