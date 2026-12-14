# Security boundaries

Use a dedicated Debian 13 VM on trusted management and UPS networks. Restrict network access independently at the infrastructure layer. Keep working VM and host consoles. A compromised controller or monitor key can initiate real poweroff.

## Controller

- The web service runs as `pveups-web`, the monitor as `pveups-monitor`. Both have no capabilities, no new privileges and systemd filesystem restrictions. The root Unix socket broker verifies the web UID, serializes fixed operations, limits requests and uses argument arrays. SSH and SNMP run as the monitor. The broker and service accounts remain trusted components.
- HTTPS uses a generated self-signed RSA certificate, TLS 1.2 minimum and exact Host and POST Origin checks. Verify the fingerprint independently. Renew the certificate before its one-year expiry. There is no automatic renewal. Limit management to authorized clients.
- Passwords use salted PBKDF2-HMAC-SHA256 with 600,000 iterations. Random sessions last 30 minutes. Cookies are Secure, HttpOnly and SameSite Strict. Protected mutations require CSRF tokens. Logout removes the current session. Password changes clear sessions. Authentication attempts, concurrent HTTPS handlers, socket timeouts, body size and field counts are bounded. A compromised web process could capture credentials and invoke allowed broker actions.
- Manual poweroff requires the exact target IP, password, checkbox, pinned receiver and current configuration revision. The broker consumes the revision before sending. Automatic authorization requires the password, explicit confirmation and fresh checks of every receiver. A saved configuration revision prevents submission against changed inventory. Disabling protection cannot recall a request already sent.
- The monitor can read SNMP credentials and dedicated per-host private keys. Credentials stay out of browser status, command arguments and normal diagnostics. Net-SNMP uses a private temporary configuration. Root-only backup archives contain plaintext secrets. Protect snapshots and exported media, encrypt off-VM backups and test recovery. Revoke enrollments before retiring a controller. Controller removal deletes both active key files and the host pin.

## Proxmox

The host script installs a locked local account, root-managed home, one source-restricted Ed25519 authorized key, forced command, restricted login shell and one exact sudo permission for `/usr/bin/systemctl poweroff`. It checks effective SSH and sudo policy and can install sudo if missing. It does not change sshd, HA, quorum or guest settings.

The receiver accepts only `check`, `capabilities-v1` and `pveups-poweroff-v1` through the forced invocation. Older commands including `shutdown` and `shutdown-live` are rejected. Checks query sudo authorization only. The live branch journals the request, invokes systemctl once without force and acknowledges only after success. If SSH disconnects early the result remains uncertain. Every connection requires a pinned Ed25519 host key. A stolen private key used from an allowed source bypasses web controls. Disconnect the host and rotate affected credentials after exposure.

## Network and updates

The dedicated inet table defaults to drop in input, output and forwarding. It allows loopback, DHCP, established/related ICMP, management replies and client IPv4 ranges scoped to the selected interface and address. HTTPS uses TCP 8443. Management SSH defaults on for fresh installs. Endpoint egress is limited to the monitor UID, configured UPS address and UDP port, or configured node TCP 22. Temporary probe address/port entries expire after 90 seconds. The kernel selects egress by route. Enrollment uses the route's preferred source. Check asymmetric routing and policy routes in the VM. Do not allow another service to flush the guard.

Rules are syntax-checked and replaced in an nftables transaction. Service startup, config changes and reboot still require external isolation. A running service alone cannot prove all kernel rules remain unchanged. Monitor the table independently. The updater temporarily scopes direct DNS and GitHub downloads and restores managed access before installation. HTTPS, repository checksums and workflow success share trust in GitHub and repository maintainers. No independent signing key is deployed. Review changes before approving a channel commit.

## Removal and recovery

The authenticated controller broker serializes mutations, checks the enrollment identity and persists removal intent in `/etc/pveups/.removal`. A sender locks the private key inode, checks the current target, authorization and pending removal, then holds the lock through its single power request. The broker waits for a send already underway and reports it. A concurrent manual operation is serialized by the broker lock. Dispatch cannot recall a request already accepted by SSH. Check the physical power state independently.

Removal rolls forward after interruption on the next broker operation or firewall startup. The marker blocks new power requests while the nftables transaction, pin list, disarmed inventory and key deletion converge. A controller storage or firewall failure requires local repair. UPS polling stays active. History, audit logs, administrator downloads, snapshots and private backups remain. A restored backup may restore old secrets. Revoke host permissions separately, especially after suspected compromise.

The offline [cleanup tool](../tools/pveups-host-cleanup.sh) recognizes the v0.1 lab account, v0.2.0 dedicated SSH Match file and flat key, later restricted keys, historical receiver hashes, exact sudo rules, management markers and the old runtime arming file. It checks root ownership, parent directories, link safety and local account properties. It removes verified sudo rules and arming files first. It preserves unrecognized files, mixed key files and modified accounts for manual review. A conflict may leave access in place. Inspect the report and verify locally. SSH reload is limited to removal of the known legacy drop-in after successful SSH validation. Keep console access available.
