# PVEUPS web-first security boundaries

## Deployment and threat model

Dedicated Debian VM per independent non-HA cluster, with external network ACLs and separate management/UPS networks. The web surface is new and not independently audited. A compromised web account could exercise the broker's allowed operations, alter configured endpoints or send dry-run requests; a compromised monitor can read its keys and UPS credentials. In a future live release authorized shutdown would be a denial-of-service capability. Do not expose management directly to the Internet or UPS VLAN.

## VM components

| Component | Identity and privileges |
|---|---|
| Administrator installer | Existing sudo-capable Debian account; elevated system installation only |
| Monitoring engine | pveups-monitor, unprivileged, no capabilities, systemd sandbox |
| HTTPS service | pveups-web, separate unprivileged account, no sudo rule; read access to its own settings, password hash and TLS key |
| Local broker | Root systemd socket-activated fixed-action helper; Unix socket mode 0660, verifies peer UID; no shell/command API |
| Firewall | Root systemd service; separate inet pveups_guard table; forwarding disabled |

The broker serializes operations and validates IPv4 endpoints, limits, thresholds, credentials and host keys. It runs SNMP and SSH diagnostics as the monitor user, not root. Web requests cannot pass arbitrary shell commands, file paths, program names, or nft commands. This is a restricted interface to privileged code, not a formal privilege-escalation proof. The broker still requires independent audit. Changes stop and disable the monitor, then apply an atomic nftables ruleset update and write root-owned configuration. A crash across config and firewall writes is not a fully transactional database; monitor remains stopped, and console recovery is required for inconsistent state.

HTTPS uses a generated self-signed certificate bound to the selected management IPv4. Firewall permits TCP 8443 from the configured client range on that management interface only; web service independently checks client IPv4. Exact Host and POST Origin required; authenticated actions require random session and CSRF tokens. Secure, HttpOnly, SameSite=Strict cookies; sessions expire after 30 minutes and are invalidated on restart/password change. PBKDF2-HMAC-SHA256 with random salt and 600,000 iterations, bounded login attempts, request sizes and concurrent connections. No browser password reset without current password; console reset requires existing sudo. No default shared password. Certificate trust, password lifecycle, brute force behavior, malformed requests and real service isolation need physical testing.

No routine Internet access; no inbound SSH required. Firewall permits only configured UPS UDP 161 and node TCP 22, selected ICMP, DHCP, loopback and scoped management HTTPS. An authenticated web admin can change configured endpoints, so independent hypervisor/network ACLs are essential. The app does not modify DHCP, PVE firewall, Corosync or network interfaces. Existing unrelated nftables rules are not flushed by PVEUPS; other services that flush nftables may remove the guard. Verify persistence and reconcile existing firewall services.

## Proxmox additions

- Restricted pveups user and dedicated primary group, locked password and custom noninteractive login shell.
- Root-owned home and authorized key restricted to VM source IPv4, forced command and restrict.
- Root-owned restricted command receiver and exact sudo rule: `pveups ALL=(root) NOPASSWD: /usr/bin/systemctl poweroff`.

No host software packages, new service, SSH daemon configuration changes/reload, Proxmox API credentials, reboot/force permission or quorum override. Host key must be pinned from the trusted console. No automatic host-key acceptance. Receiver accepts only check and shutdown (dry-run acknowledgment), explicitly rejects shutdown-live. VM dispatch rejects all live mode and ignores legacy arming markers. The sudo rule itself still grants exact physical poweroff if a different local path becomes available; verify actual SSH/PAM and local-account behavior. No physical poweroff validation performed.

## Secrets and backups

Private node keys and SNMP credentials remain in protected root/monitor system paths. Web displays no stored SNMP credentials. Net-SNMP secrets are encoded as quoted configuration strings in a private temporary file; never command-line arguments. Printable ASCII only, no controls. Verify actual card support. Local backups contain secrets and are root-only, not encrypted. No browser download of private keys or raw credential backups. Enrollment files contain public keys and real IP addresses; retain privately for revocation. Never publish live configuration to this public repository.

## Operational limitations

No production approval, live arming, automatic power-on, real shutdown, vendor-specific MIB profiles, external notification service, browser-side software update or automated restore. Signed update and certificate lifecycle design, independent security review, physical firewall/SSH/SNMP tests, dependency shutdown ordering and measured runtime margins remain required.
