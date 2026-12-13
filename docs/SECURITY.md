# Security and operational boundaries

## Threat model

PVEUPS is a shutdown controller, not an administrative jump host. If its private keys are compromised, their intended maximum privileged effect is poweroff of the authorized nodes. This is still a serious denial-of-service risk. This lab software is not independently audited; restrictions cannot be treated as a proof against every SSH/PAM/local privilege escalation.

## Proxmox modifications (v0.2.3)

| Local addition | Purpose |
|---|---|
| pveups user and dedicated primary group | Locked password, custom restricted login shell, no supplementary groups |
| /var/lib/pveups-host/ | Root-owned home, .managed marker and .ssh/authorized_keys |
| /usr/local/libexec/pveups-receiver | Root-owned fixed command handler |
| /etc/sudoers.d/pveups | Exact /usr/bin/systemctl poweroff authorization |

The public key is bound to a source IPv4 with from=, restrict and a forced command. The receiver is also the account's login shell; it checks exact argument shape and SSH_ORIGINAL_COMMAND. It never evaluates arbitrary input. No sshd configuration file or reload is added. The full application is never installed on the host; a node-specific script generated on the VM contains only the public key, target/source addresses, and enrollment and removal code. Existing global SSH settings are checked, and incompatible policy stops installation. Validate real PAM/SSH behavior, including alternate auth and forwarding denial. The normal shutdown and check commands use sudo authorization listing only. The exact sudo rule allows real poweroff if invoked through a permitted local path, so the receiver and credential boundaries matter.

## Critical lab limitation

Both host and VM arming commands explicitly refuse activation in v0.2.3. The VM dispatch function also rejects live requests; a stale marker cannot enable live dispatch. The generated login shell accepts only check and shutdown and rejects shutdown-live even when an old arming marker exists. No executable poweroff command exists in that receiver. The exact sudo rule still authorizes a real poweroff if invoked via another permitted local path, so actual SSH/PAM and local account boundary tests are mandatory. Older installers may support real shutdown; remove old enrollments with the corresponding version before using this lab release. Production live execution needs separate review and validation.

## VM hardening

Dedicated unprivileged pveups-monitor service, restricted systemd sandbox and no capabilities, root-owned code/configuration, unique Ed25519 private key per node, pinned host keys, read-only SNMP, dedicated default-deny nftables table required for monitoring. The service can read its keys and SNMP credentials by necessity; isolate the VM externally and restrict admin access. IPv4 only for configured endpoints. DHCP is permitted; ensure stable source addresses. VM initialization and firewall activation apply and check dedicated IPv4/IPv6 forwarding sysctls. No API keys, shared root passwords, arbitrary command execution, reboot authorization or quorum override.

Keep UPS management cards on restricted networks. Prefer v3 authPriv, no SNMP write rights, unique credentials. No fallback to SNMP v1. Restrict physical and hypervisor management access. Do not copy secrets or operational inventory into GitHub.

## Availability boundaries

The host running PVEUPS is dispatched last so it cannot interrupt initial remote fan-out. A slow/unreachable node may fail to acknowledge; ACK means the command was acknowledged, not verified physical power state. A poweroff can interrupt SSH before its reply. No ICMP-based quorum override. Non-HA clusters may lose quorum during shutdown; shared storage and guest ordering still need physical validation. No automatic power-on, reboot, firmware changes or UPS output-control commands. Recovery needs a separate documented procedure.

Use independent monitoring/alerting, backed-up configuration, controlled OS updates and console access. Revocation is removal using the saved node-specific enrollment script with --remove, or removal of the dedicated key under administrative control. Before deleting or rebuilding a monitoring VM, revoke its keys on all nodes.

## Administrator privilege separation

Start the VM installer from a normal sudo-capable account. The launcher authenticates with sudo and elevates the privileged Python maintenance operation; the monitor itself remains unprivileged. Python isolated mode avoids user-site imports. The invoking identity is resolved from sudo UID and username via the account database, not HOME. Enrollment output is written by a subprocess running as the administrator, not root, into a private directory, and different existing files or symlinks are refused. Private keys and SNMP secrets remain in protected system paths. The generated host script accepts root console or an already authorized sudo administrator; no new rights are granted to that administrator. This is not a limited-sudo installer: the installing administrator must already be trusted to administer the system. Physical sudo/PAM and filesystem ownership checks remain mandatory.
