# Security and operational boundaries

## Threat model

PVEUPS is a shutdown controller, not an administrative jump host. If its private keys are compromised, their intended maximum privileged effect is poweroff of the authorized nodes. This is still a serious denial-of-service risk. This lab software is not independently audited; restrictions cannot be treated as a proof against every SSH/PAM/local privilege escalation.

## Proxmox modifications (v0.2.1)

| Local addition | Purpose |
|---|---|
| pveups user and dedicated primary group | Locked password, custom restricted login shell, no supplementary groups |
| /var/lib/pveups-host/ | Root-owned home, .managed marker and .ssh/authorized_keys |
| /usr/local/libexec/pveups-receiver | Root-owned fixed command handler |
| /etc/sudoers.d/pveups | Exact /usr/bin/systemctl poweroff authorization |
| /run/pveups-host-armed | Transient root-controlled marker ONLY if host-arm is explicitly used; leave absent in lab |

The public key is bound to a source IPv4 with from=, restrict and a forced command. The receiver is also the account's login shell; it checks exact argument shape and SSH_ORIGINAL_COMMAND. It never evaluates arbitrary input. No sshd configuration file or reload is added in v0.2.1. Existing global SSH settings are checked, and incompatible policy stops installation. Validate real PAM/SSH behavior, including alternate auth and forwarding denial. The normal shutdown and check commands use sudo authorization listing only. The exact sudo rule allows real poweroff if invoked through a permitted local path, so the receiver and credential boundaries matter.

## Critical lab limitation

VM-side vm-arm explicitly refuses activation in v0.2.1. However, host-arm is still implemented and a client with its key can request shutdown-live directly when the host is armed. Never arm the host during diagnostic tests. These locks are lab controls, not a guarantee that a compromised VM cannot request shutdown once the host has been armed. Before production, independently audit the whole authorization chain and design a validated arming/recovery policy. The older archived v0.2.0 supports live activation and modifies sshd policy; do not deploy it.

## VM hardening

Dedicated unprivileged pveups-monitor service, restricted systemd sandbox and no capabilities, root-owned code/configuration, unique Ed25519 private key per node, pinned host keys, read-only SNMP, optional dedicated default-deny nftables table. The service can read its keys and SNMP credentials by necessity; isolate the VM externally and restrict admin access. IPv4 only for configured endpoints. DHCP is permitted; ensure stable source addresses and disable IP forwarding. No API keys, shared root passwords, arbitrary command execution, reboot authorization or quorum override.

Keep UPS management cards on restricted networks. Prefer v3 authPriv, no SNMP write rights, unique credentials. No fallback to SNMP v1. Restrict physical and hypervisor management access. Do not copy secrets or operational inventory into GitHub.

## Availability boundaries

The host running PVEUPS is dispatched last so it cannot interrupt initial remote fan-out. A slow/unreachable node may fail to acknowledge; ACK means the command was acknowledged, not verified physical power state. A poweroff can interrupt SSH before its reply. No ICMP-based quorum override. Non-HA clusters may lose quorum during shutdown; shared storage and guest ordering still need physical validation. No automatic power-on, reboot, firmware changes or UPS output-control commands. Recovery needs a separate documented procedure.

Use independent monitoring/alerting, backed-up configuration, controlled OS updates and console access. Revocation is host-disarm then host-remove or removal of the dedicated key under administrative control. Before deleting or rebuilding a monitoring VM, revoke its keys on all nodes.
