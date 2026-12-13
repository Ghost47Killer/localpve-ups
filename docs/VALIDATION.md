# Production acceptance checklist

**Status: not production approved.** Three independent non-HA Proxmox clusters are the target; one isolated VM per cluster. Eaton 5PX is first lab hardware; APC and CyberPower support is not yet physically confirmed.

## Gate 1 — Standalone lab (no live poweroff)

- [ ] Record PVE/Debian version and UPS card model/firmware (keep sensitive details private).
- [ ] Run bash syntax check and 25 embedded tests (and rerun the 23 baseline tests) and generated host script syntax.
- [ ] Verify normal administrator launch, sudo denial, root launch refusal, custom home, private enrollment ownership/mode, repeat enrollment, and no private-key export.
- [ ] Verify the monitor does not run if firewall startup fails; stop firewall and confirm monitor stops; check forwarding sysctls after reboot.
- [ ] Verify read-only SNMP v3 on Eaton 5PX; confirm battery, runtime, charge and power source against card UI.
- [ ] Test actual sshd/PAM compatibility; check account, key ownership, source address and effective sudo.
- [ ] Verify shutdown ACK independently in host journal, with no poweroff.
- [ ] Verify denied shutdown-live (even with a stale arming marker), reboot, shell, arbitrary commands, force flags, quorum changes, SFTP/SCP, PTY, all forwarding, wrong key, wrong source IP and changed host key.
- [ ] Verify VM firewall rule syntax, persistence across reboot, no inbound listener, blocked forwarding and unrelated egress; verify allowed traffic and external ACLs.
- [ ] Simulate low charge/runtime; verify dry-run dispatch, return-to-utility reset, invalid reads, brief outages and communication-loss behavior.
- [ ] Test service crash/restart, incident persistence, restart during outage and blocked SSH endpoint; document unconfirmed requests.
- [ ] Verify safe removal, reinstallation, revoked-key denial and no changes to existing PVE SSH config, network, cluster config or services.

## Gate 2 — Controlled live lab (separate approved procedure needed)

- [ ] Review remaining arming limitations; implement and independently test explicit live controls before any activation.
- [ ] Back up workloads; schedule maintenance and ensure console/out-of-band access.
- [ ] Measure shutdown time of every guest, shared storage dependency and physical host. Validate QEMU guest agent/ACPI behavior; note forced-stop timeouts.
- [ ] Validate runtime threshold is larger than worst-case guest shutdown plus dispatch, polling and safety margin.
- [ ] Verify local poweroff queue and actual physical power state (not just ping).
- [ ] Test utility restoration mid-incident and complete recovery; confirm BIOS/UPS restoration behavior independently.

## Gate 3 — Cluster lab

- [ ] Verify concurrent dispatch to remote nodes and hosting node last, including worst-case retry timing.
- [ ] Test quorum loss during native guest shutdown without pvecm expected changes.
- [ ] Validate storage and service dependency order; no HA assumption must remain true.
- [ ] Verify monitoring VM placement and behavior when its host fails; consider independent hardware if loss of the VM is unacceptable.
- [ ] Test distributed UPS power model and ANY policy; assess redundant PSUs explicitly.
- [ ] Verify real APC/CyberPower card MIBs, auth choices and abnormal values; add vendor profiles if required.
- [ ] Test network infrastructure survival on battery, total power failure and recovery.

## Gate 4 — Production change control

- [ ] Complete independent code and security review, including sudo, SSH/PAM, malformed data, config ownership, failure modes and secret handling.
- [ ] Resolve live arming/boot behavior, dispatch retry and failure alerting limitations; prove recovery after outages.
- [ ] Establish separate credentials and firewall allowlists for each cluster, node and UPS.
- [ ] Approve measured thresholds, maintenance windows, fallback plans, monitoring and accountable operators.
- [ ] Pilot dry-run per cluster, compare logs and sign off before enabling any live functionality.
- [ ] Document rollback, key rotation, upgrades, out-of-band power checks and recovery. No unattended quorum override.
