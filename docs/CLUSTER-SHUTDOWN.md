# UPS Control — coordinated cluster development guide

**Development candidate only. Do not deploy from this branch on production systems.** The approved update channel is unchanged.

## Controller placement

Use one active controller on a dedicated Debian 13 physical computer or a VM outside every coordinated protected cluster. Keep the controller, UPS management cards and management switches powered for the full shutdown interval. A VM inside a protected cluster can use native/independent mode and its hosting node must be marked local, so the host receives poweroff last. Two active replicated controllers are not supported; failover needs separate fencing and state replication. An external Corosync QDevice/QNetd may be evaluated separately for even-sized clusters; UPS Control does not configure a witness, change votes, HA or Corosync. The controller firewall does not automatically allow QNetd.

## Configuration

1. In Protection → Nodes, create the cluster group. New groups default to Coordinated; Independent is available for native per-host policies.
2. Add or edit each Proxmox node and choose its cluster membership. A standalone node has no group.
3. Choose Global thresholds, Node thresholds or Monitor only. Choose All UPS devices (ANY) or Selected UPS devices only, then select the attached UPS units by name and address. Selected mode requires at least one UPS; reassign attached nodes before removing a UPS. Custom battery charge and runtime are independent; global poll/confirmation/loss timeout are inherited. Existing records without overrides retain ANY UPS, 5-second poll, 30% charge, 10-minute runtime, 3 consecutive samples and immediate reported low/depleted battery on battery power. Actual configured values are preserved.
4. For coordinated mode, confirm the active controller runs outside the protected cluster and all members are enrolled without HA. Mark storage dependency hosts "Guest shutdown last" only after mapping all dependencies; configure guest shutdown order within Proxmox separately. Inter-host storage dependency ordering is coarse (ordinary hosts, then late hosts), not an arbitrary guest dependency graph.
5. Choose the deadline and runtime reserve. Default deadline 180 seconds, reserve 60 seconds; runtime may shorten the deadline. Default **Hold** does not power off hosts if guests are not verified stopped. This may leave them running until batteries fail. Explicit **Native graceful poweroff** at deadline instead invokes normal systemctl poweroff, and Proxmox may force unresponsive guests as part of its native shutdown. No systemctl --force or quorum override is sent.
6. Existing v1 receiver supports native shutdown; coordinated mode needs the extended receiver. Disarm protection and use the offline Host cleanup script then the new generated enrollment on each host; pin and verify on trusted console. Do not remove a host from inventory simply to upgrade its receiver. A successful upgrade preserves controller configuration and clears receiver verification.
7. Use Verify cluster (read-only). It checks the authenticated Proxmox cluster status and HA inventory; all real members must be online, present and identified exactly once. No guest or host poweroff request is sent.
8. Review and explicitly authorize automatic protection. Any enabled member reaching its assigned threshold initiates the entire coordinated cluster, even monitor-only members. Independent and standalone monitor-only nodes are not automatic targets.

## Operation

Coordinated shutdown submits a fixed non-forced pvenode stopall operation to ordinary nodes in parallel, independently verifies QEMU and LXC status, then performs the same on late dependency hosts. After all guests are verified stopped, physical poweroff requests are sent in parallel. An initial quorum/membership/HA/capability failure holds coordinated dispatch. A manual Native Emergency selection in Testing bypasses that barrier with explicit confirmation and attempts each enrolled, pinned, previously verified receiver independently; unreachable/unverified nodes are reported, and loss of quorum can still impair guest shutdown. Individual manual host shutdown is also available. Acknowledgment is not proof that hardware is off; confirm with BMC.

Automatic dispatch records durable intent before any network command, prevents overlapping target operations, keeps polling other UPS units, and never automatically retries an ambiguous guest/host operation. When the active VM host is marked local, the controller lease prevents its shutdown during other operations. The controller cannot prevent all manual actions performed outside UPS Control or guarantee that a guest does not restart after the status barrier; use a maintenance window. The configured deadline is best-effort, bounded SSH calls and physical shutdown require additional time. Verify storage and network power independently.

See [VALIDATION.md](VALIDATION.md) for acceptance tests. No hardware has been shut down by the development regression tests.
