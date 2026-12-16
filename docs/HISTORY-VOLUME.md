# ST-02: Optional dedicated UPS history filesystem

Development candidate; existing installations keep their history database unless an administrator explicitly selects a dedicated volume. No automatic repartitioning.

## Layout and configuration

- Shared default: /var/lib/pveups/history.sqlite3.
- Dedicated mode: mount a separate local filesystem at /var/lib/pveups/history-volume. Mounted root must be owned by pveups-monitor, mode 0700, and have a different device identity from the state filesystem. Configure a persistent filesystem UUID mount with a nonblocking boot policy so optional storage failure does not block the controller. Keep the underlying unmounted directory root-owned and non-writable to the monitor. No network storage or forced/lazy unmount.
- While services are stopped, create root-owned .pveups-history-volume.id on the mounted volume and /etc/pveups/history-volume.id with identical independently generated 32 lowercase hexadecimal characters plus newline. Mode 0640 (monitor-readable group) or 0644. No links. Create the selection last. Identity is an operational check, not cryptographic attestation.
- Writer, web history and console raw export use the same resolver. Missing/unmounted/mismatched selected volume refuses history; no intentional fallback to the state disk. Writer revalidates each batch. Existing SQLite connections pin open files; stop services before any unmount or root reconfiguration. Privileged forced/lazy unmount and concurrent configuration changes are outside the supported operating contract.
- Retain 6M rows, 1 GiB page limit, 256 MiB/512-inode headroom and current sampling. Separate guest filesystems may share a physical thin pool.

## Offline migration and rollback

During an approved utility maintenance window, disable protection, stop monitor and web/manual workers, confirm no pending operations, and take a verified backup including SQLite WAL state. Use SQLite backup API from the quiescent source to create a consistent destination; verify integrity, owner and historical coverage before selecting the volume. Preserve source and backup. Start services, test history and verify readiness, then explicitly rearm. To roll back, stop services again, preserve dedicated data, explicitly remove selection and validate the unchanged shared database before rearming. Never automatically combine diverged databases. No automatic deletion, formatting or migration.

## Acceptance

20 UPS / 10 nodes / 14 days minimum; 32-node maximum-inventory stress tests retained. Five-second default poll and one-minute history plus detected transitions unchanged. Synthetic tests cover missing volume, same-filesystem directory, wrong identity and optional sample drop. Real persistent mounts, systemd namespaces, reboot/missing disk, disk/inode exhaustion, migration, removal, restore and signed-update rollback still require isolated installed acceptance. No production change.
