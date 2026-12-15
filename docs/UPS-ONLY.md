# Monitoring and protection

## Monitoring

From Dashboard choose **+ Add UPS**. Enter the device name, IPv4, optional brand and location, SNMP version and UDP port (default 161). The controller polls up to 20 UPS devices. Use read-only access. Standard RFC 1628 is the default. See [UPS profiles](UPS-RUNTIME-COMPATIBILITY.md) for explicit APC and CyberPower candidates. Optional voltage and load OIDs may be unavailable.

| Profile | Required fields | Security |
| --- | --- | --- |
| v3 authPriv (default) | Security name, authentication algorithm and passphrase, privacy algorithm and passphrase | Authentication and encryption |
| v3 authNoPriv | Security name, authentication algorithm and passphrase | No encryption |
| v3 noAuthNoPriv | Security name | No authentication or encryption |
| v2c | Read-only community | Plaintext |

Prefer SHA-256 and AES when supported. SHA, MD5 and DES remain available for compatible cards. MD5 and DES are legacy choices. A party able to manipulate unprotected telemetry could induce a real outage. Isolate weak profiles. No downgrade occurs on failure.

**Test connection** performs a read-only probe without saving. **Save UPS** enables polling by default. For edits, blank secrets retain matching stored values at the same IP and version. A new IP creates a separate endpoint. Switching to a lower security level drops unused secrets. Re-enter them if switching back.

The dashboard refreshes every five seconds. The monitor samples battery status, time on battery, charge, runtime and output source. Optional metrics use a separate 30-second cycle. A missing read is shown offline. Readings expire after the longer of 25 seconds or three configured polling intervals plus ten seconds. Optional metrics expire after 90 seconds and are hidden whenever the main reading is invalid or stale. Check Events for monitoring errors.

**Stop monitoring** saves a disabled preference; if protected, disable protection with the administrator password first. Start it explicitly from Dashboard to resume. Removing the last UPS stops the service without changing your preference. Saving UPS, node, assignment, cluster or shutdown policy changes resets automatic protection to off and reloads the configuration. Review and enable protection again. Management allowlist and SSH settings do not require a monitoring restart.

## Automatic shutdown

Enroll up to 32 nodes from Dashboard → **+ Add Proxmox**. Check the return route and run each connecting script only on the displayed target. Verify the HOST public key and SHA256 fingerprint on a trusted console. See [enrollment recovery](INSTALL.md#remove-and-re-enroll-a-node). The optional VM host checkbox orders one request last. All other requests run concurrently. No cluster membership or external hosting declaration is required.

In **Protection → Shutdown policy**, review the settings before enabling. Each node can use global or custom thresholds, and can attach one or more saved UPS devices by name and address. Check All registered UPS devices only when every configured UPS should be a trigger; this includes future UPS units. Otherwise clear that checkbox and select at least one attached UPS by name, brand and address. The Proxmox table supports editing all cluster and UPS assignments together, with revision validation and protection reset. Any attached UPS meeting the threshold triggers the node in independent mode, or its whole cluster in coordinated mode. Reassign attached nodes before deleting a UPS. Do not combine unrelated failure domains unless that is intended. Review the inventory, keep monitoring enabled, and check the authorization box. No password re-entry or typed phrase is required to enable automatic protection. Disabling protection requires the current administrator password. To stop monitoring while protected, first disable automatic protection. Each receiver is reverified before activation. Monitoring alone never triggers the automatic sender.

| Event | Decision |
| --- | --- |
| Source reports battery power and charge **or** runtime reaches or falls below threshold | Trip on the configured consecutive sample count |
| Battery source and low/depleted alarm | Trip immediately, independent of the sample count |
| Lost communication after two consecutive battery samples | Trip at the configured timeout from the last battery sample if enabled. Default 0 disables this trigger |
| Missing or invalid main reading | Break the critical sample sequence. Failed polls count as communication loss |
| Nonbattery source | Clear that UPS's outage counters |
| Two successive all-utility polls | Clear the active incident latch. Recent incident history remains |

Polling defaults to five seconds, charge to 30%, runtime to ten minutes and confirmation to three readings. Measure guest, storage and host shutdown time with a safety margin. Polling delays and failed connections consume battery time. The administrator controls topology, power redundancy, guest shutdown, cluster behavior and network availability. PVEUPS changes neither quorum nor HA. If the controller stops before dispatch completes, remaining requests may never arrive.

**Disable protection** leaves polling enabled. Manual poweroff remains available separately in [Testing](VALIDATION.md#actual-shutdown-on-the-disposable-r620).
