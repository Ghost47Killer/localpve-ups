# v0.3.1 — independent UPS monitoring

Existing v0.3.0 deployments can run the new, checksum-verified installer with the `update` argument from their normal sudo administrator account on the VM console. The update stops monitoring and web management, retains management ACLs, credentials, certificates, keys and endpoint configuration, switches the saved monitoring mode to UPS-only, and replaces the managed application and unit files. It attempts to restore previous files if installation fails. Take a VM snapshot first; rollback is not crash-transactional. The existing PVEUPS firewall must be active. Download through an approved temporary egress rule or transfer a verified installer via a trusted offline channel; normal operation does not require the Internet. Do not permanently disable the guard or enable inbound SSH for updates.

A fresh VM uses the same installer with the `install` argument. Select the management interface and allowed *browser source* network. No terminal UPS credential questions.

## Browser

1. Add UPS, enter SNMP settings and click Test connection before saving. A bounded, temporary nftables endpoint set permits SNMP only from the monitor account; its element expires after 90 seconds. The test does not save the form.
2. Save UPS, then click Test UPS connections or Start UPS monitoring. No nodes are required. UPS-only mode does not evaluate incidents or send SSH shutdown requests, including when nodes already exist.
3. The live dashboard refreshes every five seconds. Standard battery readings follow configured polling; optional input/output voltage and load are sampled independently every 30 seconds and may be unavailable on some cards.
4. Proxmox enrollment, cluster testing and explicit cluster dry-run protection remain separate. Live poweroff is disabled. Configuration edits stop monitoring.
5. Stop monitoring disarms the saved mode back to UPS-only.

## Validation

CI checksums, embedded source equivalence, bash syntax, 30 core and 12 web tests passed in run 49132284753. Includes no-dispatch UPS-only mode, pre-save probe cleanup, and independent UPS start. Physical nftables timed-set behavior, SNMP card compatibility, actual Debian service updates, browser rendering and telemetry remain lab validation requirements. The future visual redesign is deferred while functional testing continues.

