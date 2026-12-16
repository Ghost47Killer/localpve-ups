# UPS runtime compatibility — v1.0.3 development candidate

This matrix describes the implemented RFC 1628 UPS-MIB-shaped telemetry contract and synthetic regression coverage. It does not certify a vendor, model, firmware, SNMP card or physical runtime. Do not arm protection on an unverified installation.

## Required telemetry

The controller reads these integer scalar values from the standard UPS-MIB subtree `1.3.6.1.2.1.33.1`. No inferred value replaces a required invalid field.

| Field | Relative OID (scalar .0) | Accepted semantics |
| --- | --- | --- |
| Battery status | 2.1 | 2 normal, 3 low, 4 depleted. Other values invalid. |
| Seconds on battery | 2.2 | Nonnegative seconds; utility source with a nonzero battery duration is inconsistent. |
| Estimated minutes remaining | 2.3 | Integer 0–10080 minutes. Zero is a valid quantized estimate, not proof of zero physical power. |
| Estimated charge remaining | 2.4 | Integer 0–100 percent. |
| Output source | 4.1 | 3 utility, 5 battery; 2/4/6/7 accepted as other, 1 unknown rejected. |

The source scalar is `1.3.6.1.2.1.33.1.4.1.0`. Status and runtime refer to reported UPS values, not independent power instrumentation.

## Decision semantics

| Observation | Expected controller behavior |
| --- | --- |
| Valid utility (source 3, seconds 0) | No battery threshold dispatch; fresh continuous measured utility may establish recovery. |
| Utility with low/depleted status | Not a battery outage by itself. |
| Battery, normal status, positive runtime | Configured confirmed charge/runtime/max-duration thresholds apply; positive estimate anchors to monotonic sample start. |
| Battery, low/depleted status, positive runtime | Immediate per-feed threshold eligibility, still subject to configured dependency policy and hard deadlines. |
| Battery, zero-minute runtime | Fresh eligible independent native decision may use bounded best effort only inside its existing stage allocation. No prior positive deadline can be renewed. |
| Positive estimate changes to zero | Existing hard positive cutoff is retained. No automatic extra window. |
| Stale, missing, invalid or mixed-generation sample | Not fresh authority for zero-runtime emergency dispatch or utility recovery. Retain prior limits; configured communication-loss policy may apply after a confirmed outage. |
| Bypass, off, booster, reducer | Other source; not normal utility evidence or battery eligibility. |
| ANY feed policy | Conservative earliest affected battery estimate. |
| ALL feed policy | Valid surviving utility prevents a partial-outage battery deadline; among confirmed remaining battery paths use the longest remaining estimate for that target, then respect earliest limit across affected nodes. |
| Restart/reboot or clock discontinuity | Retain evidence; conservatively translate existing timing limits across reboot, expire when timing authority cannot be established. No new outage authority from reboot alone. |

Minute resolution can round, lag, or change abruptly. A positive reported minute is not a minimum duration guaranteed by the hardware. Use adequate reserve in configured thresholds. Coordinated guest barriers require independent verification; explicit Native fallback remains distinct from a guaranteed graceful cluster shutdown.

## Hardware evidence matrix

| Platform | Evidence presently available | Release status |
| --- | --- | --- |
| Generic standard UPS-MIB telemetry | Synthetic validation, deadline, policy and read-only transport fixtures | Code-level only |
| Eaton 5PX family | No model/firmware-specific physical acceptance recorded for this candidate | Unverified |
| APC / Schneider Electric | No model/firmware-specific physical acceptance recorded | Unverified |
| CyberPower, Vertiv, other SNMP UPS | No model/firmware-specific physical acceptance recorded | Unverified |
| Vendor-only MIB or missing required scalar | Not supported by current standard telemetry contract without a reviewed adapter | Not accepted |

The model list is a test inventory, not a product-support claim. Do not infer approval from the vendor name.

## Disposable equipment acceptance record

Use independently reviewed, isolated, authorized equipment, not a protected production load. Record model, firmware, network card firmware, SNMP version, polling interval, battery condition, load, time synchronization, exact commit and observed source/charge/runtime/status/seconds values. Verify utility, battery transition, positive countdown, minute quantization, low/depleted/zero, invalid/missing values, restoration and two independent feeds where applicable. Record actual observed timeline and discrepancies. Do not deliberately deplete production batteries or bypass a safety cutoff. Synthetic fixtures cannot establish real battery behavior, shutdown completion or a guaranteed reserve.

Keep any credentials and addresses out of public evidence. The independent auditor and deployment owner must approve supported hardware/firmware combinations and operational thresholds. See VALIDATION.md and NEXT-AUDIT-CHECKPOINT.md for release gates.

### Runtime quantization and coordinated configuration

A fresh zero-only feed estimate is distinguished from a real positive deadline. A later first positive observation replaces zero-only evidence, but cannot renew an allocated stage or a previously established positive limit. Legacy feed records without provenance remain conservative. Coordinated guest deadlines require 100–240 seconds (derived from worst-case phase windows plus scheduling allowance); the final native poweroff window is separate. An otherwise valid configuration may still be infeasible under a contracted battery budget; Hold and explicitly selected Native fallback remain distinct. Existing coordinated configurations below 100 seconds must be corrected before upgrading or enabling this candidate; pre-upgrade validation and installed migration acceptance remain outstanding.

## MS-05 candidate vendor profiles

Explicit APC PowerNet and CyberPower CPS-MIB read-only adapters are now selectable. Standard RFC1628 remains default; no fallback and no automatic profile change. Fixed vendor OIDs use raw TimeTicks (centiseconds), floor runtime to minutes, and map only online/on-battery plus normal/low battery. Reject sentinel, unknown, contradictory, battery-fault and battery-absent states; vendor status 4 must not be mistaken for RFC1628 depleted. APC capacity zero can mean unsupported. Vendor voltage scaling differs (APC whole VAC; CPS tenths VAC). Optional metrics cannot authorize shutdown. Sources: https://mibs.librenms.org/mib/apc/PowerNet-MIB/ and https://mibs.librenms.org/mib/cyberpower/CPS-MIB/ ; verify against actual card firmware and vendor documentation before use. From the trusted controller console with protection disarmed, `sudo -u pveups-monitor /usr/bin/python3 -I /usr/local/libexec/pveups.py discover-ups-drivers ADDRESS` probes only the existing configured UPS and returns readable profiles without modifying configuration. Do not treat successful reads as physical acceptance or automatic driver selection. Actual firmware/transition testing, unsupported source mappings, NUT transport and certification remain pending.

## NUT compatibility probe — MS-05 candidate

From a reviewed source checkout on an isolated trusted test network, use `python3 -I tools/probe-nut.py SERVER_IPV4 DEVICE --port 3493`. It sends exactly one read-only LIST VAR request, bounds connection and response size/time, checks device identity and rejects malformed, duplicate, missing or ambiguous telemetry. Reports charge, runtime seconds and floored minutes, utility/battery and low-battery flag. NUT does not universally expose time since transition; the probe reports elapsed as unknown, not a fabricated zero. No credentials or power commands are sent. The NUT TCP connection is plaintext and unauthenticated; do not use across untrusted networks or treat output as shutdown authority. No automatic firewall changes, installation, driver selection, recovery or dispatch integration yet. Next: reviewed endpoint model, authenticated transport or isolated network policy, bounded parallel polling, missing/stale data semantics and hardware acceptance. Protocol reference: https://networkupstools.org/docs/developer-guide.chunked/net-protocol.html

### NUT controller candidate contract

The offline adapter now accepts a closed explicit `driver: nut` candidate profile with literal private IPv4, `nut_device`, optional TCP `port` (default 3493) and an explicit `nut_isolated_network: true` acknowledgement. SNMP credentials and arbitrary fields are rejected. The acknowledgement does not prove network isolation. The candidate observation carries a NUT transport tag, exact reported runtime seconds, conservative floored minutes, normal/low battery and utility/battery state, with `seconds: null` for unknown device elapsed time. No inferred elapsed counter is passed as UPS telemetry. Offline tests exercise the existing decision kernel with the tagged validation adapter: observed monotonic outage duration, low-battery eligibility, communication loss and utility recovery, with the unchanged SNMP validator as the separate legacy path. This is not yet a configured runtime driver. Polling, firewall rules, persisted telemetry/web/export handling, compatibility with historical replay, configuration migration and actual hardware acceptance remain outstanding. One endpoint per IP is retained until the dependency identity model explicitly supports multiple NUT devices per server.

Candidate inventory polling now validates all 1–20 profiles before opening connections, polls in bounded parallel workers, returns missing readings on per-endpoint refusal and invalidates a late batch. Exact endpoint/port TCP firewall fragments are generated for the monitor UID only, with established return traffic; the helper does not apply rules. This is intentionally not enabled in the installed runtime until configuration, telemetry/API and protection admission are integrated together. Tests cover mixed success/failure, duplicate endpoints, stale batches and firewall injection refusal.

### Installed-runtime candidate: disarmed NUT monitoring

The assembled core now supports explicit NUT profiles in the existing monitoring poll, history sampling, diagnostics and exact monitor-UID TCP firewall rules, with no SNMP fallback. The legacy shutdown validator remains unchanged; NUT is deliberately excluded from automatic dispatch, automatic protection authorization and incident recovery. Any inventory containing NUT remains monitoring-only, including mixed inventories. History and the read-only HTTPS API preserve unknown elapsed duration; the current browser layout is retained with a NUT label and disabled NUT edit form. Dedicated enrollment/editing and TCP probe workflow, validated protection semantics, historical replay integration, notifications and installed hardware acceptance remain open. Do not hand-edit production configuration or arm this candidate. No live VM was modified.
