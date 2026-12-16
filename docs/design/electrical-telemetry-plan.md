# Electrical telemetry and power history — deferred design

**Status: parked draft; do not merge or deploy until explicitly approved.** No runtime changes in this PR.

Open [electrical-telemetry-preview.html](electrical-telemetry-preview.html) locally in a browser to see the proposed compact UPS tile, outlet-group load display and power history graph. All data is illustrative.

## Proposed scope

- Read-only capability discovery during enrollment or an explicit administrator probe. Verify actual Eaton 5PX 1500 network card and firmware before enabling vendor-specific metrics.
- Standard UPS-MIB first, verified vendor extensions second. Additional optional metrics: total output W, VA, A, power factor, frequency, battery voltage/temperature, alarms, energy counters and outlet-group status/load if exposed.
- Compact card: battery, runtime, actual watts plus existing percentage, voltage and current. Detailed electrical information under Details.
- History: output watts line chart, peak watts, measured daily energy and clearly labeled monthly projection; aggregate across registered UPS units where valid. Input energy must be distinguished from output energy and missing intervals from zero usage.
- Outlet-group visualization only when group identities and measurement semantics are verified. Do not imply per-plug metering or physical feed/PSU failure detection from UPS-level readings. Independent server/PDU measurements required for those.
- 20 UPS / 14-day retention baseline. Review bounded storage, migration, polling budget, stale-data handling and downsampled export before integration.

## Acceptance gates before implementation/merge

- Record supported OIDs, units, indexing, scale, counter rollover/reset and firmware compatibility from real read-only discovery (redact credentials and site identifiers).
- Preserve existing shutdown engine, thresholds, SSH controls, configuration, and update gates; optional telemetry cannot authorize shutdown or switch outlets.
- Unavailable/invalid/stale values render as unavailable, not zero. No extrapolation across long gaps; show measured coverage. Validate power factor and energy units; compare with UPS display.
- Unit tests for decoding, unsupported/partial responses, stale values, integration and aggregation; storage/retention tests; browser tests for dark/light and responsive layout; isolated physical read-only acceptance.
- No simulation controls or example data in production. Mockup is documentation only.

## Separate existing UI concerns (not changed here)

Live screenshots show the UPS card has excessive whitespace, its metric alignment is disproportionate, and the power dependency SVG scales too large and crops nodes inside a scrollable container. The production UI still needs a closer visual match to the approved preview. Fix these separately from electrical telemetry; do not fold unrelated dashboard redesign into this draft.
