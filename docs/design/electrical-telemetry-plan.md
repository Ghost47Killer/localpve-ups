# Electrical telemetry and power history — deferred design

**Status: standalone candidate retained for subsequent integration.** Owner authorized merging the repository work; this does not enable these primitives on an installed controller or approve physical deployment. Live polling, graphs and outlet groups remain unimplemented.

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

## Candidate implementation: measurement and energy primitives

Standard output line count, frequency, per-line voltage/current/true watts/load use the read-only RFC 1628 output table (https://www.rfc-editor.org/rfc/rfc1628). Aggregate output watts require every reported line and a stable line count. Current and frequency retain integer tenths; unsupported measurements remain null. Outlet groups remain unavailable until actual hardware exposes verified measurements. Energy is a bounded trapezoidal estimate from adjacent valid samples, clipped to the requested window, with missing or excessive gaps excluded and explicit covered seconds. A measured zero differs from no measurement. Simultaneous all-UPS totals require complete aligned data and do not establish facility consumption or avoid double-counted cascaded feeds. No monthly projection, storage schema, live polling, dashboard or control integration yet. Tests are inert and wired into historical regression. Real hardware discovery and separate approval remain required.

## Candidate electrical history storage

Optional separate `electrical.sqlite3` store uses exact UTC observed timestamps, one sample per 30-second slot per IP, explicit missing watts and a 32-hex inventory generation. A different generation is an explicit break in energy coverage. Retention is 14 days and the row budget is 806,420 (20 UPS at 30-second cadence including the boundary slot), with a 128 MiB SQLite main-database page limit, bounded checkpoint policy and 256 MiB filesystem headroom check. The 128 MiB is an additional optional budget, separate from the existing telemetry database; WAL and filesystem overhead are not included in the main-file limit. A pinned reader, exhausted row/page budget, backward wall clock or unsafe file layout pauses optional writes rather than truncating unexpired evidence. Reopened store retains records, and no production monitoring thread starts this database yet. Tests include retention, generation gaps, measured zero, duplicates, unsafe paths and restart persistence. Next: isolate optional collector failures, bounded graph query/export and real read-only hardware acceptance.

## Candidate graph queries and export

A bounded streaming graph query returns at most 720 buckets over up to 14 days, with adaptive 30-second-multiple default resolution. Each bucket carries observed sample min/max, covered seconds, coverage-aware average watts, estimated output kWh and explicit continuity. Missing values, oversized gaps and generation changes interrupt the line; real zero remains zero. Daily UTC windows can use 24-hour summaries; this is not utility-billed input energy. CSV exports only the bounded numeric graph records. The existing dashboard and API are unchanged; live collector integration, authenticated read-only access, graph rendering and projections remain pending.
