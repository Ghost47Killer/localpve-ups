# Electrical telemetry — remaining scope after main comparison

Baseline: `6b6995d6bc72f4fa46d898e285bd33f048730f38`. Draft only; do not merge or publish before owner scope approval. The preview is historical design material, not an installed dashboard.

## Already implemented on main — excluded from remaining scope

- SNMP output true watts polling and dashboard Power field (`local_output_watts`, `local_read_metrics`, existing dashboard).
- Input/output voltage, charge, runtime, load, optional metrics collection and stale/generation checks.
- Existing HistoryStore/HistoryWriter, 14-day default retention, 20-UPS baseline, 6,000,000 rows and 1 GiB page budget, disk warnings and emergency reserve.
- Existing authenticated history page, time ranges, zoom/pan, generic telemetry CSV and raw export.
- Read-only NUT diagnostic transport. NUT optional electrical metrics are not yet implemented.

Do not create a second history database, polling service, generic graph page, CSV subsystem, wattage tile or disk policy. The previous standalone electrical SQLite implementation and its tests have been removed from the active draft; they remain in Git history.

## Remaining work

1. Extend the existing optional metrics collector for verified per-output-line voltage/current/true power/load and output frequency, plus VA, power factor, battery temperature/voltage and energy counters only when supported and correctly scaled. Reuse the existing wattage field. The retained candidate decoder adds stable line count validation and complete bounded line measurements; integrate instead of running a second wattage query.
2. Extend the existing history schema, migration, sample validation and writer with measured watts and optional electrical data. Respect configured retention, disabled history, current storage budgets, generation boundaries, actual observation time and missing samples. Preserve prior records and shutdown isolation.
3. Extend existing UPS history rendering and CSV export with measured wattage, peak watts, bounded output-energy estimates (kWh), daily summaries and explicit sample coverage. Monthly projection only when clearly labeled and supported by adequate coverage. Reuse existing history navigation and chart controls. Do not equate output kWh with utility-billed input energy.
4. Optional all-UPS aggregate only for aligned complete readings and verified independent measurement scope; warn about cascaded loads and double counting.
5. Read-only device capability probe: validate actual Eaton 5PX 1500 network card/firmware, supported OIDs, scaling and counter semantics. Display outlet-group status/load only when the hardware exposes verified measurements; no inferred per-outlet metering or outlet switching. Optional NUT watts/current/etc require separate supported-variable validation.

## Retained offline candidate

Pure electrical decoding, energy integration, aligned aggregation, bounded graph bucket calculations and electrical-specific CSV formatting with inert unit tests. The standalone CSV formatter is a candidate for adapting the existing export route, not a new endpoint. No production runtime integration, migration, additional database or live hardware capability is asserted.

## Acceptance

Retain the current restricted SSH and shutdown policies. Missing and stale readings remain unavailable, not zero. Cover configuration-generation changes, long gaps, genuine zero, retention/migration, 20-device load, storage pressure, read-only query bounds, authenticated dashboard access, responsive dark/light rendering and physical comparison with UPS display. Do not deploy or promote without exact integrated regression and separate installed acceptance.

## Consolidated implementation

The consolidated branch implements measured output wattage retention, bounded 14-day output energy and peak/coverage charts and electrical CSV in the existing database/UI. Metric snapshots are timestamped and tagged with a monitor-session identifier; no interpolation across unknown observations, excessive gaps or session boundaries. Historical rows before migration have null power. Per-line detail, facility aggregation, NUT optional metrics and hardware capability validation remain separate work. Existing raw telemetry export stays compatible.
