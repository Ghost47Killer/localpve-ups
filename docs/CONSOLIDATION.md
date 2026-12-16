# Consolidation of PRs #21, #41 and #43

Baseline: b71503061d8923b7cde4e9c091532bc50336ea80 (v1.0.6 published; automatic standard publication merged).

- Security: retain #43 safety, backup, replay and verification improvements. Integrate security receipts into the existing automatic publisher; no competing publication path. Existing production channel stays untouched.
- Documentation: preserve the shutdown stages guide and operator-reported tests from #41, including its acceptance limitations. Do not claim screenshots or installed acceptance not archived.
- Electrical telemetry: preserve #21's tested decoding, graph and energy primitives and design. Integrate into the existing bounded history store and dashboard, not a second database or poller. Hardware-specific capabilities remain unverified.
- Keep original branch histories for traceability. Fresh integrated regression, security checks and independent review are required before merge; version advancement and automatic publication require a reviewed release transition.

The application candidate is v1.0.7; the approved production pin remains v1.0.6 until the exact reviewed application and publication checks succeed.

## Integrated electrical history

Measured watts, observation time and monitoring-session identity are stored in a related table within the existing history database. The original seven-column samples table remains unchanged so the previous writer can be restored; transactional triggers invalidate electrical observations when base samples are overwritten or removed. Existing history rows and CSV contracts remain readable; no second database or polling worker. The existing History page adds bounded output kWh estimates, peak watts, coverage and electrical CSV for ranges up to 14 days. Reused metric snapshots, unknown readings, missing intervals and session changes do not produce invented energy. The optional query has independent budgets. Longer ranges keep ordinary history. Per-line, vendor-specific and NUT optional electrical measurements remain unverified; no outlet control or unsupported metering is enabled.
