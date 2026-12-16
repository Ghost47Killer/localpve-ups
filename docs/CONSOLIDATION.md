# Consolidation of PRs #21, #41 and #43

Baseline: b71503061d8923b7cde4e9c091532bc50336ea80 (v1.0.6 published; automatic standard publication merged).

- Security: retain #43 safety, backup, replay and verification improvements. Integrate security receipts into the existing automatic publisher; no competing publication path. Existing production channel stays untouched.
- Documentation: preserve the shutdown stages guide and operator-reported tests from #41, including its acceptance limitations. Do not claim screenshots or installed acceptance not archived.
- Electrical telemetry: preserve #21's tested decoding, graph and energy primitives and design. Integrate into the existing bounded history store and dashboard, not a second database or poller. Hardware-specific capabilities remain unverified.
- Keep original branch histories for traceability. Fresh integrated regression, security checks and independent review are required before merge; version advancement and automatic publication require a reviewed release transition.

Current application and production pin remain v1.0.6 until explicit release preparation.
