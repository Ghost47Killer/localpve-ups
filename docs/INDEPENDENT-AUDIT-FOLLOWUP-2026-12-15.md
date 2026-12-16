# Independent audit follow-up (2026-12-15)

Baseline: `e52e1c72ee49cdf33c988e875f98f7e6f18ff4a1`. Historical report: [third Codex audit](CODEX-AUDIT-3-V1.0.3-7674d338.md). This is a partial static review, not MS-06 acceptance or a production approval.

- H-07: source correction and sequence regression present; independent runtime acceptance pending.
- H-08: remediation register records a 100-second coordinated minimum; independent timing/cluster acceptance pending.
- M-10: residual full scan when a missing target has only definite historical non-deliveries. The prior negative cache only accepted empty candidate lists, while the latch importer ignored definite outcomes. Filter those outcomes before generation-bound negative caching; leave all ambiguous or accepted outcomes uncached. No evidence is removed from disk and no authorization or delivery rules are changed.
- M-11: full 10,080-minute diagnostic range and hours/minutes rendering present.
- M-12: allowlisted receiver diagnostics and independent-verification warning present.
- L-02: deadline module no extra trailing blank line.
- I-01 and installed acceptance: open; do not promote or deploy.

Added regression: definite-only legacy journals cache after first scan; a new uncertain journal invalidates the cached negative and remains held. Exact-head CI and 1k/10k/50k scale benchmarks are still required. No live power requests, production changes, or release-channel changes.
