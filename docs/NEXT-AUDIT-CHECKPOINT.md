# Third independent audit — candidate handoff

Branch: `dev/v1.0.3-reliability`. PR #7 remains draft. Do not merge, promote a release, arm protection, generate production signing keys or execute a physical power action from this review.

Second independent audit exact baseline: `270e553ddbc85bf371ba2e2620520c6e2cf4e3b4`. It independently verified seven original findings in tested paths, partially resolved H-04 and substantially addressed L-01, with 79/81 release tests passing. New defects and operational acceptance requirements were recorded. This document supersedes older implementation-status wording, not the independent audit findings.

## Audit inventory

| Finding | Candidate correction / checkpoint | Required independent result |
| --- | --- | --- |
| H-01, H-02, H-03 | Original independent tested concurrency/recovery/dedup paths; subsequent module partition | Reproduce original scenarios at exact new head; no duplicate dispatch or cross-scope blockage |
| M-01, M-02, M-03, M-04 | Original tested history/ownership/barrier/diagnostic paths | Preserve tested results, including late cluster changes |
| H-04 / M-05 | Archive identity fix 52161b4, lifecycle 88f45fd, pending index 999d18f | Verify whole-group compaction, interrupted compaction, references, unresolved exclusion, ownership reclamation |
| H-05 | 1b9f386 policy-aware per-feed battery deadline | Independently reproduce first depleted redundant feed followed by second feed failure |
| H-06 | 1b9f386 bounded zero-minute native emergency semantics | Zero-runtime eligibility without renewing positive/stage deadline; quantization cases |
| M-06 | 52161b4 synthetic clocks; 4ce9e51 shared clock provider | Reproduce with different uptime and controlled monotonic/wall clocks; full release suite |
| M-07 | 52161b4 sample interval freshness | Stale or cross-boot monotonic data rejected even with fresh wall metadata |
| M-08 | 1b9f386 refresh after readiness | Deadline cannot extend; actual final request bounded |
| M-09 | 88f45fd streaming/reclamation; 999d18f bounded pending index | Representative historical/pending scale, interruption, restored snapshot safety, inode pressure |
| R-01 | 88f45fd late cluster revalidation | Membership/quorum/HA change after preflight and before final send |
| R-02 | 88f45fd conservative cross-boot budget | Reboot, invalid clock, downtime, deferred stage, no renewal |
| R-03 | Console migration adapters, receiver archive/review | Actual authorized disposable two-console migration/rollback and restart |
| R-04 | 437976d, fbad276, 1770203, ba31897 | Real isolated interruption/reboot/rollback matrix and trusted bootstrap compatibility |
| R-05 | f7906e7 effective controller verifier, existing receiver verifier | Installed SSH/PAM/sudo/nft/systemd/TLS and negative-path validation |
| P1.7 | c5e654f accepted archival; 10c4e9f unresolved disposition | Permanent dedup under timestamp change, archive tampering and crash; local/remote reconciliation |
| L-01 / P2 | 081878d coordinator partition; ccf8b4f timing metrics; 4ce9e51 clock; 138a462 support diagnostics | Verify no change in authority; diagnostics remain nonauthoritative, no credentials |
| P2 soak | Pending-index fixture and measurement runbook | Actual long-duration measurement pending |

Commit abbreviations are historical implementation anchors; audit the entire exact current head, not only individual commits. No new finding is independently closed by a developer commit or a passing fixture.

## Independent acceptance procedure

1. Pin the exact PR head and inspect changes since the second audit. Verify draft state, deterministic module assembly, complete manifest, pinned installer sources, diff cleanliness, version/channel unchanged.
2. Run the existing full workflow from the exact head, including release, history, archive, security, transport, timing and browser tests. Capture both push and PR conclusions and individual failures. Do not suppress a failing test.
3. Reproduce the audit's original and new P0 scenarios using independent fake transport and clock fixtures. Include partial redundant-feed outage, zero/one-minute runtime, clock skew, positive limit, final readiness tightening, and controller-last order. Review all new code paths for fail-closed handling.
4. Inspect the storage model and lifecycle: pending marker before reservation, durable results, archived operation references and digest binding, interrupted startup, explicit receiver disposition, full active/retired capacities, restored snapshots, old reader/new ledger incompatibility. No auto-eviction of uncertain evidence. Record resource measurements.
5. Evaluate receiver migration and signed recovery on disposable installed Debian/Proxmox only, with explicit owner authorization and console access. Follow RECEIVER-V2-MIGRATION.md, OPTIONAL-SERVICES.md and VALIDATION.md. Confirm negative effective privileges and real restart behavior; record exact private evidence, not credentials. Test supported UPS semantics using UPS-RUNTIME-COMPATIBILITY.md.
6. Produce a finding-by-finding report, with independent evidence and exact source locations. Separate confirmed fixed, partially fixed, regression, unresolved and not tested. Include limitations and release recommendation.

## Long-duration acceptance protocol (not executed)

Use an isolated appliance and fake telemetry/transport with no production network access, plus separately authorized representative installed testing. Run a long-duration monitor soak with stable utility, recurring simulated outages, recovery, disarm/rearm, independent and coordinated topology, known delays and invalid samples. Include restarts during pending work and at quiescence; create representative large historical storage and near-capacity receiver ledger using controlled fixtures. Measure startup reconciliation duration (journal and dashboard), RSS, disk bytes and free inodes, poll latency, history query latency, pending counts and deduplication results. Record environment, exact commit, duration, sample count, maximum observed latency and any failure. Verify every completed/uncertain request remains non-replayed. Actual pass/fail thresholds for hardware performance must be agreed before testing; no unmeasured performance guarantee is asserted.

## Release gates

No release until independent P0 acceptance, full exact-head CI, real installed acceptance R-03/R-04/R-05, representative scale/soak, and owner approval. No HA, Ceph, quorum override, ntfy or production signing key generation. Existing production remains unchanged.

## Recorded decision evidence

New automatic incidents retain a bounded, allowlisted decision-time observation of normalized UPS readings, planned dependencies/thresholds and relative retained deadlines. Recent incident detail is accessible through authenticated read-only Events links and reports actual admitted delivery state separately. Missing legacy observations remain unavailable. This is observational evidence, not exact replay of all polling decisions, and it is never an authorization input. Capture failure is nonfatal; independent evidence/privacy and storage-impact review remain required.

## Post-third-audit development checkpoint (2026-12-15)

The third independent audit is preserved in `CODEX-AUDIT-3-V1.0.3-7674d338.md` (baseline `7674d338bb1fd8405212cf0f625851ed21dae36e`). Subsequent developer work includes H-07/H-08 timing corrections, M-10 legacy evidence indexing, L-02 formatting, and diagnostic/history improvements. The 20-UPS / 14-day baseline uses six million bounded history rows and a 1 GiB database ceiling, with storage reserve checks. Commit `17f5668c` passed both push and PR workflows; `ddd6ddf4` passed both after correcting the history worker exit race. The candidate now identifies as v1.0.3, supports migration from v1.0.2, has same-controller policy recovery, unsigned immutable release assembly and recorded decision detail. Do not treat later exact-head CI as passed until both conclusions are checked. Production channel remains v0.5.4. Independent audit, real installed acceptance, full-scale polling/disk soak, receiver lifecycle and signed recovery acceptance, and explicit owner approval remain release gates. No physical shutdown, production key generation or release promotion was performed.

## Latest lifecycle integration

Post-storage development: transactional history row accounting (`2dab375e`), storage health and arming guard (`a570770b`), recoverable initial signing trust provisioning (`33195033`), and v2 receiver retirement/legacy-cleanup refusal (`c3847de3` plus follow-up). Retirement intentionally retains ledger, account, helper and rule with restricted key revoked. Full artifact uninstall or reactivation is not part of this candidate. Actual installed restart/retirement, incomplete initial trust setup recovery, storage pressure and 20-UPS long-duration polling remain acceptance gates. No production deployment, signing or power operations were performed.

## Pre-freeze verification

Exact checkpoint `e98da56b9198f0614e200326b60b36f50d04b3ae`: push run 49654894669 and PR run 49654908008 both SUCCESS. Prior history optimization, storage health and signed trust recovery also passed push and PR. Subsequent policy rollback integration adds a reusable redacted rollback snapshot, full current-config digest binding, legacy-history default consistency and the consolidated v1.0.3 acceptance matrix in VALIDATION.md. Recheck both exact-head workflows after this change. Feature freeze remains conditional on regression results and independent audit; no installed acceptance implied. Review H-07 mixed positive/zero redundant-feed semantics, storage pressure and nonrenewable stage windows specifically. No merge or promotion authorized.

## MS-06 entry checklist — current milestone development

MS-01 and MS-02 are merged on main (`535132ea6c50f51a98807c8b130b401ddff0a415`); production channel remains v0.5.4. PR #9, `dev/v1.0.3-lifecycle`, is the remaining development branch; it includes main via `7d8207b4`. Do not treat the historical branch/status text above as current. Freeze the exact future audit head and collect both CI results before independent review.

Implemented since the preceding reliability checkpoint: optional manual worker removal; serialized receiver migration/retirement; notification runtime removal with retained queue; dual-signed monotonic public-key rotation and exact resume; extended synthetic fault scenarios; bounded raw CSV history export; explicit RFC1628/APC/CyberPower candidate profiles and read-only discovery; TLS monitoring token API with closed telemetry projection; bounded full-scale simulation form. These are development implementations, not installed certification.

Still open: transactional complete v2 artifact removal and fresh re-enrollment with ledger identity preservation; exact recorded decision replay (observations and synthetic scenarios are not exact replay); NUT transport and firmware acceptance; integrated setup/help/localization if retained in scope. Do not mark MS-03–05 complete merely because development CI passes.

Audit entry checks: verify exact-head push and PR regression; test 20 UPS / 32 nodes with the 14-day retention budget; test form field bounds, duplicate rejection, current inventory binding; verify token scope, stale-reading suppression, password-epoch revocation and rate limits; check vendor OID/enum/unit mapping with actual isolated devices; independently review trust rotation, pending fence recovery, interrupted optional-runtime cleanup and receiver retirement concurrency; reproduce all previous unresolved findings including H-07 mixed positive/zero redundant feeds and H-08 coordinated timing.

MS-06 execution requires an independent Codex report at a fixed commit, authorized installed Debian/Proxmox checks, physical UPS and coordinated shutdown acceptance, measured long-duration scale/soak, recovery/rollback evidence, all blocking findings resolved, and explicit owner release approval. No live power commands, production key generation, or release promotion are authorized by this checklist. Record each result as passed, failed, partial, or not executed; no inferred acceptance.
