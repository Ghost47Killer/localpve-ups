# MS-06 acceptance checklist — v1.0.10 production and v1.0.11 candidate

**Installed/physical acceptance pending.** See the [milestones](PROJECT-ROADMAP.md) and [historical remediation register](../archive/audits/CODEX-REMEDIATION-V1.0.3.md). Use this checklist for deployment readiness. See [publication requirements](RELEASE.md).

## Independent acceptance procedure

1. Pin a future review commit on main and identify the exact revisions and CI runs that cover it. Review changes since the [third audit](../archive/audits/CODEX-AUDIT-3-V1.0.3-7674d338.md). Record provenance, deterministic module assembly, manifest, installer pins and version/channel agreement.
2. Run the existing full workflow from the exact head, including release, history, archive, security, transport, timing and browser tests. Capture both push and PR conclusions and individual failures. Do not suppress a failing test.
3. Reproduce the audit's original and new P0 scenarios using independent fake transport and clock fixtures. Include partial redundant-feed outage, zero/one-minute runtime, clock skew, positive limit, final readiness tightening, and controller-last order. Review all new code paths for fail-closed handling.
4. Inspect the storage model and lifecycle: pending marker before reservation, durable results, archived operation references and digest binding, interrupted startup, explicit receiver disposition, full active/retired capacities, restored snapshots, old reader/new ledger incompatibility. No auto-eviction of uncertain evidence. Record resource measurements.
5. Evaluate receiver migration and signed recovery on disposable installed Debian/Proxmox only, with explicit owner authorization and console access. Follow RECEIVER-V2-MIGRATION.md, OPTIONAL-SERVICES.md and VALIDATION.md. Confirm negative effective privileges and real restart behavior; record exact private evidence, not credentials. Test supported UPS semantics using UPS-RUNTIME-COMPATIBILITY.md.
6. Produce a finding-by-finding report, with independent evidence and exact source locations. Separate confirmed fixed, partially fixed, regression, unresolved and not tested. Include limitations and release recommendation.

## Long-duration acceptance protocol (not executed)

Use an isolated appliance and fake telemetry/transport with no production network access, plus separately authorized representative installed testing. Run a long-duration monitor soak with stable utility, recurring simulated outages, recovery, disarm/rearm, independent and coordinated topology, known delays and invalid samples. Include restarts during pending work and at quiescence; create representative large historical storage and near-capacity receiver ledger using controlled fixtures. Measure startup reconciliation duration (journal and dashboard), RSS, disk bytes and free inodes, poll latency, history query latency, pending counts and deduplication results. Record environment, exact commit, duration, sample count, maximum observed latency and any failure. Verify every completed/uncertain request remains non-replayed. Actual pass/fail thresholds for hardware performance must be agreed before testing; no unmeasured performance guarantee is asserted.

## Deployment readiness

The [release policy](RELEASE.md) governs publication. Before relying on automatic protection, complete independent P0 acceptance, installed R-03/R-04/R-05 checks, representative scale and soak tests and physical validation. Preserve all findings and unresolved evidence.

## Recorded decision evidence

New automatic incidents retain a bounded, allowlisted decision-time observation of normalized UPS readings, planned dependencies/thresholds and relative retained deadlines. Recent incident detail is accessible through authenticated read-only Events links and reports actual admitted delivery state separately. Missing legacy observations remain unavailable. This is observational evidence, not exact replay of all polling decisions, and it is never an authorization input. Capture failure is nonfatal; independent evidence/privacy and storage-impact review remain required.

## Coverage added since the third audit

- Exercise 20 UPS devices, 10 Proxmox nodes and the full 14-day history target, with separate 32-node maximum-inventory stress coverage. Include transition-heavy data, per-device retention, bounded simulation forms, duplicate fields, inventory changes, CSV pagination and resource pressure.
- Check the read-only monitoring API for token scope, stale data suppression, password-change revocation and rate limits. Compare vendor profile units, status mappings and failure indications with isolated hardware.
- Exercise interrupted optional service removal, notification queue retention, receiver retirement competing with migration, trust provisioning, dual-signed rotation and restart recovery.
- Record each passed, failed, partial or unexecuted result in the [deployment readiness matrix](VALIDATION.md). Resolve blockers and obtain operator approval before enabling automatic protection.

This checklist does not authorize production changes, live power commands or production key generation.

### Automated capacity evidence and remaining measurements

- `python3 tools/test-history.py` exercises real synthetic SQLite datasets of 403,220 nominal samples and 4,838,420 five-second transition samples (20 UPS / 14 days), including retention boundaries and pruning. This is not a 14-day wall-clock soak. The v1.0.11 candidate extends electrical coverage to the existing 4.25-second accelerated battery cadence using streaming bounded reads, and adds a dedicated integration fixture and opt-in `tools/benchmark-electrical-history.py` for 20-device full 14-day electrical measurements. No new polling, write path or retention schema is introduced.
- `python3 tools/test-pending-operation-index.py` exercises bounded restart and negative-cache invalidation. The opt-in unprivileged Linux benchmark `python3 tools/benchmark-incident-evidence.py` measures 1k/10k/50k definite journals across 1/16/32 targets, cold/warm/invalidation read counts, wall duration and cumulative process peak RSS. Smoke: `python3 tools/benchmark-incident-evidence.py --journals 100 --targets 1 10 32`. Run `--dense` separately only with sufficient lab memory and disk; every journal then covers every selected inventory member. Outputs use synthetic addresses, no real host transport or state; fail if uncertain evidence is lost or warm read count is nonzero. No benchmark result is claimed until run. Record hardware, OS, filesystem, revision, measurements and limits; include real installed startup, disk/inode pressure and 20 UPS / 10 nodes plus separate 32-node software scenarios.
- Review the group-wide nonrenewable final cutoff with independent sequential and concurrent fixtures, including rebound and missing telemetry, and preserve hold/native fallback semantics. Review reserve provisioning/release under pressure, errors and restart; never delete durable incident evidence. Review receiver ledger deletion, expired requests, restart, reenrollment and older snapshot ambiguity. Verify exact signed recovery behavior on disposable VMs only.

## Single production channel rollout

Owner requested eliminating the alternate development channel. The candidate launcher rejects the development flag and ignores saved preferences; ordinary updates use only the published, immutable approved main revision. Appearance-only updates still have their independent bounded exact-main UI checks. Signed application installations retain their independent signature and staging gates. Publish only an exact integrated main revision after the required approval and evidence; no installed acceptance or production promotion is asserted by this code change. Verify old flags, no preference on fresh install, no downgrade of a v1 installation, rejection of invalid CI/pins, and successful same-version repair after publication.
