# v1.0.3 — Codex audit remediation tracker

## Authority and scope

Original owner-supplied independent Codex report: [CODEX-AUDIT-V1.0.3.md](CODEX-AUDIT-V1.0.3.md).
Audited checkpoint: [5b19a65b5e24547b8796d5abfd71298f0b8bcf07](https://github.com/Ghost47Killer/localpve-ups/commit/5b19a65b5e24547b8796d5abfd71298f0b8bcf07) (43 development commits). Audit import baseline: [68691aaeb366534c577cdd2b60bfbbe620529b89](https://github.com/Ghost47Killer/localpve-ups/commit/68691aaeb366534c577cdd2b60bfbbe620529b89) (46 development commits). Do not silently move the audited checkpoint or equate green CI with independent closure. The original report is a partial assessment, not an exhaustive security certification. No Critical findings confirmed; four High reproduced, four Medium, one Low. The report's blocked firewall test and skipped privileged invocation remain stated limitations; a separate GitHub workflow result does not replace local appliance validation.

Latest code baseline CI at import: pull_request run 49616148623: completed/success; push run 49616134329: completed/failure.

All findings are open until their remediation and independent reproduction are verified against a new exact SHA. Status vocabulary: OPEN, IN PROGRESS, IMPLEMENTED (awaiting validation), VERIFIED (independent evidence), DEFERRED (owner-approved, not a release blocker). Record resolution commit, exact-head CI, and independent reproduction result before VERIFIED. Do not delete original findings.

| ID | Severity | Current disposition | Required result | Resolution commit / independent evidence |
| --- | --- | --- | --- | --- |
| H-03 | High | IN PROGRESS — shared runtime gate integrated; legacy/recovery reconciliation pending | Shared durable per-enrollment manual/automatic delivery and outage reconciliation; accepted/ambiguous sends cannot be scheduled again in the same outage | Pending |
| H-02 | High | IMPLEMENTED — awaiting independent validation | Recovery blocked only by the affected target/cluster/dependency; independent second outage triggers | Pending |
| H-01 | High | OPEN | Busy A cannot prevent independently eligible B from dispatching in the same poll; coordinated groups remain atomic and local host last | Pending |
| H-04 | High | IN PROGRESS — preserve journal and target evidence; resolution/capacity pending | Bounded display history never destroys running, interrupted, uncertain, latched or unresolved evidence; no silent capacity eviction | Pending |
| M-02 | Medium | OPEN | Operation-specific worker ownership, prior-instance running becomes interrupted/unknown without replay | Pending |
| M-03 | Medium | OPEN — assertion deficiency, current barrier held | Distinct final barrier; missing/failed/late final verification is not counted as complete | Pending |
| M-01 | Medium | OPEN | Indexed timestamp lookup for all six history windows at 250,000 records within retained query budget; correct sample selection | Pending |
| M-04 | Medium | OPEN — quantified design limitation | Effective oldest sample, utilization, estimated retention and dropped sample diagnostics | Pending |
| L-01 | Low | OPEN — addressed progressively by coordinator | Extract shared incident coordinator without broad rewrite or compromising deterministic assembly | Pending |

## Post-audit changes (not closure)

Commits #44–#46 are outside the audit:
- #44 [22c3f77f](https://github.com/Ghost47Killer/localpve-ups/commit/22c3f77f960d6dfca09bf0462353ea386fab6f0c) fixed v2 SSH transport gating and added cumulative monotonic stage windows. Age-adjusted per-feed runtime tightening and transport reserve remain incomplete; no claim of deadline acceptance.
- #45 [bf28ec65](https://github.com/Ghost47Killer/localpve-ups/commit/bf28ec657e562d88f4e70e5a0a687b40c3cb13e5) corrected missing stage deadline default and added production-intended controller/host console migration and rollback. Host receipt is operator-mediated, not cryptographic attestation. No deployment or field validation.
- #46 [68691aae](https://github.com/Ghost47Killer/localpve-ups/commit/68691aaeb366534c577cdd2b60bfbbe620529b89) allows the standard Debian sticky lock directory while checking lock inode ownership.

Current-source cross-check: launch_automatic still leases the whole target batch and keeps only 20 incident records; scoped_automatic_step still uses global worker.pending; run_manual_operation still creates a separate fixed manual journal; prune_automatic_journals still deletes records not in recent history/pending workers; local_telemetry still uses monitor.lock for automatic activity; history_read still uses the aggregation join. These confirm the affected architecture remains, not a fresh reproduction of Codex's experiments. No finding is closed by #44–#46. M-03 remains a coverage issue, not proof the current barrier is broken.

## Latest implementation

H-02 and H-04 production runtime tranche: recovery now derives an affected-address set from pending worker delivery inventory and nonblocking target/controller leases (including manual operations), expands coordinated cluster membership, and blocks only affected scopes. Both planner and shared coordinator use this scope set; disarmed recovery rejects mismatched telemetry generation. Automatic journals are no longer pruned on 20-entry display rollover. Prior recent and current incident evidence is persisted separately before truncation, with terminal result publication in sync and async paths; superseded shared target records archived before replacement under target leases. Maintenance review includes archived target and incident evidence. No automatic evidence deletion; explicit reconciliation, archive capacity and safe resolution procedure remain necessary, old already-deleted evidence cannot be recovered. H-02 implemented awaiting independent validation; H-04 in progress. H-03 legacy reconciliation still pending, H-01 whole-batch contention remains next. Existing CI only, no new fixture-only tranche. No live deployment or physical acceptance.

H-03/L-01 production-intended shared incident coordinator first tranche: per-target durable reservation before manual or automatic power/guest dispatch, checked under existing target leases; atomic outcome while lease held; both entry paths hold accepted/ambiguous same-outage evidence, definite non-send remains subject to prior readiness/authorization rules. Automatic selection omits held targets and whole affected coordinated groups, with a second check after acquiring locks. Fresh utility recovery uses union of recorded and current dependencies, post-operation samples, monitor epoch/boot/revision, and existing recovery duration, even while monitoring is disarmed. Recovery is a new-outage boundary, not proof of physical shutdown or operator resolution. Unique manual journals retained alongside latest view; maintenance reads archived manual journals and current shared evidence. Current limitations: older pre-coordinator manual journals need migration/reconciliation; pending/ambiguous history can still be lost when current record is replaced, automatic pruning H-04 and capacity/reconciliation pending; global worker recovery H-02 and batch contention H-01 pending; no-UPS or enrollment-mismatch latches require reviewed recovery path not yet implemented. H-03 IN PROGRESS, not independently verified. No new fixture-only work. Existing regression retained. #46 push browser assertion at tools/test-telemetry-browser.py:290 observed two manual_shutdown RPC calls (PR passed); browser cause not yet resolved. No physical acceptance, live actions or production promotion.

## Active milestone: incident coordination (P0, supersedes earlier migration-first sequence)

1. H-03/L-01: implement the real shared incident coordinator in the application runtime, with durable per-enrollment operation identity, outage identity, mode, outcome, recovery and resolution state. Use a documented lock hierarchy and a shared atomic persistence path to avoid lost updates between monitor and manual processes. Consult evidence under target lease before sending; accepted or uncertain outcomes cannot be blindly replayed. Definite pre-send failure remains eligible only under existing bounded retry policy. Do not conflate accepted ACK with hardware poweroff. Handle manual operations initiated outside an outage conservatively with explicit recovery semantics; don't silently suppress unrelated future outages.
2. H-02: use per-target pending ownership, coordinated scope membership and explicitly ordered dependencies rather than global activity to block recovery. A completed unrelated node may recover independently.
3. H-01: partition independent remote targets, indivisible coordinated groups and ordered stages. Contention defers only the affected unit. Preserve cumulative deadline, dependency ordering, local-controller exclusive lease and last dispatch. No partial coordinated-group acquisition or quorum modifications.
4. H-04: preserve authoritative evidence independently of bounded recent display history. Reconcile old fixed/manual journals, active references, interrupted and ambiguous operations. Define durable archival, explicit administrative resolution, safe storage-capacity handling and no orphan references. Maintenance checks must inspect unresolved evidence.
5. M-02: track actual worker/monitor instance ownership; reconcile stale running operations after restart as interrupted/unknown, without replay.
6. M-03: retain current barrier and enforce phase-distinct verification, failed/missing/late evidence and Hold vs explicit Native fallback in acceptance. Codex's reproduced scenarios must be checked before physical acceptance; existing regression remains enabled.

Implement real operational modules and integrate them rather than adding successive fixture-only prototypes. Owner prefers the existing CI, dedicated test environment and independent Codex validation; preserve existing tests, correct false-positive tests and use the independent acceptance scenarios to validate fixes rather than simply changing tests to pass. No live shutdown, automatic rearm, merge, release-channel changes or production signing keys.

## After P0 closure

P1 in order: finish cumulative battery-aware deadlines; fix indexed maximum-capacity history queries (M-01); finish receiver ledger archival/reconciliation; finish receiver migration/rollback/selection and validate actual restricted SSH/sudo; validate actual firewall/service isolation; complete signed-update interruption recovery, key lifecycle documentation and optional/manual service recovery; independent deployed security assessment. Carry forward effective history retention diagnostics (M-04), coordinator maintainability (L-01), outage replay and resource measurements. Resume other feature parity work only after High findings are resolved and revalidated. Preserve non-HA single controller scope; no ntfy, HA, Ceph or quorum override.

## Exit gates

- Independent rerun of the nine findings against a new pinned candidate. All High findings verified before physical shutdown acceptance; M-02/M-03 P0 acceptance also required.
- No unresolved high-risk incident state, no evidence loss, no duplicate send on ambiguous delivery.
- Exact-head push and PR regression green, plus disposable appliance acceptance for actual OS/SSH/sudo/systemd/network behavior.
- Second independent audit of the current code (including #44 onward), separate owner authorization for any physical actions and release. Draft PR #7 stays open; production channel unchanged.
