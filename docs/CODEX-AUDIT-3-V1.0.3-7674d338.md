
# Third Independent Pre-Release Audit

**Audited commit:** `7674d338bb1fd8405212cf0f625851ed21dae36e`\
**Recommendation:** **NO-GO for production release. Keep PR #7 in draft.**

The candidate has materially improved since the second audit. Both previously identified High-severity shutdown scenarios now pass their original independent reproductions. Incident archival compaction works, the uptime-dependent regression failures are resolved, and both exact-commit GitHub Actions runs succeeded.

However, additional independent testing identified two important shutdown reliability defects involving **zero-to-one-minute runtime transitions** and **coordinated shutdown deadlines**. I also identified a scalability weakness in legacy incident discovery that remains outside the newly implemented pending-operation index.

The receiver ledger and signed-update recovery implementations are significant improvements, although installed-system acceptance remains outstanding.

---

# 1. Audit identification and scope

| Property                         | Verified result                                                                                           |
| -------------------------------- | --------------------------------------------------------------------------------------------------------- |
| Repository                       | [Ghost47Killer/localpve-ups](https://github.com/Ghost47Killer/localpve-ups)                               |
| Development branch               | `dev/v1.0.3-reliability`                                                                                  |
| Pull request                     | [#7](https://github.com/Ghost47Killer/localpve-ups/pull/7)                                                |
| PR state                         | Open, draft, unmerged                                                                                     |
| Current audited commit           | [`7674d338`](https://github.com/Ghost47Killer/localpve-ups/tree/7674d338bb1fd8405212cf0f625851ed21dae36e) |
| Previous audited commit          | [`270e553d`](https://github.com/Ghost47Killer/localpve-ups/tree/270e553ddbc85bf371ba2e2620520c6e2cf4e3b4) |
| First audited commit             | [`5b19a65b`](https://github.com/Ghost47Killer/localpve-ups/tree/5b19a65b5e24547b8796d5abfd71298f0b8bcf07) |
| Development commits              | 84                                                                                                        |
| Additional commits               | 17                                                                                                        |
| Files changed since second audit | 52                                                                                                        |
| Insertions                       | 3,943                                                                                                     |
| Deletions                        | 924                                                                                                       |
| Application version constant     | `1.0.2`                                                                                                   |
| Release channel modification     | None                                                                                                      |
| Repository status after testing  | Clean                                                                                                     |

[Complete comparison with the second audited checkpoint](https://github.com/Ghost47Killer/localpve-ups/compare/270e553ddbc85bf371ba2e2620520c6e2cf4e3b4...7674d338bb1fd8405212cf0f625851ed21dae36e)

The remote development branch and independently cloned working tree matched the requested commit.

## Audit restrictions observed

- No application code modifications.
- No modifications to existing regression tests.
- No production deployment.
- No real shutdown or reboot requests.
- No automatic protection enabled on an installed appliance.
- No quorum modification.
- No PR merge.
- No production signing keys generated.
- No release version or channel changes.

All additional experiments used separate temporary harnesses, synthetic telemetry, simulated transports, disposable filesystems or loopback browser fixtures.

## Scope qualification

This assessment includes application behavior, architecture, the complete post-audit change inventory, defensive security controls, existing regressions and independently constructed negative scenarios.

It is not exhaustive security certification. Effective installed SSH, sudo, systemd, firewall, physical UPS behavior, live Proxmox migration and physical power-loss recovery remain unverified. Security conclusions below are limited to defensive implementation review and the available regression evidence.

---

# 2. Executive findings

## 2.1 Previous findings

Of the 21 previous findings and operational risks, most original code-level defects have been addressed.

| Classification                                                 | Count  |
| -------------------------------------------------------------- | ------ |
| Fully resolved against the tested original acceptance criteria | 13     |
| Partially resolved                                             | 5      |
| Cannot be verified on an installed system                      | 3      |
| **Total**                                                      | **21** |

The detailed reconciliation appears in Section 4.

## 2.2 New findings

| ID   | Severity      | Finding                                                                                              | Evidence                          |
| ---- | ------------- | ---------------------------------------------------------------------------------------------------- | --------------------------------- |
| H-07 | High          | A zero-minute estimate followed by a positive estimate suppresses eligible automatic native shutdown | Independently reproduced          |
| H-08 | High          | Supported 30–31 second coordinated deadlines cannot initiate ordinary guest shutdown                 | Independently reproduced          |
| M-10 | Medium        | Legacy incident discovery performs repeated historical scans during normal polling and admission     | Independently measured            |
| M-11 | Medium        | Controller deadline diagnostics silently truncate retained estimates above 24 hours                  | Confirmed implementation behavior |
| M-12 | Medium        | Dashboard operation progress loses receiver-specific diagnostic information                          | Independently reproduced          |
| L-02 | Low           | Minor source formatting inconsistency                                                                | Confirmed                         |
| I-01 | Informational | Receiver ledger format becomes incompatible with the previous reader after retirement begins         | Independently reproduced          |

Additionally, the interaction between storage-pressure refusal and nonrenewable stage deadlines requires an explicit operational decision.

No Critical defect was confirmed in the completed assessment.

---

# 3. Regression verification

## 3.1 Exact-commit GitHub Actions results

I independently checked both GitHub Actions events through the GitHub API.

| Event        | Run                                                                                   | Result | Job duration |
| ------------ | ------------------------------------------------------------------------------------- | ------ | ------------ |
| Push         | [49644806479](https://github.com/Ghost47Killer/localpve-ups/actions/runs/49644806479) | PASS   | 267 s        |
| Pull request | [49644818886](https://github.com/Ghost47Killer/localpve-ups/actions/runs/49644818886) | PASS   | 268 s        |

Both jobs reported the exact requested SHA.

All 21 reported job steps succeeded in each run.

### Push execution

```
Started:   2026-12-15 20:53:17 UTC
Completed: 2026-12-15 20:57:44 UTC
Conclusion: success
```

### Pull request execution

```
Started:   2026-12-15 20:53:20 UTC
Completed: 2026-12-15 20:57:48 UTC
Conclusion: success
```

This resolves the uncertainty surrounding the previous candidate's inconsistent regression results.

---

## 3.2 Independent local workflow execution

The applicable workflow was executed directly from:

`.github/workflows/lab-regression.yml`

| Workflow group                                                       | Test executions¹ | Duration  | Result  |
| -------------------------------------------------------------------- | ---------------- | --------- | ------- |
| SHA256SUMS verification                                              | 119 files        | 0.023 s   | PASS    |
| Notifications and optional provisioning                              | 22               | 1.051 s   | PASS    |
| Receiver, migration, archive and deadline tests                      | 94               | 9.210 s   | PASS    |
| History storage                                                      | 4                | 0.162 s   | PASS    |
| Signing, browser maintenance, recovery and effective-policy fixtures | 26               | 1.484 s   | PASS    |
| Updater launcher                                                     | Script checks    | 0.117 s   | PASS    |
| Installer, release and removal tests                                 | 177              | 16.402 s  | PASS    |
| Isolated nftables execution                                          | —                | 0.104 s   | BLOCKED |
| Archived baseline compatibility                                      | 130              | 4.022 s   | PASS    |
| Archived launcher refusal                                            | Partial          | 0.087 s   | PARTIAL |
| Embedded-source comparison                                           | Script checks    | 0.029 s   | PASS    |
| Legacy updater syntax                                                | Script checks    | 0.033 s   | PASS    |
| SNMP migration                                                       | Script checks    | 0.321 s   | PASS    |
| Browser probe migration                                              | Script checks    | 0.423 s   | PASS    |
| Archived UI and migration regressions                                | 508              | 212.741 s | PASS    |
| Current authenticated HTTPS browser integration                      | Browser scenario | 54.731 s  | PASS    |

¹ Counts represent reported `unittest` executions. Archived compatibility tests repeatedly execute inherited suites, so they are not 961 distinct test definitions.

**Total reported unittest executions: 961**

**Total measured workflow-step duration: 300.940 seconds**

The total excludes the additional independent audit harnesses.

### Local limitations

The disposable network namespace check failed with:

```
unshare: cannot open /proc/self/uid_map: Read-only file system
```

The environment also lacked the required nftables executable. I did not apply firewall rules to the host.

The privileged historical installer refusal invocation was omitted locally. The GitHub jobs reported successful completion of their corresponding workflow steps.

The local browser tests used Playwright 1.62.0 with Chromium. The repository workflow specifies Playwright 1.51.0.

---

## 3.3 Detailed current regression counts

| Test suite                           | Tests  | Duration    | Result   |
| ------------------------------------ | ------ | ----------- | -------- |
| Notifications                        | 9      | 0.047 s     | PASS     |
| Notification worker                  | 4      | 0.042 s     | PASS     |
| Notification agent                   | 5      | 0.001 s     | PASS     |
| Optional provisioning                | 4      | 0.002 s     | PASS     |
| Receiver protocol                    | 10     | 0.032 s     | PASS     |
| Receiver ledger archival             | 5      | 0.033 s     | PASS     |
| Receiver v2 integration              | 5      | 0.346 s     | PASS     |
| Receiver migration                   | 4      | 0.005 s     | PASS     |
| Receiver transaction                 | 5      | 0.082 s     | PASS     |
| Receiver migration filesystem        | 8      | 0.116 s     | PASS     |
| Receiver v2 policy                   | 8      | 0.001 s     | PASS     |
| Controller maintenance               | 7      | 0.013 s     | PASS     |
| Controller maintenance review        | 9      | 0.016 s     | PASS     |
| Incident archive                     | 6      | 0.048 s     | PASS     |
| Pending-operation index              | 4      | 0.639 s     | PASS     |
| Migration rehearsal                  | 12     | 4.791 s     | PASS     |
| Stage deadlines                      | 8      | 0.008 s     | PASS     |
| Deadline diagnostics                 | 1      | <0.001 s    | PASS     |
| Runtime clock                        | 2      | 0.001 s     | PASS     |
| History                              | 4      | 0.021 s     | PASS     |
| Signed release                       | 11     | 0.635 s     | PASS     |
| Browser update                       | 4      | 0.012 s     | PASS     |
| Signed-update recovery               | 7      | 0.192 s     | PASS     |
| Controller effective-policy fixtures | 4      | 0.001 s     | PASS     |
| Current release suite                | **86** | **7.768 s** | **PASS** |
| Removal suite                        | 12     | 0.314 s     | PASS     |

The previous independently observed 79/81 release result has improved to 86/86.

---

## 3.4 Source assembly and integrity

Independent in-memory repeated assembly reproduced both checked-in runtime files exactly.

| Component | Authoring modules | SHA-256                                                            |
| --------- | ----------------- | ------------------------------------------------------------------ |
| Core      | 23                | `eec97cd28322eccd397095a332bc0d1bdc0ab870292d0ad9a56f88829a71f423` |
| Web       | 5                 | `a9d45f52da28ffc58319f40bcf6671f9780dc3d935fc348752220675f6ca1f07` |

Additional results:

- Official `tools/build-modules.py --check` passed.
- All 119 manifest entries verified.
- All three installer source pins matched.
- The current release channel remained unchanged.
- The checked-in core version remained `1.0.2`, consistent with the development-stage restriction.
- `.gitignore` was the only tracked non-Markdown file outside the manifest comparison, excluding the manifest itself.

The remaining formatting issue is documented under L-02.

---

# 4. Previous finding-by-finding reconciliation

## 4.1 High-severity findings

| ID   | Previous issue                                                    | Third audit disposition                       | Independent evidence                                                                       |
| ---- | ----------------------------------------------------------------- | --------------------------------------------- | ------------------------------------------------------------------------------------------ |
| H-01 | Busy target delays unrelated shutdown                             | **Fully resolved**                            | B dispatched while A's manual lease was occupied                                           |
| H-02 | Global worker activity suppresses unrelated recovery              | **Fully resolved**                            | A recovered during B's lease and responded to a second outage                              |
| H-03 | Manual/automatic duplicate dispatch                               | **Fully resolved in tested controller paths** | Accepted and uncertain manual operations blocked same-outage automatic redispatch          |
| H-04 | Historical evidence disappears after rollover                     | **Fully resolved against original defect**    | All relevant evidence survived 21 incidents, and eligible archival successfully compacted  |
| H-05 | Partial redundant-feed outage consumes later shutdown opportunity | **Fully resolved against original scenario**  | Original timeline now produced exactly one simulated final request                         |
| H-06 | Zero-runtime native shutdown suppressed                           | **Partially resolved**                        | Immediate zero-minute scenario passes, but H-07 exposes a separate quantization transition |

### H-01 and H-02 — Scheduling and recovery

Relevant locations:

- `src/pveups_modules/incident_admission.py:10–85`
- `src/pveups_modules/incident_storage.py:86–112`
- `src/pveups_modules/incident_recovery.py:1–48`
- `src/pveups_modules/incident_coordinator.py:171–218`
- `src/pveups_modules/scoped_planner.py:8–73`

The independent scheduling test produced:

```
Busy manual target: A
Automatic dispatch: B
```

The independent recovery test produced:

```
First outage:  A dispatched
Utility:       A rearmed while B remained occupied
Second outage: A dispatched
```

The candidate continues to preserve coordinated groups as indivisible admission units and deliberate stage ordering.

### H-03 — Duplicate and ambiguous delivery prevention

Relevant locations:

- `src/pveups_modules/incident_storage.py:57–83,145–191`
- `src/pveups_modules/incident_coordinator.py:75–129,140–168`
- `src/pveups_modules/operations.py:212–315`

Independent results:

| Prior operation                                   | Additional same-outage dispatch |
| ------------------------------------------------- | ------------------------------- |
| Accepted manual operation                         | 0                               |
| Unknown manual result                             | 0                               |
| Automatic acceptance followed by reboot           | 0                               |
| Missing delivery result followed by reboot        | 0                               |
| Interrupted operation followed by reboot          | 0                               |
| Conflicting results followed by reboot            | 0                               |
| Transport ambiguity followed by retry eligibility | 0                               |

Following verified utility recovery and a subsequent outage, the appropriate unchanged enrollments dispatched once again.

Changing the enrollment identity held the previously latched target.

These results confirm the original controller-level remediation in the tested paths.

### H-04 — Evidence preservation

Relevant locations:

- `src/pveups_modules/incident_storage.py:113–166`
- `src/pveups_modules/incident_coordinator.py:53–125`
- `tools/archive-incident-evidence.py:121–188,296–375`

The independent rollover test preserved the first operation's incident evidence, per-target evidence, journal and ownership record after 20 subsequent operations.

The presentation history remained bounded to 20 entries.

The previous compaction failure was independently retested using the same archive harness with the corrected implementation.

```
Eligible records exported: 1
Records compacted:          1
Unresolved records deleted: 0
```

The separate scalability concern in M-10 does not invalidate the successful evidence-preservation result.

---

## 4.2 Medium-severity findings

| ID   | Previous issue                                           | Third audit disposition                               |
| ---- | -------------------------------------------------------- | ----------------------------------------------------- |
| M-01 | Maximum-capacity history queries time out                | **Fully resolved**                                    |
| M-02 | Restart misclassifies orphan operations                  | **Fully resolved**                                    |
| M-03 | Weak final-barrier regression                            | **Fully resolved**                                    |
| M-04 | Effective retention invisible                            | **Fully resolved**                                    |
| M-05 | Archive compaction compares incorrect identities         | **Fully resolved**                                    |
| M-06 | Tests depend on machine uptime                           | **Fully resolved**                                    |
| M-07 | Excessively old monotonic telemetry accepted             | **Fully resolved in tested paths**                    |
| M-08 | Native readiness retains obsolete deadline               | **Fully resolved for tested positive runtime limits** |
| M-09 | Unbounded historical reconciliation and ownership growth | **Partially resolved**                                |

### M-01 and M-04 — History performance and capacity

Relevant locations:

- `src/pveups_modules/history.py:46–109`
- `src/pveups_modules/history_view.py`
- `src/pveups-web.py:1184–1207,3151–3169`

I recreated the previous maximum-capacity dataset.

| Parameter            | Value      |
| -------------------- | ---------- |
| UPS devices          | 16         |
| Submitted samples    | 256,000    |
| Retained samples     | 250,000    |
| Sampling interval    | 60 seconds |
| Configured retention | 90 days    |

### Performance comparison

| Window   | First audit | Second audit | Third audit |
| -------- | ----------- | ------------ | ----------- |
| 1 hour   | 233.31 ms   | 22.02 ms     | 29.74 ms    |
| 6 hours  | Interrupted | 23.17 ms     | 29.94 ms    |
| 24 hours | Interrupted | 20.22 ms     | 20.50 ms    |
| 7 days   | Interrupted | 21.52 ms     | 21.23 ms    |
| 30 days  | Interrupted | 21.54 ms     | 22.81 ms    |
| 90 days  | Interrupted | 21.69 ms     | 22.07 ms    |

All returned timestamps matched independently calculated sample buckets.

The measured retention estimate was 10.84 days, consistent with the shared row limit.

All queries remained well within the one-second execution budget.

These are fixture performance measurements on the audit computer.

### M-02 — Restart ownership

The independent ownership test again produced:

```
Active operation ownership: running
Released ownership:         interrupted
Incomplete target:          uncertain
```

The new pending-operation index preserved this behavior.

### M-03 — Final verification coverage

Independent negative cases confirmed that configured Hold prevents the final simulated physical request under:

- Failed verification.
- Missing response.
- Verification exception.
- Late response.
- A reduced battery limit.
- Changed membership.

Explicit Native fallback reached its separate fallback path.

The new minimum-deadline finding H-08 affects whether guest verification begins at all.

### M-05 — Archive identity correction

The second-audit variable-shadowing defect is corrected.

The implementation now preserves the archive digest separately from individual operation identities.

The six existing incident-archive tests passed, including interrupted and repeated compaction scenarios.

### M-06 — Uptime-dependent regressions

The 86-test release suite passed in the same continuing execution environment that previously reproduced the uptime-sensitive failures.

The shared runtime clock provider is present in:

`src/pveups_modules/runtime_clock.py:1–37`

Independent synthetic monotonic-clock tests also passed.

### M-07 — Runtime sample freshness

Location:

`src/pveups.py:1593–1609`

| Monotonic age       | Wall age         | Result   |
| ------------------- | ---------------- | -------- |
| 600 s               | 0 s              | Rejected |
| 2 s                 | 0 s              | Accepted |
| 2 s                 | 600 s            | Rejected |
| 2 s                 | Future timestamp | Rejected |
| Prior boot identity | Fresh            | Rejected |

This corrects the previous same-boot stale sample behavior.

Additional recovery tests confirmed that stale or missing readings failed to establish a new recovery boundary.

### M-08 — Final readiness tightening

Relevant locations:

- `src/pveups.py:1395–1414`
- `src/pveups.py:1435–1486`

Independent tests introduced a new positive runtime estimate during simulated readiness.

| Scenario                                                        | Observed result                       |
| --------------------------------------------------------------- | ------------------------------------- |
| Initial stage deadline 136, updated cutoff 112                  | Final callback received deadline 112  |
| Updated cutoff leaves insufficient time                         | No final callback, classified expired |
| Fresh zero-minute estimate with no previous hard positive limit | Bounded emergency behavior retained   |

The positive-limit tightening behavior is verified.

---

## 4.3 Architecture and remaining operational risks

| ID   | Issue                                               | Disposition                                   | Reason                                                                                                                     |
| ---- | --------------------------------------------------- | --------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| L-01 | Runtime assembly and responsibility concentration   | **Partially resolved**                        | Meaningful module separation and deterministic assembly, with remaining repeated discovery and global runtime dependencies |
| R-01 | Late cluster membership, quorum and HA changes      | **Partially resolved**                        | Late revalidation implemented and tested with synthetic responses. Physical cluster behavior remains outstanding           |
| R-02 | Cross-reboot deadline continuity                    | **Partially resolved**                        | Conservative reconstruction verified with synthetic clocks. Real RTC and interruption acceptance outstanding               |
| R-03 | Live receiver migration and rollback                | **Cannot be verified**                        | Requires independently authorized installed controller and host consoles                                                   |
| R-04 | Signed update interruption recovery                 | **Cannot be fully verified**                  | Substantial implementation and passing fixture coverage. Installed reboot and recovery acceptance outstanding              |
| R-05 | Effective SSH, sudo, firewall and service isolation | **Cannot be verified on a live installation** | Existing defensive checks and effective-policy fixtures passed                                                             |

---

# 5. New High-severity findings

## H-07 — Zero-to-positive runtime transition suppresses a necessary automatic shutdown

**Severity:** High\
**Classification:** Confirmed defect\
**Release blocker:** Yes

### Source locations

- [src/pveups_modules/deadlines.py:139–192](https://github.com/Ghost47Killer/localpve-ups/blob/7674d338bb1fd8405212cf0f625851ed21dae36e/src/pveups_modules/deadlines.py#L139-L192)
- `src/pveups_modules/deadlines.py:216–237`
- `src/pveups_modules/decision.py:45–58`
- `src/pveups.py:1435–1471`
- `src/pveups_modules/incident_coordinator.py:171–218`
- `docs/UPS-RUNTIME-COMPATIBILITY.md:23–32`

### Problem

The candidate correctly recognizes that zero reported runtime can be a quantized estimate and allows bounded emergency behavior in the immediate zero-runtime case.

However, the per-feed estimate retains the earliest absolute cutoff across samples.

When the first sample reports zero and the following sample reports one minute, the previous zero-derived cutoff remains authoritative for the positive-reading path.

If threshold confirmation occurs on the second sample, the node becomes eligible with an already-expired battery deadline.

### Independent reproduction

Use a synthetic standalone remote node with:

```
Polling interval:           5 seconds
Runtime threshold:          1 minute
Required confirmations:    2
Battery status:             Normal
Battery charge:             50%
UPS output source:          Battery
Transport:                  Simulated
```

Inject three consecutive valid runtime readings.

| Runtime sequence, minutes | Readiness calls | Final simulated requests | Final result |
| ------------------------- | --------------- | ------------------------ | ------------ |
| 0, 0, 0                   | 1               | 1                        | Accepted     |
| 1, 1, 1                   | 1               | 1                        | Accepted     |
| 1, 0, 0                   | 1               | 1                        | Accepted     |
| **0, 1, 1**               | **0**           | **0**                    | **Expired**  |
| **0, 1, 0**               | **0**           | **0**                    | **Expired**  |

The first sample began at synthetic monotonic time 99.9.

The second qualifying sample arrived at time 105.

The retained cutoff remained:

```
99.9
```

The first eligible native delivery never reached readiness.

The subsequent zero-minute reading did not recover the lost opportunity.

### Impact

UPS runtime estimates can fluctuate because of minute quantization, changing load, measurement filtering or firmware behavior.

A controller must not assume that a brief zero estimate constitutes authoritative proof that all available runtime has ended.

The affected target can remain active without receiving a shutdown attempt even though the current policy requires shutdown.

### Relationship to H-06

The original immediate zero-minute case has been corrected.

H-07 demonstrates that the full emergency-runtime state machine remains incomplete.

### Recommended correction

Represent the following concepts independently:

- Positive runtime estimates that establish real hard deadlines.
- Zero-minute observations indicating uncertain remaining physical power.
- Initial shutdown eligibility.
- First stage allocation.
- Previously attempted or ambiguous delivery.

A zero-minute observation before eligibility must not create a permanently expired positive deadline merely because the next observation is positive.

Existing legitimate positive deadlines must remain nonrenewable.

### Required acceptance tests

```
test_zero_then_one_before_threshold_confirmation
test_zero_one_zero_does_not_lose_first_dispatch
test_positive_zero_positive_preserves_existing_hard_limit
test_zero_runtime_recovery_without_utility
test_zero_runtime_with_multiple_redundant_feeds
test_zero_runtime_across_same_boot_monitor_restart
test_zero_runtime_with_delayed_target_admission
```

Test normal, low and depleted battery-status variants separately.

---

## H-08 — Supported coordinated shutdown deadlines cannot initiate ordinary guest shutdown

**Severity:** High\
**Classification:** Confirmed configuration and execution mismatch\
**Release blocker:** Yes

### Source locations

- [src/pveups_modules/configuration.py:50](https://github.com/Ghost47Killer/localpve-ups/blob/7674d338bb1fd8405212cf0f625851ed21dae36e/src/pveups_modules/configuration.py#L50)
- `src/pveups_modules/deadlines.py:1–5`
- `src/pveups-web.py:1659`
- `src/pveups-web.py:2960–2962`
- [src/pveups.py:1907–1985](https://github.com/Ghost47Killer/localpve-ups/blob/7674d338bb1fd8405212cf0f625851ed21dae36e/src/pveups.py#L1907-L1985)
- `src/pveups.py:2014–2043`

### Problem

The configuration and browser permit coordinated guest deadlines from 30 to 240 seconds.

The current coordinated algorithm reserves:

| Required operation                               | Budget         |
| ------------------------------------------------ | -------------- |
| Guest request                                    | 8 seconds      |
| Final guest verification                         | 8 seconds      |
| Late membership/quorum/HA revalidation           | 16 seconds     |
| **Required remaining time before first request** | **32 seconds** |

The initial cluster preflight also consumes time from the configured interval.

A 30- or 31-second deadline therefore cannot satisfy the execution prerequisites, even if every simulated operation completes instantaneously.

### Independent reproduction

Two synthetic coordinated members were configured with successful membership and guest verification callbacks.

No real SSH or host operation was executed.

| Configured deadline | Policy | Guest requests | Guest checks | Final callback   |
| ------------------- | ------ | -------------- | ------------ | ---------------- |
| 30 s                | Hold   | 0              | 0            | Held             |
| 31 s                | Hold   | 0              | 0            | Held             |
| 32 s                | Hold   | 2              | 4            | Reached          |
| 30 s                | Native | 0              | 0            | Fallback reached |
| 31 s                | Native | 0              | 0            | Fallback reached |
| 32 s                | Native | 2              | 4            | Reached          |
| 180 s               | Hold   | 2              | 4            | Reached          |

The 32-second successful case used a frozen clock with zero simulated latency. It does not establish a viable 32-second real-world configuration.

### Impact

An administrator can configure a valid-looking coordinated shutdown that has no possible ordinary guest shutdown path.

Under Hold, the controller can perform no guest shutdown at all.

Under explicit Native fallback, the controller can proceed directly to the fallback path without attempting the planned guest sequence.

This is particularly significant for an appliance intended to protect equipment with limited remaining battery capacity.

### Recommended correction

Derive minimum supported deadlines from the actual phase budgets in a shared policy definition.

Validate deadlines consistently in:

- Configuration parsing.
- Browser forms.
- Cluster configuration changes.
- Shutdown preview.
- Simulation.
- Runtime execution.

Include realistic preflight and scheduling allowances.

The application should explain when the available battery budget makes an otherwise valid coordinated sequence infeasible.

### Required acceptance tests

- Minimum permitted deadline with nonzero preflight latency.
- Ordinary and late dependency groups.
- Maximum permitted deadline.
- Battery reserve that reduces the effective deadline below the minimum.
- Both Hold and explicit Native fallback.
- Runtime budget contraction after initial membership validation.

---

# 6. New Medium and Low findings

## M-10 — Repeated legacy evidence scans remain in the critical polling path

**Severity:** Medium\
**Classification:** Confirmed scalability weakness\
**Release blocker:** Requires mitigation or representative acceptance evidence

### Source locations

- `src/pveups_modules/incident_evidence.py:42–67`
- `src/pveups_modules/incident_evidence.py:131–175`
- `src/pveups_modules/incident_admission.py:36–85`
- `src/pveups_modules/incident_storage.py:145–166`
- `src/pveups_modules/incident_coordinator.py:75–105,171–183`

### Observation

The new pending-operation index significantly improves startup reconciliation.

However, targets with no current shared incident record continue to invoke historical manual-evidence discovery.

The legacy discovery function enumerates:

```
manual-operation-*.json
```

The admission process can repeat this work separately for independent units.

### Independent performance test

Configuration:

- 32 synthetic remote nodes.
- 1,000 completed historical manual journals.
- No existing per-target reservations for the current nodes.
- No actual transport.
- Instrumented operation-file reads.

| Scenario                  | Historical operation-file reads | Measured duration |
| ------------------------- | ------------------------------- | ----------------- |
| First utility poll        | 1,000                           | 0.041 s           |
| Subsequent utility poll   | 1,000                           | 0.034 s           |
| All nodes become eligible | **34,001**                      | **0.792 s**       |

A separate 3,000-record historical dataset produced repeated normal-poll discovery durations of approximately 65–75 ms.

These measurements were obtained on the audit computer. Slower appliance storage, larger journals and competing disk activity may produce materially different results.

### Impact

The initial shutdown opportunity can incur substantial synchronous filesystem work before dispatch.

This is particularly important because:

- The first eligible stage has an absolute cutoff.
- Runtime estimates may already be short.
- The monitor is responsible for observing other UPS feeds.
- Storage latency can increase during disturbances.

### Recommended correction

Introduce a durable, validated migration-completion or evidence-generation mechanism.

After historical evidence has been reconciled, ordinary polling should primarily consult current authoritative per-target state and the bounded pending index.

Preserve fail-closed behavior whenever historical evidence changes, the installation is restored or the authoritative state cannot be established.

Avoid introducing an unsafe permanent negative cache.

### Required benchmarks

| Historical journals | Current nodes |
| ------------------- | ------------- |
| 1,000               | 1, 16, 32     |
| 10,000              | 1, 16, 32     |
| 50,000              | 1, 16, 32     |

Measure polling latency, worker admission latency, operation-file reads, storage I/O and deadline consumption.

---

## M-11 — Retained runtime diagnostics silently truncate estimates above 24 hours

**Severity:** Medium\
**Classification:** Confirmed display limitation

### Source locations

- `src/pveups_modules/deadlines.py:241–290`
- `src/pveups-web.py:3815–3829`
- `docs/UPS-RUNTIME-COMPATIBILITY.md:13`

### Observation

The supported runtime telemetry contract accepts estimates up to 10,080 minutes.

The diagnostic conversion limits displayed remaining seconds to 86,400.

An otherwise valid retained estimate exceeding 24 hours is therefore represented by the same numerical value as a 24-hour estimate.

The browser presents the number as an ordinary duration.

### Impact

The timing panel can understate a large retained runtime estimate without indicating that the displayed value has been capped.

This does not change the delivery decision, but it can confuse administrators evaluating runtime behavior.

### Recommended correction

Either:

- Preserve the full supported diagnostic range, or
- Mark truncated values explicitly as `≥24 h`.

Use a human-readable hours/minutes representation for large values.

Ensure diagnostic formatting remains separate from execution authority.

---

## M-12 — Dashboard operation progress discards receiver-specific diagnostic detail

**Severity:** Medium\
**Classification:** Confirmed browser behavior

### Source locations

- `src/pveups_modules/delivery.py:20–42`
- `src/pveups_modules/operations.py:52–61`
- `src/pveups-web.py:3266–3267`
- `src/pveups-web.py:3833–3834`

### Observation

The newly added receiver diagnostics distinguish several support outcomes:

- Receiver busy.
- Receiver refusal.
- Receiver-recorded uncertainty.
- SSH failure or timeout.
- Generic ambiguous delivery.

The operation summary retains a result field.

The browser operation-progress component renders the node's state, while omitting the corresponding result detail.

### Independent browser reproduction

An isolated browser fixture returned:

```
State:  uncertain
Result: receiver request lock busy
```

Observed operation-progress text:

```
Automatic · finished
192.0.2.10 · 192.0.2.10
uncertain
```

The receiver-specific result did not appear in that component.

### Impact

An administrator investigating a failed automatic shutdown cannot distinguish the relevant transport diagnostics from this dashboard panel.

The classification of uncertainty remains appropriately conservative.

### Recommended correction

Display a bounded, sanitized diagnostic description beneath each affected node.

Preserve an explicit warning that an uncertain result requires independent verification.

Do not expose arbitrary receiver output, credentials or raw transport errors.

---

## L-02 — Source formatting

**Severity:** Low

`git diff --check 270e553 HEAD` reported:

```
src/pveups_modules/deadlines.py:291:
new blank line at EOF.
```

This has no identified operational impact.

Correct it during the next source change and regenerate the relevant integrity metadata through the standard build process.

---

# 7. Shutdown reliability and timing

## 7.1 Redundant UPS policies

The original H-05 reproduction was repeated using the same two-feed timeline.

| Time    | Feed A        | Feed B          |
| ------- | ------------- | --------------- |
| 100     | Low, 1 minute | Utility         |
| 105–165 | Low, 1 minute | Utility         |
| 170     | Low, 1 minute | Low, 10 minutes |

### Results

| Checkpoint   | Simulated final requests |
| ------------ | ------------------------ |
| First audit  | 1                        |
| Second audit | 0                        |
| Third audit  | **1**                    |

The policy-aware runtime correction now selects the surviving confirmed power path for the tested `all` configuration.

Relevant implementation:

- `src/pveups_modules/cluster.py:18–47`
- `src/pveups_modules/deadlines.py:104–201`

### Remaining acceptance gaps

- A redundant feed becoming unavailable rather than explicitly reporting battery.
- Alternating valid and invalid readings.
- Physically unequal power supply arrangements.
- Mixed `any` and `all` targets sharing the same UPS devices.
- Feed reassignment during an unresolved incident.
- Runtime oscillation around zero.

The application should continue to treat feed topology as explicit administrator-supplied configuration.

---

## 7.2 Maximum battery duration

Independent tests supplied valid battery readings above ordinary charge and runtime thresholds with a configured maximum battery duration.

The synthetic target dispatched once after satisfying the duration requirement.

An invalid output-source reading did not independently trigger shutdown.

Missing readings without preceding confirmed outage evidence did not independently trigger shutdown.

The maximum-duration policy remains dependent on continuous valid time evidence. Representative slow polling and repeated communication interruptions still require testing.

---

## 7.3 Controller-last execution

The independent three-node test produced:

```
Batch 1: remote A, remote B
Batch 2: controller-hosting node
```

The exclusive controller-hosting lease prevented the local node from joining the initial remote batch.

The separation remains sound in the tested scenario.

Physical completion of earlier hosts must be checked separately. Controller-last scheduling establishes request order.

---

## 7.4 Readiness retry windows

The separately bounded native retry behavior remains intact.

| Event                         | Synthetic time | Allocated cutoff  |
| ----------------------------- | -------------- | ----------------- |
| Initial eligible failure      | 100            | 136               |
| Before retry eligibility      | 144            | No new allocation |
| First eligible definite retry | 145            | 181               |
| Later attempt                 | 190            | No third attempt  |

The successful retry fixture produced one final accepted delivery marked as attempt two.

A transport-ambiguous result generated one attempted delivery and remained uncertain without automatic replay.

### Assessment

The distinction between a definite pre-send failure and an ambiguous post-send outcome remains a strong safety property.

---

## 7.5 Storage-pressure refusal interacts with stage expiration

**Classification:** Confirmed policy behavior requiring an operational decision.

I simulated insufficient incident-storage capacity during the first eligible poll.

Storage admission was restored 25 seconds later.

Observed outcome:

```
Initial eligibility: 100
Original deadline:   136
Capacity restored:   125
Remaining time:      11 seconds
Final requests:      0
Result:              expired
```

The controller correctly avoids issuing a request without durable evidence.

The subsequent nonrenewable stage policy also prevents the operation when the remaining time is insufficient for its required readiness and final request budgets.

### Recommendation

Preserve durable-intent requirements.

Provide prominent early capacity alarms, reserved operational headroom and explicit diagnostics explaining that protection may be unable to dispatch.

Validate whether temporary local resource-pressure refusal should consume the complete initial admission allocation under every supported emergency policy.

---

## 7.6 Cross-reboot deadline reconstruction

Location:

`src/pveups_modules/deadlines.py:66–101`

### Independent reconstruction

Starting persisted state:

```
Previous monotonic checkpoint: 100
Previous wall checkpoint:      1000
Battery cutoff:                200
Stage cutoff:                  136
```

New boot:

```
New monotonic time: 5
New wall time:       1020
```

Observed reconstructed values:

```
Battery cutoff: 85
Stage cutoff:   21
```

The original remaining budget was reduced by the intervening wall-clock interval.

A following simulated reboot with backward wall time expired both retained limits immediately.

### Assessment

The candidate implements the intended conservative reconstruction in these cases.

Real hardware introduces additional uncertainties:

- RTC drift.
- Incorrect boot-time wall-clock initialization.
- Delayed time synchronization.
- VM snapshot restoration.
- Hypervisor suspend and resume.
- Power interruption between evidence writes.

These remain mandatory acceptance scenarios for R-02.

---

# 8. Coordinated cluster shutdown

## 8.1 Late membership and final-barrier revalidation

Relevant locations:

- `src/pveups.py:1508–1581`
- `src/pveups.py:1935–1960`
- `src/pveups.py:1969–2043`
- `src/pveups_modules/cluster.py:1–17`

The candidate adds identity-aware cluster snapshots and revalidation.

My independent simulated two-node cases produced:

| Scenario                      | Hold     | Explicit Native fallback |
| ----------------------------- | -------- | ------------------------ |
| Successful guest verification | Dispatch | Dispatch                 |
| Guest remains active          | Held     | Fallback                 |
| Missing response              | Held     | Fallback                 |
| Verification exception        | Held     | Fallback                 |
| Late verification             | Held     | Fallback                 |
| Changed membership            | Held     | Fallback                 |
| Reduced battery budget        | Held     | Fallback                 |

The successful ordinary case performed two cluster preflight evaluations and four guest checks.

The original late-membership reproduction produced one preflight and continued dispatch. The current candidate withheld ordinary dispatch under Hold.

### Remaining policy question

Explicit Native fallback can still be selected after a changed cluster condition.

The administrator needs clear documentation of which degraded conditions the emergency selection authorizes.

The fallback should never be presented as a successful coordinated guest shutdown.

---

## 8.2 Quorum and HA

The cluster snapshot and external identity checks improve protection against membership drift.

Physical acceptance must establish behavior when:

1. Quorum changes during ordinary guest shutdown.
2. A member becomes unavailable during final verification.
3. Cluster membership changes while late dependencies are waiting.
4. HA configuration changes during execution.
5. A guest restarts after its earlier successful verification.
6. An enrolled host restarts and reports a different cluster relationship.
7. A controller restart interrupts the sequence.

No quorum override was performed.

The application should retain its single-controller architecture without adding an HA or Ceph dependency.

---

# 9. Receiver v2 ledger audit

The receiver changes represent one of the most significant improvements in this candidate.

### Principal source locations

- [src/pveups_modules/receiver_protocol.py:17–204](https://github.com/Ghost47Killer/localpve-ups/blob/7674d338bb1fd8405212cf0f625851ed21dae36e/src/pveups_modules/receiver_protocol.py#L17-L204)
- [tools/archive-receiver-ledger.py:44–204](https://github.com/Ghost47Killer/localpve-ups/blob/7674d338bb1fd8405212cf0f625851ed21dae36e/tools/archive-receiver-ledger.py#L44-L204)
- `tools/test-archive-receiver-ledger.py`
- `tools/verify-receiver-v2.py`

## 9.1 Capacity

| Property                  | Implemented value |
| ------------------------- | ----------------- |
| Active records            | 2,048             |
| Retired identities        | 65,536            |
| Maximum serialized ledger | 4 MiB             |
| Maximum request TTL       | 30 seconds        |
| Clock skew tolerance      | 5 seconds         |
| Minimum archival age      | 7 days            |

## 9.2 Independent maximum-capacity experiment

I constructed a disposable ledger with:

- 2,048 active accepted records.
- 65,536 distinct retired identities.
- A fake execution runner.
- No live receiver, systemd or physical transport.

### Measured results

| Measurement                    | Result          |
| ------------------------------ | --------------- |
| Serialized file size           | 2,504,740 bytes |
| Full-state save                | 182.7 ms        |
| Full-state read and validation | 56.3 ms         |
| Unexpected runner executions   | 0               |

The measured serialized ledger remained below its configured 4 MiB limit.

These are isolated filesystem timings and exclude slower host storage, actual SSH transport and physical callback execution.

## 9.3 Duplicate and collision handling

| Scenario                                                   | Observed response                |
| ---------------------------------------------------------- | -------------------------------- |
| Previously accepted active request with identical metadata | Accepted acknowledgment returned |
| Active identity with changed metadata                      | Refused                          |
| Retired identity with changed timestamp                    | Uncertain                        |
| Retired identity with previous clock value                 | Uncertain                        |
| New identity with full active ledger                       | Refused                          |
| Compaction exceeding retired capacity                      | Refused                          |

The original records remained intact after refused retirement due to exhausted permanent identity capacity.

The fake execution runner was never invoked during these scenarios.

### Assessment

The tested implementation preserves duplicate suppression across both active and retired identities.

Returning an uncertain outcome for a retired identity is conservative because the full historical result belongs to the separate archive.

An accepted acknowledgment remains evidence of receiver acceptance only. It cannot establish physical poweroff.

---

## 9.4 Explicit unresolved-record reconciliation

The independent fixture contained three historical records:

```
Accepted
Uncertain
Intent
```

Normal archival compacted the accepted record alone.

The two unresolved records were subsequently processed through the explicit reviewed archival path.

Each removed full record retained its permanent request identity.

Repeated requests using the original and modified timestamps returned uncertain without execution.

### Result

| Property                                                  | Assessment      |
| --------------------------------------------------------- | --------------- |
| Ordinary compaction excludes unresolved records           | PASS            |
| Explicit reviewed disposition preserves original evidence | PASS in fixture |
| Reviewed uncertain request becomes accepted               | No              |
| Retired request becomes executable                        | No              |
| Changed timestamps restore execution authority            | No              |
| Capacity exhaustion silently evicts identities            | No              |

The tested administrative disposition does not equate uncertainty with successful execution.

### Remaining operational concern

The administrative conclusion that no remote work remains pending needs independent host-side evidence.

A synthetic reviewed disposition cannot establish the actual state of a previously interrupted Proxmox operation.

---

## 9.5 Archive integrity and atomic replacement

The implementation verifies:

- Archive identity.
- Canonical content.
- Host association.
- Record eligibility.
- Reviewed disposition where applicable.
- Active and retired identity separation.
- Post-write readback.

The existing corrupted-archive and changed-record regressions passed.

The combined ledger replacement is a sound approach to avoiding an intentional gap between removing active evidence and preserving permanent duplicate suppression.

Actual filesystem interruption, storage exhaustion and host reboot during replacement remain unverified.

---

## 9.6 I-01 — Previous receiver reader compatibility

**Severity:** Informational\
**Operational significance:** High during migration planning

Independent compatibility test:

| Direction                                                                    | Result     |
| ---------------------------------------------------------------------------- | ---------- |
| Previous-format ledger read by current implementation                        | Successful |
| Current ledger containing retired identities read by previous implementation | Refused    |

Observed previous-reader result:

```
Refused: Invalid receiver record.
```

The refusal is preferable to silently forgetting retired identities.

However, once a schema-2 ledger containing retired identities exists, an older v2 implementation cannot be assumed to resume service against that ledger.

### Required migration documentation

- State the precise downgrade compatibility boundary.
- Preserve the original ledger and retirement evidence.
- Document the supported recovery path if a receiver binary is rolled back.
- Prohibit ledger deletion as an ordinary compatibility remedy.
- Verify that console recovery never reports a downgraded receiver as operational without checking its ability to process the retained state safely.

---

# 10. Installation, security and update recovery

## 10.1 Defensive security assessment

| Component           | Evidence                                      | Third audit assessment                                     |
| ------------------- | --------------------------------------------- | ---------------------------------------------------------- |
| Restricted SSH      | Receiver policy and transport regressions     | Fixture-verified                                           |
| Host-key pinning    | Enrollment and migration identity handling    | Representative installation pending                        |
| Sudo restrictions   | Existing receiver-policy tests                | Effective installed policy pending                         |
| Authentication      | Password, session and HTTPS browser tests     | Tested paths passed                                        |
| CSRF and Origin     | Existing authenticated browser regressions    | Tested paths passed                                        |
| TLS                 | Actual loopback HTTPS integration             | Installed certificate lifecycle pending                    |
| Credential handling | Existing configuration and sanitization tests | Defensive controls retained                                |
| Firewall            | Source comparison and generated-rule tests    | GitHub isolated validation passed, local namespace blocked |
| systemd isolation   | Effective-property fixtures                   | Live effective permissions pending                         |
| Receiver migration  | Filesystem and transaction rehearsals         | Installed two-console acceptance pending                   |
| Signed updates      | Verification and recovery fixtures            | Improved, live recovery pending                            |

The dedicated Debian controller, separate service identities, restricted management access and minimal Proxmox modifications remain appropriate design choices.

## 10.2 New effective controller-policy inspector

Relevant locations:

- `tools/verify-controller-effective.py:36–155`
- `tools/verify-controller-effective.py:156–239`
- `tools/test-controller-effective.py:13–60`

The new read-only inspector adds checks for installed unit properties, process credentials, reviewed source material and effective firewall comparison.

The four effective-policy fixture tests passed.

This improves release acceptance capability considerably.

The inspector must still be exercised against a representative installed appliance, including service restarts, configuration changes and actual effective runtime permissions.

---

## 10.3 Signed bootstrap upgrade

Relevant locations:

- `tools/provision-optional.py:285–329`
- `updates/browser-update.py:291–359`
- `docs/OPTIONAL-SERVICES.md:115–131`

The candidate adds a reviewed transition for existing signed maintenance installations.

The inspected code includes checks for consistency between:

- Existing installed identity.
- Release channel.
- Signed sequence.
- Installed verification source.
- Existing public signing trust.
- Expected maintenance service definition.

The optional-provisioning suite passed, including its bootstrap transition and idempotency fixture.

### Outstanding requirement

Demonstrate the actual upgrade on a disposable installation originating from the second audited checkpoint.

The acceptance record must establish that the existing public signing key, release sequence, channel and installed identity remain consistent throughout completion and interruption recovery.

No production signing keys were generated.

---

## 10.4 Signed update interruption recovery

Relevant locations:

- [updates/pveups-upgrade.py:185–376](https://github.com/Ghost47Killer/localpve-ups/blob/7674d338bb1fd8405212cf0f625851ed21dae36e/updates/pveups-upgrade.py#L185-L376)
- `updates/pveups-upgrade.py:550–580`
- `updates/browser-update.py:291–363`
- `tools/test-signed-update-recovery.py:54–159`

The new implementation adds substantial mechanisms missing from the previous audit:

- Persistent recovery plans.
- Managed file inventory verification.
- Durable phase recording.
- A write-in-progress fence.
- Explicit rollback.
- Detection of mixed or changed installation state.
- Startup firewall recovery handling.
- Pending-index invalidation.
- Committed activation recognition.

### Regression results

All seven signed-update recovery tests passed.

They cover:

1. Interruption at individual replacement boundaries.
2. Repeated rollback following partial restoration.
3. Already committed activation.
4. Firewall behavior during incomplete replacement.
5. Pending-index invalidation.
6. Unresolved manual-operation refusal.
7. Changed inventory and corrupted backup refusal.

### Assessment

The candidate has moved beyond process-local exception handling into a persistent transaction-recovery design.

The remaining limitation is the difference between controlled fixture interruption and actual power loss or service-manager restart.

R-04 remains an installed-system release gate.

---

## 10.5 Fresh installation and ordinary upgrades

Installer checksums, syntax checks, archived migration chains and current installation fixtures passed.

The pinned installer sources matched independently calculated hashes.

The following remain unverified:

- Fresh Debian 13 installation from an empty VM.
- Interrupted dependency installation.
- Failure while provisioning service identities.
- Partial installation followed by repair.
- Restoration of functional management access.
- Upgrade from existing deployed versions with retained evidence.
- Disk-full behavior during installer and rollback activity.

An installation passing its built-in self-test does not establish that these installed-system transitions succeed.

---

# 11. Architecture, storage and performance

## 11.1 Coordinator separation

The candidate now separates the previous coordinator responsibilities into dedicated authoring modules.

| Module                    | Responsibility                                                 |
| ------------------------- | -------------------------------------------------------------- |
| `incident_storage.py`     | Durable reservations, target evidence and capacity checks      |
| `incident_recovery.py`    | Utility recovery and previous-operation handling               |
| `incident_admission.py`   | Independent units, leases and ordered admission                |
| `incident_evidence.py`    | Historical evidence discovery and migration                    |
| `incident_coordinator.py` | Manual and automatic orchestration                             |
| `operations.py`           | Journals, ownership and pending-operation reconciliation       |
| `deadlines.py`            | Runtime estimates, stage allocations and reboot reconstruction |
| `runtime_clock.py`        | Shared wall, monotonic and sleep providers                     |

The separation is an improvement over the previous 708-line coordinator.

The deployment model still assembles isolated pinned runtime files. This maintains compatibility with the existing installation approach.

### Remaining architectural concerns

- Historical evidence discovery remains coupled to live admission.
- Some execution paths depend on shared functions introduced by runtime assembly.
- Controller authorization, reservations and outage eligibility remain distributed across several state representations.
- Fixed transport-window constants influence configuration validity in multiple components.
- Diagnostics and execution logic can diverge unless their shared contract is tested.

There is no compelling reason to introduce a distributed database, message broker, additional controller or HA framework.

---

## 11.2 Pending-operation index performance

Relevant locations:

- `src/pveups_modules/operations.py:131–210`
- `src/pveups_modules/operations.py:234–343`

The implementation limits the pending index to 4,096 operations.

### Independent benchmark

A disposable state directory contained:

- 3,000 completed automatic journals.
- 3,000 completed manual journals.
- No physical operations.

| Operation                                   | Duration |
| ------------------------------------------- | -------- |
| Initial automatic historical reconciliation | 72.3 ms  |
| Subsequent indexed automatic reconciliation | 0.1 ms   |
| Ordinary missing-target legacy discovery    | 74.7 ms  |
| Repeated missing-target legacy discovery    | 64.4 ms  |

The startup index produces a substantial improvement.

M-10 demonstrates why equivalent attention is needed in normal polling and first-time admission.

### Pending-index safety

The existing regressions successfully exercised:

- Initial migration to indexed operation discovery.
- Indexed restart.
- Interrupted manual operation.
- Corrupted pending marker.
- Intent before journal publication.
- Active ownership exclusion.

The pending index remains a recovery optimization. Current per-target reservations must continue to act as independent authoritative safety evidence.

---

## 11.3 Ownership lifecycle

The incident compaction implementation now incorporates verified inactive ownership records.

Relevant locations:

- `tools/archive-incident-evidence.py:297–315`
- `tools/archive-incident-evidence.py:354–375`

The ownership lifecycle regression passed.

The earlier unconditional ownership-file growth concern is materially reduced when administrators perform supported compaction.

The appliance still requires a documented operational retention and evidence-management schedule.

---

## 11.4 Long-duration operation

The current tests do not justify a claim of continuous production stability.

Outstanding measurements include:

- Resident memory.
- Peak memory.
- File descriptor count.
- Thread growth.
- Pending-worker count.
- SQLite WAL behavior.
- Queue saturation.
- Journal and archive growth.
- Available filesystem inodes.
- Monitoring interval jitter.
- Startup and failure recovery latency.

I completed representative capacity and historical-inventory benchmarks. I did not complete a multi-day or multi-week appliance soak.

---

# 12. Website audit

## 12.1 Independent browser execution

The application was exercised through HTTPS using Chromium and the current application web source with synthetic broker responses.

The independent layout extension exercised both themes at:

- 390-pixel width.
- 1,360-pixel width.

The following sections were included:

| Section                       | Result |
| ----------------------------- | ------ |
| Dashboard                     | PASS   |
| UPS telemetry                 | PASS   |
| Protection and node inventory | PASS   |
| Policies                      | PASS   |
| Testing                       | PASS   |
| Events                        | PASS   |
| History                       | PASS   |
| Settings                      | PASS   |

The tested layouts remained reachable without detected horizontal document overflow or the tested sticky-header obstruction.

This was functional browser and DOM validation. It does not represent exhaustive visual accessibility certification across browser engines or physical mobile devices.

## 12.2 Authentication, stale data and recovery

The current browser regression passed its scenarios involving:

- Authenticated HTTPS.
- Browser wall-clock skew.
- Genuine stale telemetry.
- Missing readings.
- Broker failure.
- Broker recovery.
- Stopped monitoring.
- Session expiration.

The distinction between missing readings and stopped monitoring remains valuable.

## 12.3 Shutdown double-submission prevention

The previous independent double-click fixture was repeated against the current web source.

The final confirmation control was activated twice in immediate succession, followed by reloading the result page.

Observed result:

```
Manual broker calls: 1
```

The one-use session-bound result fixture also retained the expected behavior.

This confirms the tested double-click and refresh handling.

Server-side incident authorization remains necessary for separate tabs and interrupted browser requests.

## 12.4 Deadline and startup diagnostics

A separate independent browser fixture submitted synthetic diagnostic data.

Observed output:

```
Battery estimate: 90 s
Positive limit:   90 s
Stage limit:      15 s
Startup evidence reconciliation: 1.234 s
```

The timing data reached the displayed DOM correctly.

The two remaining presentation findings are M-11 and M-12.

### Recommended usability improvements

1. Clearly distinguish an expired dispatch allocation from exhausted physical battery runtime.
2. Explain the reason an automatic operation was deferred.
3. Display the sanitized receiver-specific outcome.
4. Explain how redundant assignments affect effective runtime.
5. Display capacity warnings before the controller reaches admission refusal.
6. Show when a configured coordinated deadline cannot accommodate the required phases.
7. Continue warning that an accepted request does not verify physical poweroff.

---

# 13. Comparison with the reference project

The reference project was independently recloned.

| Property                  | Reference                                                                                        |
| ------------------------- | ------------------------------------------------------------------------------------------------ |
| Repository                | [ffind-dev/pve-ups](https://github.com/ffind-dev/pve-ups)                                        |
| Reviewed reference commit | [`9a2dcb3e`](https://github.com/ffind-dev/pve-ups/tree/9a2dcb3e4895d9e768cb2a04ff5a42a0df9e9dd9) |
| Reference version         | v4.6.0                                                                                           |

The reference has advanced since the earlier comparison with v4.5.1.

This comparison is based principally on the reference project's current documented capabilities and architecture. It is not a separate comprehensive security audit of that repository.

## 13.1 Meaningful feature comparison

| Capability                        | UPS Control candidate                          | Reference project                 | Recommendation                            |
| --------------------------------- | ---------------------------------------------- | --------------------------------- | ----------------------------------------- |
| Standard network UPS monitoring   | Implemented                                    | Implemented                       | Retain current architecture               |
| Vendor-specific MIB support       | Limited to current reviewed telemetry contract | Broader documented support        | Add only with validated hardware evidence |
| USB and serial UPS support        | Outside present standard-SNMP model            | Through NUT                       | Optional future feature                   |
| Restricted receiver execution     | Central design feature                         | Different implementation approach | Preserve current isolation goals          |
| Explicit incident reservations    | Substantial implementation                     | Different operational model       | Continue hardening current implementation |
| Outage simulation                 | Implemented                                    | Implemented                       | Expand timing realism                     |
| Recorded outage replay            | Incomplete                                     | Documented capability             | Valuable future improvement               |
| Historical telemetry              | Implemented and optimized                      | Available                         | Retain bounded storage                    |
| Notification destinations         | Optional controlled services                   | Broader documented support        | Expand only when justified                |
| Read-only status API              | Pending broader functionality                  | Available                         | Consider authenticated, restricted access |
| Configuration export/import       | Incomplete                                     | Available                         | Valuable for recovery                     |
| Scheduled connectivity self-tests | Limited                                        | Documented capability             | Useful operational addition               |
| UPS output shutdown               | Outside current model                          | Optional NUT feature in v4.6.0    | Defer                                     |

Reference documentation:

- `README.md:8–40`
- `README.md:325–365`

## 13.2 Most valuable remaining gaps

### Priority 1 — Verified hardware compatibility

The reference supports more UPS telemetry sources.

For this application, the immediate requirement is confidence in supported hardware, especially how runtime estimates behave near depletion.

Prioritize verified Eaton 5PX observations and firmware-specific telemetry records over rapid addition of untested vendor support.

### Priority 2 — Recorded outage replay

The current simulator and historical telemetry provide a useful foundation.

A recorded incident timeline containing:

- Telemetry.
- Effective configuration.
- Target eligibility.
- Stage allocations.
- Readiness results.
- Delivery outcomes.
- Recovery boundaries.

would materially improve independent troubleshooting.

Recorded observations must remain distinguishable from a newly simulated execution.

### Priority 3 — Recoverable configuration export

A reviewed configuration export and restoration mechanism would improve appliance replacement and disaster recovery.

It should preserve relevant identity and incident relationships while protecting credentials and avoiding accidental restoration of obsolete authorization.

### Priority 4 — Scheduled non-destructive connectivity verification

Periodic verification can discover failed enrollment, changed host identity and unavailable monitoring before an actual outage.

This should remain read-only and resource-bounded.

## 13.3 Features that should not be added solely for parity

I do not recommend introducing:

- A mandatory NUT server.
- An HA controller dependency.
- Ceph.
- Forced quorum management.
- Mandatory external notification infrastructure.
- Additional privileged Proxmox agents.
- Automatic UPS outlet power cycling.
- An unauthenticated management API.

The existing isolated, single-controller design remains appropriate for the project's stated objectives.

---

# 14. Production readiness assessment

| Area                                | Assessment                                          | Principal reason                                                                                 |
| ----------------------------------- | --------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| Feature implementation completeness | **Advanced development candidate**                  | Major functional components are implemented                                                      |
| Shutdown reliability                | **Not ready**                                       | H-07 and H-08 can suppress expected shutdown behavior                                            |
| Security                            | **Conditional, installed verification outstanding** | Defensive controls and regressions are present, effective deployment evidence remains incomplete |
| Installation and migration          | **Not ready**                                       | Real appliance and receiver transaction acceptance pending                                       |
| Update and rollback safety          | **Improved, not approved**                          | Persistent recovery implementation exists, physical interruption validation pending              |
| Architecture and maintainability    | **Improved**                                        | Successful coordinator extraction and deterministic assembly                                     |
| Performance and scalability         | **Partially ready**                                 | History and indexed startup perform well, repeated live evidence scans remain                    |
| Website usability                   | **Generally functional**                            | Browser regressions pass, diagnostic presentation needs improvement                              |
| Receiver ledger                     | **Strong fixture results**                          | Capacity and duplicate behavior verified, installed lifecycle outstanding                        |
| Overall production readiness        | **NO-GO**                                           | Unresolved shutdown defects and mandatory operational gates                                      |

---

# 15. Mandatory release blockers

## P0 — Correct before advancing toward physical shutdown acceptance

| Priority | Work                                          | Acceptance criterion                                                                  |
| -------- | --------------------------------------------- | ------------------------------------------------------------------------------------- |
| P0.1     | Fix H-07 runtime quantization transitions     | Zero-to-positive sequences retain an appropriate first dispatch opportunity           |
| P0.2     | Fix H-08 coordinated minimum deadline         | Every supported deadline has a feasible, clearly defined execution path               |
| P0.3     | Preserve all prior shutdown corrections       | Existing and independent H-01 through H-06 scenarios remain successful                |
| P0.4     | Address M-10 evidence discovery               | Demonstrate bounded polling and admission under representative historical inventories |
| P0.5     | Validate temporary resource refusal semantics | Storage pressure cannot silently undermine the intended emergency policy              |
| P0.6     | Add deterministic negative regressions        | New defects fail before correction and pass afterward                                 |
| P0.7     | Repeat independent exact-commit verification  | Both GitHub events and independent local suites pass                                  |

## P1 — Complete before production release approval

| Priority | Work                                                                     |
| -------- | ------------------------------------------------------------------------ |
| P1.1     | Installed receiver migration, rollback and removal acceptance            |
| P1.2     | Signed update interruption and boot-recovery acceptance                  |
| P1.3     | Existing trusted bootstrap transition with key and sequence preservation |
| P1.4     | Effective SSH, sudo, firewall and service-isolation validation           |
| P1.5     | Representative physical UPS runtime compatibility                        |
| P1.6     | Controlled coordinated-cluster acceptance                                |
| P1.7     | Receiver ledger lifecycle under installed-system interruption            |
| P1.8     | Controller reboot and wall-clock discontinuity acceptance                |
| P1.9     | Long-duration performance and reliability soak                           |
| P1.10    | Explicit owner release approval                                          |

## P2 — Recommended improvements

- Correct the browser diagnostic truncation.
- Expose bounded receiver rejection and timeout details.
- Improve effective deadline explanations.
- Add outage replay.
- Add safe configuration export and restoration.
- Evaluate scheduled read-only connectivity verification.
- Improve historical evidence administration.
- Maintain vendor-specific hardware acceptance records.
- Resolve the remaining source formatting issue.

---

# 16. Recommended permanent regression additions

The following additional cases should become part of the repository's permanent regression suite.

## Runtime quantization

```
test_zero_then_one_before_threshold_confirmation
test_zero_then_one_then_zero
test_one_zero_one_preserves_positive_hard_limit
test_zero_runtime_deferral_before_initial_admission
test_zero_runtime_normal_status_multiple_confirmations
test_alternating_quantized_runtime_with_redundant_feeds
test_zero_runtime_after_same_boot_restart
```

## Coordinated shutdown

```
test_configured_minimum_deadline_is_executable
test_minimum_deadline_with_nonzero_preflight_latency
test_minimum_deadline_with_late_dependency_group
test_short_deadline_hold_reports_no_guest_attempt
test_short_deadline_native_requires_explicit_authorization
test_membership_change_before_late_group
test_ha_change_during_final_revalidation
test_final_verification_budget_contraction
```

## Storage and historical scalability

```
test_missing_target_discovery_does_not_rescan_every_poll
test_independent_admission_bounds_historical_file_reads
test_32_nodes_with_large_historical_inventory
test_capacity_recovers_after_initial_admission_refusal
test_pending_index_recovery_after_snapshot_restoration
test_operation_owner_reclamation_after_interrupted_compaction
```

## Receiver ledger

```
test_2048_active_and_65536_retired_simultaneously
test_retired_identity_after_clock_rollback
test_retired_identity_with_changed_request_metadata
test_full_retirement_capacity_preserves_active_ledger
test_previous_reader_refuses_retirement_schema
test_interrupted_atomic_ledger_retirement
test_reviewed_uncertainty_never_becomes_acceptance
```

## Browser diagnostics

```
test_dashboard_displays_sanitized_receiver_reason
test_retained_runtime_above_24_hours
test_deadline_panel_mixed_generation
test_deadline_panel_reboot_and_clock_change
test_double_submission_across_two_authenticated_tabs
test_expired_stage_distinct_from_exhausted_battery
```

Existing tests should remain intact. New tests should use injected clocks, fake transports and disposable state trees.

---

# 17. Remaining physical and long-duration acceptance requirements

The candidate's `docs/NEXT-AUDIT-CHECKPOINT.md:31–46` correctly identifies the remaining separation between implementation progress and production acceptance.

## 17.1 Physical UPS acceptance

Use a separately authorized and isolated test installation.

Record:

- UPS model.
- Firmware version.
- Network management card.
- SNMP version and telemetry mapping.
- Configured polling interval.
- Load and battery condition.
- Time synchronization.
- Actual reported runtime progression.
- Low and depleted status transitions.
- Zero-to-one-minute transitions.
- Utility restoration behavior.
- Redundant-feed behavior.
- Controller and receiver availability.

Do not infer supported hardware certification from the generic RFC 1628 fixture results.

## 17.2 Installed receiver migration acceptance

Require separately authorized disposable controller and host consoles.

Verify:

- Original v1 operating state.
- Maintenance exclusion.
- Migration transaction.
- Interrupted preparation.
- Interrupted staging.
- Interrupted configuration publication.
- Explicit rollback.
- Receiver restart.
- Controller restart.
- Ledger preservation.
- Effective installed receiver authorization.
- Final maintenance resolution.

## 17.3 Signed-update recovery acceptance

Use disposable VM snapshots and independently controlled interruption points.

Verify continuity across:

- Preparation.
- Recovery-plan publication.
- File replacement.
- Service activation.
- Failed activation.
- Committed activation.
- Rollback.
- Repeated rollback.
- Boot-time recovery.
- Restoration of configuration and authoritative evidence.

Record the installed signing identity and release sequence before and after each test.

## 17.4 Long-duration monitor soak

I recommend a minimum seven-day representative synthetic soak, followed by a longer operational pilot before production approval.

Suggested workload:

| Parameter             | Suggested coverage                               |
| --------------------- | ------------------------------------------------ |
| UPS devices           | 1, 4 and 16                                      |
| Proxmox targets       | 1, 8 and 32                                      |
| Polling               | Supported minimum and ordinary configuration     |
| History               | Enabled at maximum supported retention           |
| Notifications         | Enabled and unavailable transport scenarios      |
| Historical operations | Small and large retained inventories             |
| Outages               | Repeated synthetic partial and complete outages  |
| Restarts              | Controlled monitor and worker restart fixtures   |
| Resource pressure     | Controlled low-space and inode-pressure fixtures |

Capture:

- RSS and peak memory.
- CPU use.
- Open descriptors.
- Thread counts.
- Polling jitter.
- Dispatch admission latency.
- Evidence growth.
- History database and WAL sizes.
- Queue depth.
- Startup reconciliation times.
- Deadline-expiration reasons.

No real power-changing transport is required for this soak.

---

# 18. Final recommendation

| Decision                                                      | Recommendation               |
| ------------------------------------------------------------- | ---------------------------- |
| Continue development on the current branch                    | **Yes**                      |
| Recognize substantial remediation progress                    | **Yes**                      |
| Accept the current exact-commit CI results                    | **Yes**                      |
| Accept deterministic assembly and installer pins              | **Yes**                      |
| Accept the original concurrency fixes                         | **Yes, within tested scope** |
| Accept present maximum-capacity history performance           | **Yes**                      |
| Accept incident archive compaction at fixture level           | **Yes**                      |
| Accept receiver ledger duplicate suppression at fixture level | **Yes**                      |
| Approve all runtime quantization behavior                     | **No**                       |
| Approve all supported coordinated deadlines                   | **No**                       |
| Approve installed receiver migration                          | **No**                       |
| Approve production signed-update recovery                     | **No**                       |
| Merge PR #7                                                   | **No**                       |
| Promote the release channel                                   | **No**                       |
| Declare production readiness                                  | **No**                       |

## Overall conclusion

The 17 corrective commits represent meaningful engineering progress. The shared incident architecture is better organized, the prior archival defect is corrected, the regression suite is reproducible again, and the receiver ledger provides substantially stronger historical duplicate protection.

The remaining primary concern is shutdown availability.

**H-07 demonstrates that a plausible zero-to-one-minute UPS runtime transition can still prevent the first shutdown attempt. H-08 demonstrates that the application accepts coordinated deadline configurations that cannot initiate their intended ordinary guest shutdown sequence.**

Both defects were reproduced independently despite successful exact-commit GitHub Actions regressions and a passing 86-test release suite.

The appropriate next milestone is to correct those two defects, bound legacy historical discovery, preserve the successful remediation results and obtain representative installed-system acceptance.

**Commit `7674d338bb1fd8405212cf0f625851ed21dae36e` should remain a development checkpoint. The third independent audit does not grant production release approval.**
