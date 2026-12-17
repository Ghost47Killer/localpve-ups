# UPS Control / PVEUPS — Independent pre-release audit

**Recommendation: Keep PR #7 in draft. Address the High-severity reliability findings before physical shutdown acceptance testing.**

| Audit item                    | Verified result                                                                                          |
| ----------------------------- | -------------------------------------------------------------------------------------------------------- |
| Repository                    | [Ghost47Killer/localpve-ups](https://github.com/Ghost47Killer/localpve-ups)                              |
| Branch                        | `dev/v1.0.3-reliability`                                                                                 |
| Checkpoint                    | [`5b19a65`](https://github.com/Ghost47Killer/localpve-ups/tree/5b19a65b5e24547b8796d5abfd71298f0b8bcf07) |
| Development commits           | 43                                                                                                       |
| Changed files                 | 70                                                                                                       |
| Diff relative to main         | 9,770 additions, 260 deletions                                                                           |
| Application modifications     | None                                                                                                     |
| Working tree after testing    | Clean                                                                                                    |
| Physical shutdown commands    | None                                                                                                     |
| Deployment or release changes | None                                                                                                     |

The branch represents substantial progress toward a reliable shutdown controller. Durable intent recording, conservative handling of ambiguous delivery, improved configuration validation, filesystem locking and deterministic runtime assembly are particularly valuable.

However, the independent tests reproduced failures involving concurrent operations, outage recovery, historical telemetry and operation retention that the passing regression suite does not adequately cover.

**Scope qualification:** I performed a defensive architecture and reliability assessment, reviewed documented security controls and ran their existing regression tests. This is a partial independent audit. I cannot claim exhaustive line-by-line verification of every application file and document, independent offensive vulnerability discovery, or physical appliance validation.

---

## 1. Executive findings

| ID   | Severity | Finding                                                                         | Evidence                            |
| ---- | -------- | ------------------------------------------------------------------------------- | ----------------------------------- |
| H-01 | High     | A busy target delays unrelated automatic shutdown targets                       | Reproduced                          |
| H-02 | High     | An unrelated automatic worker prevents outage recovery and rearming             | Reproduced                          |
| H-03 | High     | Manual and automatic operations can independently dispatch to the same target   | Reproduced with simulated transport |
| H-04 | High     | Automatic journal retention removes unresolved operation evidence               | Reproduced                          |
| M-01 | Medium   | Historical telemetry queries time out at supported storage capacity             | Reproduced                          |
| M-02 | Medium   | Restarted monitor can make an interrupted operation appear active               | Reproduced                          |
| M-03 | Medium   | Coordinated shutdown regression permits an incomplete verification sequence     | Reproduced assertion gap            |
| M-04 | Medium   | Configured history retention substantially exceeds effective retention at scale | Quantified                          |
| L-01 | Low      | Runtime assembly increases maintenance and integration complexity               | Architecture review                 |

No Critical defect was confirmed within the completed assessment. This does not establish the absence of Critical security or operational defects.

---

# 2. Regression test results

I executed the applicable non-privileged regression workflow steps from `.github/workflows/lab-regression.yml`, including the current application, archived compatibility tests and Chromium integration tests.

| Test category                                           | Result  |
| ------------------------------------------------------- | ------- |
| Source and installer checksums                          | PASS    |
| Notification queue                                      | PASS    |
| Notification worker                                     | PASS    |
| Notification agent                                      | PASS    |
| Optional-service provisioning fixtures                  | PASS    |
| Receiver protocol                                       | PASS    |
| Receiver v2 integration                                 | PASS    |
| Receiver migration                                      | PASS    |
| Receiver transaction                                    | PASS    |
| Receiver migration filesystem adapter                   | PASS    |
| Receiver v2 policy                                      | PASS    |
| Controller maintenance                                  | PASS    |
| Controller maintenance review                           | PASS    |
| Receiver migration rehearsal                            | PASS    |
| Historical telemetry                                    | PASS    |
| Signed-release primitives                               | PASS    |
| Browser update                                          | PASS    |
| Updater launcher                                        | PASS    |
| Current installer self-tests                            | PASS    |
| Release regression suite — 80 tests                     | PASS    |
| Removal regression suite — 12 tests                     | PASS    |
| Archived installer compatibility                        | PASS    |
| Embedded source parity                                  | PASS    |
| Legacy SNMP migration                                   | PASS    |
| Dedicated browser probe migration                       | PASS    |
| Archived browser migrations and themes                  | PASS    |
| Current authenticated HTTPS browser integration         | PASS    |
| Deterministic module assembly check                     | PASS    |
| Firewall validation inside disposable network namespace | BLOCKED |
| Privileged archived installer refusal invocation        | SKIPPED |

The firewall rules were generated, but the environment prevented creation of the isolated network namespace and lacked the required nftables executable. I did not apply firewall rules to the host.

Browser integration used the available Playwright 1.62.0 installation with Chromium. The workflow specifies Playwright 1.51.0, so this was not an identical browser dependency environment.

The successful regressions are consistent with the reported GitHub Actions results. They do not cover all of the independent scenarios below.

---

# 3. Confirmed High-severity findings

## H-01 — One busy target delays unrelated automatic shutdowns

**Severity:** High\
**Status:** Reproduced

### Locations

- `src/pveups.py:1780–1803` — `acquire_targets`
- `src/pveups.py:1940–1948` — `launch_automatic`
- `src/pveups.py:2609–2629` — `scoped_automatic_step`
- `tools/test-release.py:530–541` — existing overlapping-lock test

### Observation

The controller acquires locks for the complete selected target batch. Failure to acquire any target lock causes the entire acquisition to be abandoned.

### Independent reproduction

Using temporary state directories and two synthetic independent nodes:

1. Hold node A's operation lease.
2. Request leases for A and B together.
3. Observe that the batch is rejected.
4. Request B's lease independently.

Observed result:

```
A busy: batch refused, B independently available
```

A second test exercised the automatic scheduling path during a simulated manual operation and confirmed that no automatic dispatch occurred while A was busy.

### Impact

A lengthy manual operation against one node can delay another independent node during a genuine battery emergency.

The delay becomes especially important when the second node has a different UPS assignment or less remaining runtime.

### Recommended remediation

Partition automatic scheduling into independently dispatchable units:

- Independent remote nodes.
- Indivisible coordinated clusters.
- Explicitly ordered dependency stages.
- Exclusive local-controller operations.

Defer only those units whose required leases cannot be obtained, while preserving stage dependencies and controller-host exclusion.

### Acceptance test

A manual operation on A must leave an independently eligible B dispatchable during the same polling cycle.

---

## H-02 — Global worker activity suppresses unrelated outage recovery

**Severity:** High\
**Status:** Reproduced

### Locations

- `src/pveups.py:2609–2612`
- `src/pveups_modules/scoped_planner.py:24,60`
- `src/pveups_modules/decision.py:68–105`

### Observation

Recovery blocking is determined using the presence of pending automatic work globally.

That value is passed into the individual node and coordinated-cluster recovery state machines.

### Independent reproduction

The test used two nodes with separate UPS assignments and the legacy two-sample recovery requirement.

| Poll | UPS A                  | Unrelated worker pending | A selected |
| ---- | ---------------------- | ------------------------ | ---------- |
| 1    | Low battery            | No                       | Yes        |
| 2    | Utility restored       | Yes                      | No         |
| 3    | Utility restored       | Yes                      | No         |
| 4    | New low-battery outage | No                       | **No**     |

The first outage remained latched through the two otherwise valid recovery readings.

### Impact

A legitimate second outage can be suppressed because another node's operation was still running during the recovery interval.

This undermines independent UPS protection.

### Recommended remediation

Track pending operations by affected scope.

Recovery should be blocked only for:

- The target participating in an unresolved operation.
- Its coordinated cluster, where applicable.
- Explicitly documented dependency relationships.

Store the participating target identities on pending worker records.

### Acceptance test

A completed node must be able to satisfy its recovery policy while an unrelated node remains busy, then respond to a second outage.

---

## H-03 — Manual and automatic dispatch lack shared incident reconciliation

**Severity:** High\
**Status:** Reproduced with simulated transport

### Locations

- `src/pveups.py:1940–1979` — automatic dispatch
- `src/pveups.py:2161–2177` — manual operation
- `src/pveups.py:2609–2636` — automatic incident handling
- `src/pveups_modules/scoped_planner.py:11–42`

### Observation

The current leases prevent simultaneous operations against the same target.

The manual and automatic paths maintain separate operation records. In the tested scenario, completion of a manual operation did not establish a corresponding automatic outage latch.

### Independent reproduction

Using fake delivery callbacks:

1. Start a manual operation against A.
2. Inject a low-battery poll while its lease is held.
3. Return a simulated accepted manual outcome.
4. Release the manual lease.
5. Inject the next low-battery poll.

Observed dispatch trace:

```
manual     [192.0.2.1]
automatic  [192.0.2.1, 192.0.2.2]
```

No real transport was invoked.

### Impact

The same node can receive a second dispatch attempt during the same outage.

The physical consequence depends on receiver availability and the state of the first shutdown. The test establishes duplicate controller scheduling, not two completed physical shutdowns.

Receiver request-level deduplication alone cannot guarantee incident-level deduplication when separate operations have different request identities.

### Recommended remediation

Introduce a shared per-target delivery record containing:

- Enrollment identity.
- Operation identity.
- Outage identity.
- Initiating mode.
- Delivery classification.
- Recovery state.
- Explicit operator resolution when necessary.

Consult this record under the target lease immediately before dispatch.

Define how manually accepted and ambiguous operations interact with subsequent automatic protection.

---

## H-04 — Retention removes unresolved operation evidence

**Severity:** High\
**Status:** Reproduced

### Locations

- `src/pveups.py:1926–1937` — automatic journal pruning
- `src/pveups.py:1954–1959` — incident retention
- `src/pveups_modules/scoped_planner.py:11–12,34–39`
- `tools/check-controller-maintenance.py:89–109`

### Observation

Automatic incidents are limited to the latest 20 records.

The journal pruning process retains records present in that history and currently pending worker operations. Unresolved historical records do not receive separate durable retention in the tested path.

### Independent reproduction

Using a private temporary state directory:

1. Create an automatic operation with an uncertain delivery result.
2. Preserve its incident ID in a node scope.
3. Generate 20 subsequent synthetic operations.
4. Inspect the first operation's journal, incident history and scope reference.

Observed result:

```
Original journal exists:       True
Original delivery state:       uncertain

After operation 21:
Original journal exists:       False
Original retained in history:  False
Original scope reference:      True
```

### Impact

The controller can retain a delivery latch whose supporting operation evidence has been removed.

Consequences include:

- Incomplete operator diagnostics.
- Orphaned incident references.
- Loss of evidence needed to reconcile uncertain operations.
- Reduced assurance during maintenance review.

The test confirms evidence loss. It does not establish that a live maintenance operation was incorrectly permitted.

### Recommended remediation

Separate bounded display history from authoritative unresolved operation storage.

Never automatically discard records that are:

- Running.
- Interrupted.
- Uncertain.
- Referenced by an active delivery latch.
- Awaiting administrative resolution.

Define explicit reconciliation and archival procedures, along with a safe capacity-exhaustion policy.

---

# 4. Confirmed Medium-severity findings

## M-01 — Historical telemetry queries fail at supported capacity

**Severity:** Medium\
**Status:** Reproduced

### Locations

- `src/pveups_modules/history.py:8–11,46–56,76–93`
- `src/pveups.py:2749–2780`
- `src/pveups-web.py:1511–1519`
- `tools/test-history.py`

### Independent reproduction

A disposable SQLite database was populated with 16 synthetic UPS addresses and 256,000 one-minute samples, using the application's history storage implementation.

The configured global retention limit reduced the dataset to 250,000 records.

SQLite version was 3.53.1.

| Requested history | Existing implementation  |
| ----------------- | ------------------------ |
| 24 hours          | Interrupted after 1.00 s |
| 7 days            | Interrupted after 1.00 s |
| 30 days           | Interrupted after 1.00 s |
| 90 days           | Interrupted after 1.00 s |

The exception was:

```
sqlite3.OperationalError: interrupted
```

The query plan selected an expensive join between the original samples and the aggregation result.

### Independent alternative experiment

I evaluated an equivalent indexed timestamp-selection query in the temporary harness, retaining the latest actual sample from every bucket.

| Window   | Returned samples | Approximate duration |
| -------- | ---------------- | -------------------- |
| 1 hour   | 61               | 2.1 ms               |
| 6 hours  | 361              | 2.4 ms               |
| 24 hours | 721              | 3.1 ms               |
| 7 days   | 721              | 5.6 ms               |
| 30 days  | 262              | 6.3 ms               |
| 90 days  | 88               | 6.6 ms               |

All returned timestamps matched an independently calculated expected dataset.

These measurements are environment-specific.

### Impact

The historical dashboard can become unusable as the database reaches its intended capacity.

The existing query timeout is a useful resource safeguard and should remain in place.

### Recommended remediation

- Use indexed primary-key lookups for selected timestamps.
- Test all six supported history windows at maximum capacity.
- Include uneven sampling, missing readings and multiple addresses.
- Preserve the query execution budget.

---

## M-02 — Interrupted automatic operation can appear active after restart

**Severity:** Medium\
**Status:** Reproduced

### Locations

- `src/pveups.py:2652–2654`
- `src/pveups.py:3302–3315`
- `src/pveups.py:3342–3351`
- `src/pveups_modules/operations.py:50–58`
- `src/pveups-web.py:3766`

### Observation

Automatic operation activity is inferred using the monitor-wide lock.

A newly started monitor can hold this lock even when the worker responsible for a previously recorded running operation no longer exists.

### Independent reproduction

A simulated unfinished operation was inspected under two conditions:

```
New idle monitor holds lock: running
No monitor holds lock:      interrupted_or_unknown
```

### Impact

After a crash and restart, an operator may see a stale running operation without a corresponding active worker.

The browser wording “Last reported running” partially mitigates the presentation problem, although the underlying classification remains ambiguous.

### Recommended remediation

Attach monitor-instance identity and worker ownership to each running journal.

On startup, reconcile unfinished operations from earlier instances into an interrupted or uncertain state without replaying commands.

---

## M-03 — Coordinated shutdown regression has a false-positive gap

**Severity:** Medium\
**Status:** Reproduced test-coverage deficiency

### Locations

- `tools/test-release.py:419–435`
- `src/pveups.py:1514–1559`

### Observation

The coordinated barrier regression verifies several useful conditions, including ordinary-node verification before late-node dispatch and final power dispatch ordering.

Its principal assertions can still pass with the final all-node verification removed from the observed event sequence.

### Independent reproduction

The actual implementation produced an event sequence equivalent to:

```
Request A
Verify A
Request B
Verify B
Verify A
Verify B
Power callback
```

A reduced trace containing only:

```
Request A
Verify A
Request B
Verify B
Power callback
```

also satisfied the existing ordering assertions.

An additional independent negative test returned a failed final verification. The current implementation correctly withheld the simulated power callback.

### Impact

A future regression that removes the final verification barrier could escape this test.

The current barrier implementation passed the independent negative test.

### Recommended remediation

Assert distinct verification phases and add cases for:

- A guest restarting after its first successful verification.
- Final verification failure.
- Missing verification responses.
- A final verification completing after the deadline.
- Different hold and explicitly authorized fallback policies.

---

## M-04 — Effective history retention is substantially shorter at scale

**Severity:** Medium\
**Status:** Quantified design limitation

### Locations

- `src/pveups_modules/history.py:8–11,46–56,144–159`
- `src/pveups.py:390–392`

History supports a configured retention period of up to 90 days, with a shared limit of 250,000 samples.

At the nominal one-minute sampling interval:

| UPS devices | Approximate maximum history                           |
| ----------- | ----------------------------------------------------- |
| 1           | 173.6 days, subject to the 90-day configuration limit |
| 2           | 86.8 days                                             |
| 4           | 43.4 days                                             |
| 8           | 21.7 days                                             |
| 16          | 10.85 days                                            |

The independent maximum-capacity dataset confirmed approximately 10.85 days of effective retention.

Source transitions can shorten that period further.

### Recommended remediation

Expose:

- Configured retention.
- Effective oldest retained sample.
- Current database utilization.
- Estimated retention at the present sampling rate.
- Dropped samples.

Consider tiered aggregation for longer historical periods.

---

# 5. Security and reliability control assessment

The following summarizes defensive controls, existing evidence and remaining validation requirements. It does not certify deployed security.

| Area              | Assessment                                                                                               | Remaining requirement                                                    |
| ----------------- | -------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| Restricted SSH    | Dedicated identities, pinned keys and restricted receiver contracts are documented and regression-tested | Validate effective policy on disposable Debian and Proxmox installations |
| Sudo              | Narrow command authorization is part of the enrollment design                                            | Verify actual installed policy and distribution compatibility            |
| Authentication    | Password, session and credential regression tests passed                                                 | Independent deployed configuration review                                |
| CSRF and Origin   | HTTPS browser and request-validation tests passed                                                        | Validate actual browser deployment and certificate lifecycle             |
| TLS               | TLS configuration and HTTPS tests passed                                                                 | Confirm certificate replacement, trust and renewal procedures            |
| Firewall          | Generated rules and application-level tests passed                                                       | Kernel-level isolated nftables validation remains outstanding locally    |
| Service isolation | Separate application identities and service definitions are present                                      | Verify actual systemd effective permissions                              |
| Receiver v2       | Expiration, identity and duplicate-handling tests passed                                                 | Real clock behavior, installation and recovery acceptance                |
| Migration         | Transaction and disposable filesystem tests passed                                                       | Deployable migration transaction remains incomplete                      |
| Maintenance fence | Persistent controller maintenance and review fixtures passed                                             | End-to-end lifecycle and interruption acceptance                         |
| Signing           | Signature and bundle verification tests passed                                                           | Production trust bootstrap, rotation and recovery remain outstanding     |
| Updates           | Disarmed protection, utility checks and rollback fixtures are exercised                                  | Full interrupted-transaction recovery requires validation                |

## Receiver v2

Relevant implementation:

- `src/pveups_modules/receiver_protocol.py:17–20`
- `src/pveups_modules/receiver_protocol.py:42–53`
- `src/pveups_modules/receiver_protocol.py:93–125`
- `src/pveups_modules/receiver_protocol.py:126–176`
- `src/pveups_modules/receiver_client.py:26–50`

The design incorporates several worthwhile safeguards:

- Bounded request lifetime.
- Receiver clock validation.
- Durable intent before execution.
- Duplicate-request recognition.
- Uncertain outcome classification.
- Expiration rechecking.
- Bounded persistent state.

The receiver ledger has a maximum of 2,048 records and a 512 KiB state limit. The application deliberately refuses further operations when capacity is exhausted.

This is a documented operational limitation requiring a reviewed lifecycle procedure before deployment.

**Important distinction:** Receiver request deduplication and controller outage deduplication address different problems. H-03 remains relevant even when receiver v2 is available.

## Locking and deadlocks

The inspected controller target-lock implementation uses nonblocking acquisition, deterministic address sorting and an explicit controller-level lease.

These are sound foundations.

I did not establish a cyclic deadlock in the tested paths. H-01 concerns scheduling availability under contention, which can occur even when every lock behaves correctly.

The remaining engineering requirement is a documented lock hierarchy covering broker mutations, manual execution, controller maintenance, target operations, enrollment, updates and migration.

---

# 6. Cluster shutdown assessment

### Relevant implementation

- `src/pveups.py:1370–1428`
- `src/pveups.py:1483–1559`
- `src/pveups.py:1586–1619`
- `src/pveups_modules/cluster.py:1–24`
- `src/pveups_modules/deadlines.py:1–37`
- `src/pveups_modules/stages.py:1–20`

### Positive findings

The design implements:

- Coordinated-mode membership preflight.
- Quorum and cluster identity checks.
- Controller-placement restrictions.
- Ordinary guest shutdown before late dependencies.
- A final guest verification barrier.
- A configurable hold policy.
- An explicitly selected native fallback.
- Monotonic deadline calculations.
- Reserved time for final power requests.

The independent final-verification disagreement test correctly held physical power dispatch.

### Outstanding risks

| Risk                                                                | Severity | Classification                          |
| ------------------------------------------------------------------- | -------- | --------------------------------------- |
| Quorum changes after successful initial preflight                   | High     | Requires representative cluster testing |
| Guest restart between verification and host shutdown                | High     | Documented operational limitation       |
| Independent stages exhaust cumulative runtime                       | High     | Documented incomplete deadline model    |
| Controller-host dependencies are incorrectly described in inventory | High     | Deployment configuration risk           |
| SSH or storage latency consumes remaining shutdown reserve          | High     | Physical acceptance requirement         |
| An accepted request does not result in physical shutdown            | High     | Inherent verification limitation        |

These are outstanding validation risks. The completed tests did not establish that the corresponding physical failures occurred.

### Required acceptance matrix

Before approving coordinated shutdown:

1. Quorum unavailable at initial preflight.
2. Quorum changes during guest shutdown.
3. Ordinary guests fail to stop.
4. A late dependency remains active.
5. A guest changes state before final verification.
6. UPS runtime falls sharply during execution.
7. Monitoring restarts during coordinated dispatch.
8. One receiver becomes unreachable.
9. A local-controller dependency becomes unavailable.
10. Guest shutdown reaches the deadline under both configured fallback policies.

Use disposable simulation first and separately authorized physical acceptance afterward.

---

# 7. UPS policy and recovery assessment

Relevant code:

- `src/pveups_modules/decision.py:1–119`
- `src/pveups_modules/configuration.py`
- `src/pveups_modules/scoped_planner.py:1–69`

The policy design supports important real-world cases:

- Individual UPS thresholds.
- Per-node assignments.
- Redundant-feed policies.
- Low-battery immediate action.
- Confirmed communication-loss behavior.
- Maximum battery duration.
- Configured recovery intervals.
- Persistent delivery latches.
- Resetting time-sensitive evidence across controller restarts.

H-02 is the most significant confirmed weakness in this area.

### Additional missing regression scenarios

- Independent UPS recovery during another node's shutdown.
- Multiple consecutive outages separated by a short valid recovery.
- One redundant feed becoming unknown during recovery.
- Mixed global, custom and disabled policies.
- Controller restart during confirmed communication loss.
- Configuration changes while delivery remains unresolved.
- Recovery of a coordinated cluster with changing member assignments.
- A second outage immediately after a completed manual operation.

Each should be expressed as a deterministic timeline with explicit expected targets, latches, reasons and delivery states.

---

# 8. Migration, rollback and maintenance

Relevant implementation:

- `src/pveups_modules/receiver_migration.py:103–155`
- `src/pveups_modules/receiver_migration_files.py:150–239`
- `src/pveups_modules/controller_maintenance.py:21–152`
- `tools/check-controller-maintenance.py:89–109`

The migration sequencing foundation is appropriately conservative. It records phases, supports explicit rollback, checks identity and separates staged from enabled artifacts.

The project documentation correctly distinguishes the disposable filesystem implementation from a deployable migration mechanism.

## Current readiness

| Capability                           | Readiness                |
| ------------------------------------ | ------------------------ |
| Migration sequencing                 | Fixture-tested           |
| Disposable host-tree migration       | Fixture-tested           |
| Interrupted migration rollback       | Fixture-tested           |
| Interrupted preparation recovery     | Fixture-tested           |
| Persistent maintenance fence         | Candidate implementation |
| Read-only controller review          | Candidate implementation |
| Live remote migration                | Incomplete               |
| Full appliance-to-host transaction   | Incomplete               |
| Actual service interruption recovery | Pending                  |
| Receiver ledger lifecycle            | Incomplete               |

H-04 must be resolved before historical operation records can be relied upon as complete maintenance evidence.

---

# 9. Installer, updater and signing

Relevant locations:

- `pveups-install.sh`
- `pveups-update.sh`
- `updates/verify-release.py:63–149,168+`
- `updates/browser-update.py`
- `tools/test-release.py:1179–1234`
- `docs/LOCAL-APPLIANCE.md:120+`

The signing and staging work is a significant improvement over checksum-only distribution.

The regression tests establish useful evidence for:

- Manifest validation.
- Signature verification.
- Expected commit and run metadata.
- Bundle integrity.
- Staging.
- Update preflight.
- Rollback callbacks.

The release process still requires proof of:

- Production trust establishment.
- Owner-key rotation.
- Lost-key recovery.
- Crash-safe installation.
- Recovery after interruption between file replacement and service activation.
- Consistent restoration of configuration and service state.

No production signing keys were generated during this audit.

The repository's signing tests used their existing disposable test material.

---

# 10. Architecture and maintainability

## L-01 — Runtime assembly and responsibility concentration

**Severity:** Low individually, with increasing long-term engineering cost.

The inspected current source contains approximately:

| Component                                         | Lines  |
| ------------------------------------------------- | ------ |
| `src/pveups.py`                                   | 3,848  |
| `src/pveups-web.py`                               | 4,877  |
| `src/pveups-notify.py`                            | 173    |
| Application and extracted module sources combined | 11,450 |

The combined number includes embedded module duplication.

`tools/build-modules.py:12–39` deterministically assembles selected modules into isolated runtime files. The assembly consistency check passed.

This approach preserves compatibility with the existing single-file deployment model. It also creates extra integration responsibilities.

### Recommended architecture

```
Telemetry acquisition
         |
         v
Policy and recovery engine
         |
         v
Incident coordinator
         |
         +---- Durable incident records
         |
         +---- Scope-aware scheduler
                       |
                       +---- Native dispatch
                       +---- Coordinated dispatch
                       +---- Manual dispatch
                                 |
                                 v
                         Receiver transport
```

The most valuable next architectural extraction is an **incident coordinator shared by manual and automatic operations**.

It should own:

- Incident identity.
- Recovery eligibility.
- Target reservation.
- Delivery outcome classification.
- Duplicate prevention.
- Retry eligibility.
- Journal retention.
- Restart reconciliation.

This directly addresses H-01 through H-04 without requiring a wholesale application rewrite.

---

# 11. Fixture-tested functionality versus deployable functionality

| Feature                      | Regression evidence                         | Deployment confidence                      |
| ---------------------------- | ------------------------------------------- | ------------------------------------------ |
| SNMP-based monitoring        | Existing regression and simulation coverage | Physical validation required               |
| Native restricted receiver   | Existing implementation and fixtures        | Host acceptance required                   |
| Automatic shutdown           | Extensive simulated coverage                | Blocked by High findings                   |
| Manual shutdown              | Browser and controller fixtures             | Shared incident handling required          |
| Coordinated cluster shutdown | Simulation and mocked preflight             | Physical cluster acceptance pending        |
| Receiver v2                  | Protocol and generated-artifact tests       | Migration incomplete                       |
| Maintenance fence            | Candidate fixture coverage                  | End-to-end recovery pending                |
| Notifications                | Queue and transport fixtures                | Service lifecycle validation pending       |
| Historical telemetry         | Functional tests                            | Capacity defect confirmed                  |
| Signed updates               | Cryptographic and staging tests             | Operational recovery incomplete            |
| Simulator                    | Shared decision engine                      | Does not represent actual transport timing |
| Appliance firewall           | Generated configuration                     | Local kernel-level verification blocked    |

The distinction is especially important for v2 receiver migration. Passing transaction fixtures does not establish that an interrupted migration can safely be recovered on an installed Proxmox host.

---

# 12. Reference project comparison

I inspected the reference repository at short commit `8dd55a3`, primarily for architectural context.

The reference project and UPS Control share the appliance-oriented objective of providing approachable UPS monitoring and Proxmox shutdown management.

The candidate branch places considerable emphasis on:

- Restricted per-host receiver identities.
- Explicit enrollment.
- Persistent dispatch evidence.
- Conservative ambiguous-delivery handling.
- Coordinated guest verification.
- Controller maintenance exclusion.
- Signed maintenance foundations.

Those responsibilities increase the complexity of the controller's incident state machine.

A detailed source-equivalence or complete comparative security audit of the reference project was outside the completed review.

---

# 13. Prioritized remediation plan

## P0 — Resolve before physical shutdown acceptance

| Priority | Work                                            | Completion criterion                                             |
| -------- | ----------------------------------------------- | ---------------------------------------------------------------- |
| P0.1     | Shared manual/automatic incident reconciliation | Same-outage duplicate dispatch test passes                       |
| P0.2     | Scope-specific recovery blocking                | Independent recovery and second-outage test passes               |
| P0.3     | Independent scheduling under contention         | Busy A cannot suppress unrelated B                               |
| P0.4     | Preserve unresolved operation evidence          | History rollover retains all unresolved records                  |
| P0.5     | Restart reconciliation                          | Previous-instance running operations become explicitly uncertain |
| P0.6     | Strengthen coordinated barrier tests            | Missing final verification causes regression failure             |

## P1 — Resolve before release-candidate designation

| Priority | Work                                                           |
| -------- | -------------------------------------------------------------- |
| P1.1     | Implement and validate a cumulative deadline model             |
| P1.2     | Correct maximum-capacity history queries                       |
| P1.3     | Define receiver ledger retention and reconciliation            |
| P1.4     | Complete transactional receiver migration and recovery         |
| P1.5     | Validate actual firewall and service isolation                 |
| P1.6     | Complete signed-update interruption recovery                   |
| P1.7     | Establish documented signing-key lifecycle procedures          |
| P1.8     | Validate optional-service lifecycle and manual-worker recovery |
| P1.9     | Complete independent deployed security assessment              |

## P2 — Maintainability and operational improvements

- Extract incident scheduling and reconciliation responsibilities.
- Add effective retention diagnostics.
- Improve historical outage reconstruction.
- Expose unresolved operation age and status.
- Add resource utilization and thread-count measurements.
- Maintain an automated maximum-capacity regression dataset.
- Add documentation-to-implementation consistency checks.

---

# 14. Recommended additional regression suite

I recommend adding the following permanent test cases using the independent scenarios reproduced during this assessment.

```
test_automatic_busy_target_does_not_block_independent_node
test_recovery_while_unrelated_worker_pending
test_second_outage_after_independent_recovery
test_manual_acceptance_reconciled_with_automatic_incident
test_manual_uncertain_result_prevents_blind_automatic_replay
test_unresolved_journal_survives_history_rollover
test_latched_incident_reference_remains_resolvable
test_monitor_restart_reconciles_orphaned_worker
test_final_cluster_barrier_required_for_power_dispatch
test_final_cluster_barrier_disagreement_holds
test_history_all_windows_at_maximum_capacity
test_history_effective_retention_with_sixteen_devices
```

The independent harnesses were created outside the repository working tree. Application code and repository tests were left unchanged, as requested.

---

# 15. Final disposition

| Decision                                             | Recommendation |
| ---------------------------------------------------- | -------------- |
| Continue development on current branch               | **Yes**        |
| Keep existing passing regression requirements        | **Yes**        |
| Merge PR #7 now                                      | **No**         |
| Enable production receiver v2 migration              | **No**         |
| Generate production signing keys                     | **No**         |
| Proceed with unattended physical shutdown acceptance | **No**         |
| Proceed with additional disposable simulations       | **Yes**        |
| Declare production readiness                         | **No**         |

The branch has a useful and increasingly sophisticated reliability foundation. Its most important remaining weakness is coordination between otherwise individually reasonable subsystems.

**The next development milestone should be reliable incident coordination across simultaneous manual operations, automatic protection, independent recovery and persistent operation retention.**

Once those findings are resolved, repeat the independent regression scenarios against the new checkpoint before advancing the branch toward physical acceptance.