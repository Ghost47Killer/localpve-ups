def operation_dispatch(fn, nodes):
    locks = acquire_targets(nodes)
    if locks is None:
        fail("An overlapping shutdown operation is in progress; verify independently.")
    try:
        return fn()
    finally:
        release_targets(locks)


class AutomaticDispatchWorker:
    # Only the monitor thread mutates incident.json; workers return outcomes.
    def __init__(self):
        self.executor = cf.ThreadPoolExecutor(max_workers=32)
        self.pending = []

    def can_start(self, nodes):
        local = any(n.get("local") for n in nodes)
        return not (self.pending and (local or any(p[2] for p in self.pending)))

    def start(self, record, fn, locks, nodes):
        def run_job():
            try:
                return fn()
            finally:
                release_targets(locks)
        future = self.executor.submit(run_job)
        self.pending.append((future, record, any(n.get("local") for n in nodes)))

    def collect(self, state):
        active = []
        completed = []
        changed = False
        for future, record, local in self.pending:
            if not future.done():
                active.append((future, record, local))
                continue
            try:
                record_delivery_results(record, future.result())
                completed.append(record["incident_id"])
            except Exception:
                record_delivery_results(record, "DELIVERY UNCONFIRMED — worker interrupted; no automatic retry")
                LOG.warning("Shutdown worker interrupted; verify independently")
            persist_incident_evidence(record)
            changed = True
        self.pending = active
        if changed:
            save_state(state)
        for identity in completed:
            pending_finish("automatic", identity)


def automatic_journal_name(incident_id):
    if not isinstance(incident_id, str) or not re.fullmatch(r"[0-9a-f]{32}", incident_id):
        fail("Invalid incident identifier.")
    return "automatic-operation-" + incident_id + ".json"


def persist_incident_evidence(record):
    identity=record.get("incident_id")
    if not isinstance(identity,str) or not re.fullmatch("[0-9a-f]{32}",identity):
        fail("Invalid operation evidence identity.")
    save_state(record,"incident-evidence-"+identity+".json")


def prune_automatic_journals(state, worker):
    # Recent history is presentation only. Preserve full operation journals,
    # including old active references and unknown/unfinished records.
    # Also archive pre-coordinator recent evidence before it can roll out.
    for record in state.get("incidents",[]):
        if isinstance(record,dict) and isinstance(record.get("incident_id"),str):
            persist_incident_evidence(record)


def launch_automatic(state, record, targets, mark, dispatch, worker=None, *, config, busy=()):
    release_incident_reserve(targets)
    if not incident_capacity_available(targets):
        LOG.error("Incident storage headroom exhausted; automatic shutdown deferred before intent. Administrative action required.")
        return
    planned = len(targets)
    admission_capture = {} if isinstance(record.get("observation"), dict) else None
    targets, locks = acquire_automatic_batch(config, targets, busy, worker, replay_capture=admission_capture)
    if len(targets) != planned:
        LOG.warning("Automatic shutdown: %s admitted, %s deferred by lease or stage",
                    len(targets), planned-len(targets))
    if not targets:
        release_targets(locks)
        save_state(state)
        return
    try:
        import secrets
        record["attempts"] = {n["ip"]:record.get("attempts",{}).get(n["ip"],1) for n in targets}
        record["incident_id"] = secrets.token_hex(16)
        try:
            attach_admission_replay(record.get("observation"), admission_capture)
        except Exception:
            LOG.warning("Admission replay evidence unavailable")
        locks.append(operation_owner_acquire(record["incident_id"]))
        pending_begin("automatic", record["incident_id"])
        record["owner_instance"] = state.get("coordinator_epoch") or secrets.token_hex(16)
        coordinator_reserve(config, targets, record["incident_id"], "automatic")
        record["delivery"] = {n["ip"]: dict(state="dispatching", enrollment_id=n.get("enrollment_id"),
                              result=None, attempt=record.get("attempts", {}).get(n["ip"], 1)) for n in targets}
        mark(targets)
        state["sent"] = record
        # Archive prior recent records before truncating the display history.
        prune_automatic_journals(state, worker)
        state["incidents"] = (state.get("incidents", []) + [record])[-20:]
        persist_incident_evidence(record)
        save_state(state)  # Durable intent before submitting a single operation.
        LOG.warning("Automatic graceful shutdown: %s", record["reasons"])
        def execute():
            journal = OperationJournal(targets, "automatic",
                lambda data: publish_operation(data, automatic_journal_name(record["incident_id"])),
                operation_id=record["incident_id"], owner_instance=record["owner_instance"])
            try:
                results = dispatch(journal, targets)
                journal.finish(results, delivery_status)
                coordinator_finish(targets, record["incident_id"], results)
                return results
            except BaseException:
                journal.interrupted()
                raise
        if worker is not None:
            worker.start(record, execute, locks, targets)
            locks = None
        else:
            record_delivery_results(record, execute())
            persist_incident_evidence(record)
            save_state(state)
            pending_finish("automatic", record["incident_id"])
    finally:
        if locks is not None:
            release_targets(locks)


def publish_operation(data, filename):
    save_state(data, filename)
    # Notification failure must never alter persisted delivery state.
    try:
        emit_notifications(delivery_events(data, data["updated"]))
    except Exception:
        LOG.warning("Local notification event unavailable")


def run_manual_operation(config, nodes, kind, execute):
    # A single fixed manual journal is protected by the existing target leases
    # and a separate exclusive manual lock; never overwrite an active journal.
    import fcntl
    release_incident_reserve(nodes)
    if not incident_capacity_available(nodes):
        fail("Insufficient incident storage headroom; no shutdown sent. Preserve evidence and free space.")
    with open(STATE / "manual-operation.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        reconcile_manual_history()
        def run():
            import secrets
            operation_id=secrets.token_hex(16)
            with operation_owner_acquire(operation_id):
                pending_begin("manual", operation_id)
                coordinator_reserve(config, nodes, operation_id, "manual")
                def publish(data):
                    # Keep authoritative evidence separate from the latest UI view.
                    save_state(data, "manual-operation-"+operation_id+".json")
                    publish_operation(data, "manual-operation.json")
                journal = OperationJournal(nodes, kind, publish, operation_id=operation_id,
                                           owner_instance=secrets.token_hex(16))
                try:
                    results = execute(dict(config, _journal=journal), journal)
                    journal.finish(results, delivery_status)
                    coordinator_finish(nodes, operation_id, results)
                    pending_finish("manual", operation_id)
                    return results
                except BaseException:
                    journal.interrupted()
                    raise
        return operation_dispatch(run, nodes)


def incident_observation(c, readings, targets, clock, sample_started, retained, retained_stages):
    """Bounded, credential-free decision-time observation; never authority."""
    def finite(v):
        return type(v) in (int, float) and math.isfinite(v)

    def relative(v):
        return round(v - clock, 3) if finite(v) and finite(clock) else None

    feeds = {}
    for address, reading in readings:
        try:
            r = validate_reading(reading)
            feeds[address] = {key: r[key] for key in ("source", "battery_status", "seconds", "charge", "runtime")}
        except (RuntimeError, TypeError, KeyError):
            feeds[address] = None
    policies = {}
    for node in targets:
        address = node["ip"]
        policy, selected = node_policy(c, node)
        policies[address] = dict(
            mode=node.get("policy_mode", "global"), dependency=policy["ups_policy"],
            feeds=sorted(selected or feeds.keys()), cluster=node.get("cluster", ""),
            stage=node.get("stage", 1), controller_host=bool(node.get("local")),
            charge=policy["charge"], runtime=policy["runtime"], confirm=policy["confirm"],
            loss_timeout=policy["loss_timeout"], max_battery_seconds=policy.get("max_battery_seconds", 0),
            retained_battery_seconds=relative(retained.get(address)),
            retained_stage_seconds=relative(retained_stages.get(address)))
        if node.get("cluster"):
            settings = cluster_settings(c, node["cluster"])
            policies[address]["cluster_settings"] = {key: settings[key] for key in
                ("mode", "deadline", "reserve", "fallback", "stage") if key in settings}
    evidence = dict(schema=1, sample_offset_seconds=relative(sample_started),
                    readings=feeds, planned=policies,
                    ups_thresholds={u["ip"]: dict(validate_ups_thresholds(u)) for u in c["ups"]})
    if len(json.dumps(evidence, allow_nan=False)) > 24576:
        raise ValueError("Decision observation too large")
    return evidence


def recent_incident_detail(state, identity):
    """Read a recent automatic decision only; never dispatch or load arbitrary paths."""
    if not isinstance(identity, str) or not re.fullmatch(r"[0-9a-f]{32}", identity):
        fail("Invalid incident identifier.")
    for record in reversed(state.get("incidents", [])[-20:]):
        if isinstance(record, dict) and record.get("incident_id") == identity:
            return dict(incident_id=identity, at=record.get("at"),
                        reasons=record.get("reasons", []),
                        observation=record.get("observation"),
                        delivery_replay=delivery_replay_evidence(record),
                        delivery={a: {k: item.get(k) for k in ("state", "attempt")}
                                  for a, item in record.get("delivery", {}).items()})
    fail("Incident is no longer in the recent history.")


def scoped_automatic_step(c, state, readings, now, worker=None, clock=None, sample_started=None):
    clock = now if clock is None else clock
    coordinator_import_missing(c)
    recovery_blocked = coordinator_busy_scopes(c, worker)
    if sample_started is not None and not 0 <= clock - sample_started <= max(25, c["poll"] * 3 + 10):
        # Stale collection intervals cannot establish fresh outage evidence.
        readings = [(address, None) for address, _ in readings]
    coordinator_recover(c, readings, clock, state.get("coordinator_epoch", "legacy"), sample_started, recovery_blocked)
    replay_capture, planner_capture = {}, {}
    targets, reasons, attempts, selected_groups, readings = scoped_plan(
        c, state, readings, clock, recovery_blocked, replay_capture=replay_capture, planner_capture=planner_capture)
    scopes, cluster_scopes = state["node_scopes"], state["cluster_scopes"]
    battery_capture, clock_capture = {}, {}
    retained = retain_battery_cutoffs(c, state, readings, clock, sample_started, recovery_blocked,
                                      replay_capture=battery_capture, clock_capture=clock_capture)
    targets = coordinator_available(c, targets)
    stage_capture = {}
    retained_stages = retain_stage_cutoffs(c, state, targets, clock, sample_started, attempts, replay_capture=stage_capture)
    # Persist both limits before admission, even if every target is deferred.
    if sample_started is not None:
        save_state(state)
    groups = {n.get("cluster") for n in targets}
    selected_groups = [name for name in selected_groups if name in groups]
    attempts = {n["ip"]: attempts[n["ip"]] for n in targets if n["ip"] in attempts}
    if not targets:
        if all(scopes[n["ip"]]["sent"] is None for n in c["nodes"]):
            state["sent"] = None
        save_state(state)
        return
    record = dict(at=now, reasons=reasons, results="Dispatch started — delivery unconfirmed",
                  decision_at=clock, clock_boot_id=state.get("clock_boot_id"), attempts=attempts)
    try:
        record["observation"] = incident_observation(c, readings, targets, clock, sample_started, retained, retained_stages)
        attach_planner_trace(record["observation"], planner_capture, targets)
        attach_stage_trace(record["observation"], stage_capture, targets)
        attach_battery_replay(record["observation"], battery_capture, targets)
        attach_clock_replay(record["observation"], clock_capture)
        attach_decision_replay(record["observation"], targets, replay_capture)
    except Exception:
        # Diagnostic capture must not block otherwise authorized protection.
        LOG.warning("Decision observation unavailable; continuing with durable intent")
    def mark(admitted):
        for n in admitted:
            scopes[n["ip"]]["sent"] = dict(incident_id=record["incident_id"], at=now)
            scopes[n["ip"]]["retry_blocked"] = False
        admitted_groups = {n.get("cluster") for n in admitted}
        for name in selected_groups:
            if name in admitted_groups:
                cluster_scopes[name]["sent"] = True
    snapshot = dict(c, nodes=list(c["nodes"]), _batch_started=runtime_monotonic(),
                    _sample_started=sample_started if sample_started is not None else clock,
                    _retained_battery_cutoffs=retained,
                    _retained_positive_cutoffs={a: r["positive_cutoff"]
                        for a, r in state.get("battery_cutoffs", {}).items()
                        if r.get("positive_cutoff") is not None},
                    _retained_stage_cutoffs=retained_stages)
    return launch_automatic(state, record, targets, mark,
                            lambda journal, admitted: dispatch_scopes(dict(snapshot, _journal=journal), admitted, readings),
                            worker, config=c, busy=recovery_blocked)


def automatic_step(c, state, readings, now, worker=None, clock=None, sample_started=None):
    if c.get("protection") is not True or not c.get("authorization") or has_nut_endpoints(c):
        return
    # Use one per-node incident path even for global threshold configurations.
    return scoped_automatic_step(c, state, readings, now, worker, clock, sample_started)
