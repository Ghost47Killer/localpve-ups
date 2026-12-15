"""Shared durable per-target dispatch reservation and outage recovery.

Every writer must own the existing controller and target leases. There is
no global state write shared between monitor and manual processes. A crash
between reservation and delivery is conservatively ambiguous; never replay
on the strength of a missing journal or acknowledgement.
"""
import math
import stat


COORDINATOR_STATES = frozenset(("dispatching", "accepted", "uncertain", "readiness_failed",
                                "not_sent", "expired", "preflight_failed", "guest_barrier_failed"))
COORDINATOR_DEFINITE = frozenset(("readiness_failed", "not_sent", "expired", "preflight_failed"))


def coordinator_path(address):
    return STATE / ("target-delivery-" + ip(address) + ".json")


def coordinator_read(address):
    path = coordinator_path(address)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
            fail("Unsafe shared incident record.")
        raw = stream.read(16385)
    if len(raw) > 16384:
        fail("Oversized shared incident record.")
    def unique(pairs):
        data = {}
        for k, v in pairs:
            if k in data:
                fail("Duplicate incident record field.")
            data[k] = v
        return data
    r = json.loads(raw, object_pairs_hook=unique)
    if (not isinstance(r, dict) or r.get("schema") != 1 or r.get("address") != address
            or not isinstance(r.get("operation_id"), str) or not re.fullmatch("[0-9a-f]{32}", r["operation_id"])
            or r.get("mode") not in ("automatic", "manual")
            or r.get("state") not in COORDINATOR_STATES
            or type(r.get("recovered")) is not bool
            or not isinstance(r.get("feeds"), list) or any(not isinstance(x, str) or ip(x) != x for x in r["feeds"])
            or not isinstance(r.get("recovery_seconds"), int) or not 0 <= r["recovery_seconds"] <= 3600
            or type(r.get("coordinated")) is not bool
            or not isinstance(r.get("boot_id"), str)
            or not isinstance(r.get("completed_at"), (int, float)) or not math.isfinite(r["completed_at"])
            or not isinstance(r.get("completed_mono"), (int, float)) or not math.isfinite(r["completed_mono"])):
        fail("Invalid shared incident record; inspect before dispatch.")
    return r


def coordinator_blocked(node):
    r = coordinator_read(node["ip"])
    if r is None:
        return False
    receipt=evidence_receipt(CFG,coordinator_path(node["ip"]).name,r)
    if receipt is not None and receipt["release"] and receipt.get("release_enrollment")==node.get("enrollment_id"):
        return False
    # Utility recovery of the former enrollment cannot authorize a replacement.
    if r.get("enrollment_id") != node.get("enrollment_id"):
        return True
    return not r["recovered"] and r["state"] not in COORDINATOR_DEFINITE


def coordinator_feeds(config, node):
    members = [node]
    name = node.get("cluster", "")
    if name and cluster_mode(config, name) == "coordinated":
        members = [n for n in config["nodes"] if n.get("cluster") == name]
    selected = set()
    all_feeds = {u["ip"] for u in config.get("ups", [])}
    for n in members:
        selected.update(n.get("ups_ips") or all_feeds)
    return sorted(selected)


def coordinator_boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def coordinator_busy_scopes(config, worker=None):
    """Snapshot affected leases without waiting or acquiring power authority.

    Include manual work even if no automatic worker exists. Coordinated
    memberships share recovery eligibility; a local host depends on the
    controller-wide exclusive lease. Never block unrelated remote scopes
    solely because another automatic future exists.
    """
    busy=set()
    if worker:
        for _, record, local in worker.pending:
            busy.update(record.get("delivery",{}))
            if local:
                return {n["ip"] for n in config["nodes"]}
    for n in config["nodes"]:
        if n["ip"] in busy:
            continue
        locks=acquire_targets([n])
        if locks is None:
            busy.add(n["ip"])
        else:
            release_targets(locks)
    groups={n.get("cluster") for n in config["nodes"] if n["ip"] in busy
            and n.get("cluster") and cluster_mode(config,n["cluster"])=="coordinated"}
    return busy | {n["ip"] for n in config["nodes"] if n.get("cluster") in groups}


def coordinator_archive_previous(node, record):
    """Preserve exact superseded evidence before replacing a target reservation.

    Target lease serializes this file. Never overwrite an existing different
    archive or evict unresolved evidence to make room. Resolved archival and
    capacity administration belong to the explicit reconciliation workflow.
    """
    if record is None:
        return
    filename="target-evidence-"+ip(node["ip"])+"-"+record["operation_id"]+".json"
    path=STATE/filename
    if os.path.lexists(path):
        st=path.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1
                or stat.S_IMODE(st.st_mode)!=0o600 or st.st_size>16384
                or json.loads(path.read_text())!=record):
            fail("Existing incident evidence archive differs; inspect before dispatch.")
    else:
        persist_json(STATE,record,filename)


def incident_capacity_available(nodes):
    """Conservative pre-intent free-space check; no automatic evidence deletion.

    Reserve room for journal, per-target evidence and atomic replacements.
    This is a headroom check, not a guarantee against external disk consumers.
    """
    v=os.statvfs(STATE)
    return (v.f_bavail*v.f_frsize >= 4*1024*1024 + len(nodes)*256*1024
            and (v.f_files==0 or v.f_favail>=64+len(nodes)*8))


def coordinator_reserve(config, nodes, operation_id, mode):
    if not incident_capacity_available(nodes):
        fail("Insufficient incident storage headroom; no shutdown sent. Preserve evidence and free space.")
    # Check all members under their target leases before publishing any intent.
    coordinator_import_leased(config, nodes)
    if any(coordinator_blocked(n) for n in nodes):
        fail("Shutdown held by shared incident evidence; verify the previous operation and utility recovery.")
    # Archive every old reservation before publishing a single new one.
    for n in nodes:
        coordinator_archive_previous(n, coordinator_read(n["ip"]))
    boot = coordinator_boot()
    for n in nodes:
        name = n.get("cluster", "")
        r = dict(schema=1, address=n["ip"], enrollment_id=n.get("enrollment_id"),
                 operation_id=operation_id, outage_id=operation_id, mode=mode, state="dispatching",
                 feeds=coordinator_feeds(config,n), recovery_seconds=config.get("recovery_seconds",0),
                 coordinated=bool(name and cluster_mode(config,name)=="coordinated"),
                 recovered=False, recovery=0, boot_id=boot, completed_at=time.time(),
                 completed_mono=time.monotonic())
        persist_json(STATE,r,coordinator_path(n["ip"]).name)


def coordinator_finish(nodes, operation_id, results):
    # Publish actual results while still holding target leases. A failed
    # update leaves the pre-send reservation intact, rather than reopening it.
    answers = {}
    if isinstance(results,(list,tuple)):
        for item in results:
            if isinstance(item,(list,tuple)) and len(item)==2 and isinstance(item[0],str):
                answers.setdefault(item[0],[]).append(item[1])
    for n in nodes:
        r = coordinator_read(n["ip"])
        if r is None or r["operation_id"] != operation_id:
            fail("Shared incident reservation changed.")
        values=answers.get(n["ip"],[])
        result=values[0] if len(values)==1 else None
        state=delivery_status(result)
        # A coordinated guest request may already have changed guest state
        # even when the final poweroff was not sent. Don't reclassify it as
        # a safe retry merely because the final transport expired.
        if r["coordinated"] and state in COORDINATOR_DEFINITE and state!="preflight_failed":
            state="uncertain"
        r.update(state=state, completed_at=time.time(), completed_mono=time.monotonic(),
                 recovery=0, recovery_since=None, recovery_last=None)
        persist_json(STATE,r,coordinator_path(n["ip"]).name)


def coordinator_recover(config, readings, clock, epoch, sample_started=None, blocked=()):
    """Only post-operation, continuously valid utility samples can release a latch.

    This releases same-outage suppression, not unresolved evidence. Enrollment
    and both old/current feed dependencies must still match or recover.
    """
    by_address=dict(readings)
    boot=coordinator_boot()
    for n in config.get("nodes",[]):
        r=coordinator_read(n["ip"])
        if r is None or r["recovered"] or r["state"] in COORDINATOR_DEFINITE:
            continue
        locks=acquire_targets([n])
        if locks is None:
            continue
        try:
            r=coordinator_read(n["ip"])
            if r is None or r["recovered"] or r["state"] in COORDINATOR_DEFINITE:
                continue
            receipt=evidence_receipt(CFG,coordinator_path(n["ip"]).name,r)
            if receipt is not None and receipt["release"] and receipt.get("release_enrollment")==n.get("enrollment_id"):
                continue
            if r.get("enrollment_id")!=n.get("enrollment_id"):
                continue
            if r["state"]=="dispatching" and not operation_active({"id":r["operation_id"]}):
                r.update(state="uncertain",boot_id=boot,completed_at=time.time(),completed_mono=time.monotonic(),
                         recovery=0,recovery_since=None,recovery_last=None)
                persist_json(STATE,r,coordinator_path(n["ip"]).name)
                # A sample that began before orphan classification is not recovery evidence.
                if sample_started is not None:
                    continue
            if sample_started is not None and r["boot_id"]==boot and sample_started <= r["completed_mono"]:
                continue
            # A crash after intent is ambiguous, but verified fresh utility
            # establishes a new outage boundary; its evidence remains on disk.
            feeds=set(r["feeds"])|set(coordinator_feeds(config,n))
            restored=n["ip"] not in blocked and bool(feeds) and all(utility_reading(by_address.get(a)) for a in feeds)
            if r.get("recovery_epoch")!=epoch or r.get("recovery_boot")!=boot or r.get("recovery_revision")!=config.get("revision"):
                r.update(recovery=0,recovery_since=None,recovery_last=None,
                         recovery_epoch=epoch,recovery_boot=boot,recovery_revision=config.get("revision"))
            if r.get("recovery_last")==clock:
                continue
            policy=dict(config,recovery_seconds=max(r["recovery_seconds"],config.get("recovery_seconds",0)))
            if recovery_step(policy,r,restored,clock):
                r.update(recovered=True,recovered_at=time.time())
            persist_json(STATE,r,coordinator_path(n["ip"]).name)
        finally:
            release_targets(locks)


def coordinator_available(config, targets):
    # An affected coordinated group remains indivisible. Do not send its
    # other members merely because only one member has a manual receipt.
    held={n["ip"] for n in targets if coordinator_blocked(n)}
    groups={n.get("cluster") for n in targets if n["ip"] in held
            and n.get("cluster") and cluster_mode(config,n["cluster"])=="coordinated"}
    return [n for n in targets if n["ip"] not in held and n.get("cluster") not in groups]


def automatic_units(config, members):
    """Independent remote nodes, complete coordinated groups, exclusive local.

    The stage planner remains authoritative for ordering. Never quietly shrink
    a coordinated group when inventory or shared evidence changes.
    """
    groups = {}
    units = []
    for node in members:
        name = node.get("cluster", "")
        if name and cluster_mode(config, name) == "coordinated":
            if name not in groups:
                groups[name] = []
                units.append(groups[name])
            groups[name].append(node)
        else:
            units.append([node])
    for name, group in groups.items():
        expected = {n["ip"] for n in config["nodes"] if n.get("cluster") == name}
        if {n["ip"] for n in group} != expected:
            fail("Incomplete coordinated shutdown scheduling unit.")
        if any(n.get("local") for n in group):
            fail("Coordinated shutdown cannot include the controller host.")
    return units


def acquire_automatic_batch(config, targets, busy, worker=None):
    """Lease every independent unit separately; preserve ordered stages.

    A busy peer cannot poison a same-stage independent unit. A deferred
    earlier stage prevents admission of later stages until another poll.
    The controller host is considered only in a separate exclusive batch
    after remote targets are no longer eligible and remote work has ended.
    Return only nodes actually admitted, with their live lease handles.
    """
    locks = []
    admitted = []
    busy_stages = {effective_stage(config, n) for n in config["nodes"]
                   if n["ip"] in busy}
    remote_planned = any(not n.get("local") for n in targets)
    try:
        for stage, members in stage_batches(config, targets):
            if any(s < stage for s in busy_stages):
                break
            if stage == 9 and (remote_planned or admitted):
                break
            deferred = False
            for unit in automatic_units(config, members):
                if (any(n["ip"] in busy for n in unit)
                        or (worker is not None and not worker.can_start(unit))):
                    deferred = True
                    continue
                acquired = acquire_targets(unit)
                if acquired is None:
                    deferred = True
                    continue
                try:
                    coordinator_import_leased(config, unit)
                    if any(coordinator_blocked(n) for n in unit):
                        deferred = True
                        continue
                    locks.extend(acquired)
                    acquired = None
                    admitted.extend(unit)
                finally:
                    if acquired is not None:
                        release_targets(acquired)
            if deferred:
                # Admit other same-stage units first, but do not overtake a
                # contended earlier stage. No intent written for deferred units.
                break
        selected = {n["ip"] for n in admitted}
        return [n for n in targets if n["ip"] in selected], locks
    except BaseException:
        release_targets(locks)
        raise

def evidence_name(name):
    return isinstance(name,str) and bool(re.fullmatch(
        r"(?:manual-operation(?:-[0-9a-f]{32})?|automatic-operation-[0-9a-f]{32}|"
        r"incident-evidence-[0-9a-f]{32}|target-delivery-[0-9.]+|"
        r"target-evidence-[0-9.]+-[0-9a-f]{32})\.json",name))


def evidence_digest(name, record):
    if not evidence_name(name):
        fail("Invalid evidence filename.")
    return hashlib.sha256(json.dumps(dict(name=name,record=record),sort_keys=True,
                                    separators=(",",":"),allow_nan=False).encode()).hexdigest()


def evidence_receipt(directory, name, record):
    """Root-owned exact-content receipt; never rewrite historical outcomes."""
    identity=evidence_digest(name,record)
    path=Path(directory)/("incident-resolution-"+identity+".json")
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd,"rb") as stream:
        st=os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1
                or stat.S_IMODE(st.st_mode)!=0o640):
            fail("Unsafe incident resolution receipt.")
        raw=stream.read(16385)
    if len(raw)>16384:
        fail("Oversized incident resolution receipt.")
    receipt=json.loads(raw)
    if (not isinstance(receipt,dict) or receipt.get("schema")!=1
            or receipt.get("digest")!=identity or receipt.get("file")!=name
            or receipt.get("disposition")!="independently_reviewed_no_pending_remote_jobs"
            or type(receipt.get("release")) is not bool
            or not isinstance(receipt.get("operator"),str) or not receipt["operator"]
            or not isinstance(receipt.get("reason"),str) or not receipt["reason"]):
        fail("Invalid incident resolution receipt.")
    return receipt


def legacy_manual_candidates(addresses):
    """One fresh archive scan for a set of targets already under lease.

    Do not cache negative results across lease boundaries. Preserve the
    previous scan order and conflicting latest/archive evidence.
    """
    result = {address: [] for address in addresses}
    seen = {address: set() for address in addresses}
    latest = STATE / "manual-operation.json"
    for path in [latest, *sorted(STATE.glob("manual-operation-*.json"))]:
        if not os.path.lexists(path):
            continue
        record = operation_read(path)
        entries = record.get("nodes", {})
        for address in addresses:
            entry = entries.get(address)
            if not isinstance(entry, dict):
                continue
            identity = record.get("id")
            operation_owner_path(identity)
            signature = (identity, entry.get("state"), entry.get("enrollment_id"))
            if signature not in seen[address]:
                result[address].append((identity, "manual", entry))
                seen[address].add(signature)
    return result


def legacy_target_evidence(config,node,manual_candidates=None):
    """Seed missing target state from legacy latches and latest manual journal.

    Never infer a safe non-send from missing or ambiguous legacy records.
    Old historical automatic receipts already past their recovery boundary are
    not automatically re-latched. An active reference without evidence is
    treated as uncertain, not silently discarded.
    """
    address=node["ip"]
    state=read_state()
    scopes=state.get("node_scopes",{})
    scope=scopes.get(address)
    ref=scope.get("sent") if isinstance(scope,dict) else state.get("sent")
    if not isinstance(scope,dict) and isinstance(ref,dict) and isinstance(ref.get("delivery"),dict) and address not in ref["delivery"]:
        ref=None
    candidates=[]
    if ref is not None:
        identity=ref.get("incident_id") if isinstance(ref,dict) else None
        if isinstance(identity,str) and re.fullmatch("[0-9a-f]{32}",identity):
            known=[r for r in [state.get("sent"),*state.get("incidents",[])]
                   if isinstance(r,dict) and r.get("incident_id")==identity]
            archived=STATE/("incident-evidence-"+identity+".json")
            if os.path.lexists(archived):
                known.append(operation_read(archived))
            for record in known:
                entry=record.get("delivery",{}).get(address)
                if isinstance(entry,dict):
                    candidates.append((identity,"automatic",entry))
            if not candidates:
                candidates.append((identity,"automatic",{}))
        else:
            # Deterministic synthetic identity preserves repeatable import.
            identity=hashlib.sha256(json.dumps([address,ref],sort_keys=True).encode()).hexdigest()[:32]
            candidates.append((identity,"automatic",{}))
    # A pre-coordinator manual history can contain more than the latest
    # operation. A missing current reservation is not proof it recovered.
    # Only import records for the exact target; keep conflicting evidence held.
    if manual_candidates is None:
        manual_candidates = legacy_manual_candidates({address})
    candidates.extend(manual_candidates.get(address, ()))
    # Prefer ambiguity over certainty when the sources disagree. Definite
    # non-send is left to existing authorization and bounded retry rules.
    held=[(identity,mode,entry) for identity,mode,entry in candidates
          if entry.get("state") not in COORDINATOR_DEFINITE]
    if not held:
        return None
    identity,mode,entry=held[-1]
    status="accepted" if all(e.get("state")=="accepted" for _,_,e in held) else "uncertain"
    enrollment=entry.get("enrollment_id")
    # Missing legacy identity cannot authorize recovery of a replaced host.
    if any(e.get("enrollment_id")!=enrollment for _,_,e in held):
        enrollment=None
    name=node.get("cluster","")
    return dict(schema=1,address=address,enrollment_id=enrollment,
                operation_id=identity,outage_id=identity,mode=mode,state=status,
                feeds=coordinator_feeds(config,node),recovery_seconds=config.get("recovery_seconds",0),
                coordinated=bool(name and cluster_mode(config,name)=="coordinated"),
                recovered=False,recovery=0,boot_id=coordinator_boot(),completed_at=time.time(),
                completed_mono=time.monotonic(),legacy_import=True,
                legacy_sources=sorted({i for i,_,_ in held}))


def coordinator_import_legacy(config,node,manual_candidates=None):
    # Caller holds target lease. Never replace an existing coordinator record.
    if coordinator_read(node["ip"]) is not None:
        return
    record=legacy_target_evidence(config,node,manual_candidates)
    if record is not None:
        persist_json(STATE,record,coordinator_path(node["ip"]).name)


def coordinator_import_leased(config, nodes):
    missing = [n for n in nodes if coordinator_read(n["ip"]) is None]
    if not missing:
        return
    candidates = legacy_manual_candidates({n["ip"] for n in missing})
    for node in missing:
        coordinator_import_legacy(config, node, candidates)


def coordinator_import_missing(config):
    missing = [n for n in config.get("nodes", []) if coordinator_read(n["ip"]) is None]
    # Remote nodes share the controller lease; the local controller host
    # needs its existing exclusive lease. Never wait behind a busy target.
    for local in (False, True):
        members = [n for n in missing if bool(n.get("local")) == local]
        if not members:
            continue
        locks = acquire_targets(members)
        if locks is not None:
            try:
                coordinator_import_leased(config, members)
            finally:
                release_targets(locks)
            continue
        # Preserve independent progress if one member is contended.
        for node in members:
            locks = acquire_targets([node])
            if locks is None:
                continue
            try:
                coordinator_import_legacy(config, node)
            finally:
                release_targets(locks)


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
    if not incident_capacity_available(targets):
        LOG.error("Incident storage headroom exhausted; automatic shutdown deferred before intent. Administrative action required.")
        return
    planned = len(targets)
    targets, locks = acquire_automatic_batch(config, targets, busy, worker)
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


def scoped_automatic_step(c, state, readings, now, worker=None, clock=None, sample_started=None):
    clock = now if clock is None else clock
    coordinator_import_missing(c)
    recovery_blocked = coordinator_busy_scopes(c, worker)
    if sample_started is not None and not 0 <= clock - sample_started <= max(25, c["poll"] * 3 + 10):
        # Stale collection intervals cannot establish fresh outage evidence.
        readings = [(address, None) for address, _ in readings]
    coordinator_recover(c, readings, clock, state.get("coordinator_epoch", "legacy"), sample_started, recovery_blocked)
    targets, reasons, attempts, selected_groups, readings = scoped_plan(c, state, readings, clock, recovery_blocked)
    scopes, cluster_scopes = state["node_scopes"], state["cluster_scopes"]
    retained = retain_battery_cutoffs(c, state, readings, clock, sample_started, recovery_blocked)
    targets = coordinator_available(c, targets)
    retained_stages = retain_stage_cutoffs(c, state, targets, clock, sample_started, attempts)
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
    def mark(admitted):
        for n in admitted:
            scopes[n["ip"]]["sent"] = dict(incident_id=record["incident_id"], at=now)
            scopes[n["ip"]]["retry_blocked"] = False
        admitted_groups = {n.get("cluster") for n in admitted}
        for name in selected_groups:
            if name in admitted_groups:
                cluster_scopes[name]["sent"] = True
    snapshot = dict(c, nodes=list(c["nodes"]), _batch_started=time.monotonic(),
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
    if c.get("protection") is not True or not c.get("authorization"):
        return
    # Use one per-node incident path even for global threshold configurations.
    return scoped_automatic_step(c, state, readings, now, worker, clock, sample_started)
