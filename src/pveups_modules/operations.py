import threading
import time
import secrets


class OperationJournal:
    """Separate, atomic operation record; never used as authority to replay a command."""
    def __init__(self, nodes, kind, publish, clock=None, operation_id=None, owner_instance=None):
        self.clock = runtime_wall if clock is None else clock
        self.publish = publish
        self.lock = threading.Lock()
        self.record = dict(id=operation_id or secrets.token_hex(16), kind=kind,
                           started=self.clock(), updated=self.clock(), status="running",
                           nodes={n["ip"]: dict(state="pending", name=n.get("name", n["ip"]),
                                                enrollment_id=n.get("enrollment_id")) for n in nodes})
        if owner_instance is not None:
            self.record["owner_instance"] = owner_instance
        self.publish(self.record)

    def update(self, address, state, result=None):
        with self.lock:
            if address not in self.record["nodes"]:
                return
            target = self.record["nodes"][address]
            if target.get("state") == state and target.get("result") == result:
                return
            target.update(state=state, result=result)
            self.record["updated"] = self.clock()
            self.publish(self.record)

    def finish(self, results, classify):
        with self.lock:
            answers = {}
            for address, result in results:
                answers.setdefault(address, []).append(result)
            for address, target in self.record["nodes"].items():
                values = answers.get(address, [])
                result = values[0] if len(values) == 1 else None
                target.update(state=classify(result), result=result)
            self.record.update(status="finished", updated=self.clock())
            self.publish(self.record)

    def interrupted(self):
        with self.lock:
            for target in self.record["nodes"].values():
                if target["state"] not in ("accepted", "readiness_failed", "not_sent"):
                    target.update(state="uncertain", result="Operation interrupted; verify independently")
            self.record.update(status="interrupted", updated=self.clock())
            self.publish(self.record)


def operation_summary(record, active=None):
    """Public view excludes enrollment identifiers and any raw configuration."""
    status = record["status"]
    if status == "running" and active is False:
        status = "interrupted_or_unknown"
    return dict(id=record["id"], kind=record["kind"], status=status,
                started=record["started"], updated=record["updated"],
                nodes={a: {k: n.get(k) for k in ("name", "state", "result")}
                       for a, n in record["nodes"].items()})


def operation_owner_path(identity):
    if not isinstance(identity,str) or not re.fullmatch("[0-9a-f]{32}",identity):
        fail("Invalid operation owner identity.")
    return STATE / ("operation-owner-"+identity+".lock")


def operation_owner_acquire(identity):
    """Unique per-operation lease, held from durable intent through outcomes."""
    import fcntl
    fd=os.open(operation_owner_path(identity),os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        stream=os.fdopen(fd,"wb")
    except BaseException:
        os.close(fd)
        raise
    try:
        fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return stream
    except BaseException:
        stream.close()
        raise


def operation_active(record):
    """Never infer one worker's activity from a monitor-wide/manual lock."""
    import fcntl
    try:
        path=operation_owner_path(record.get("id"))
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as stream:
            st=os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600:
                return False
            try:
                fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
                return False
            except BlockingIOError:
                return True
    except (OSError,RuntimeError,ValueError,TypeError):
        return False


def operation_read(path):
    """Bounded private record read for restart reconciliation."""
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        st=os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid()
                or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600):
            fail("Unsafe operation evidence.")
        raw=stream.read(4*1024*1024+1)
    if len(raw)>4*1024*1024:
        fail("Oversized operation evidence.")
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:
                fail("Duplicate operation field.")
            result[key]=value
        return result
    data=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(data,dict):
        fail("Invalid operation evidence.")
    return data


# Admission locks serialize index initialization for each operation mode.
# A pending marker precedes every reservation and journal write.
PENDING_LIMIT = 4096


def pending_sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def pending_directory(mode):
    if mode not in ("automatic", "manual"):
        fail("Invalid operation index mode.")
    path = STATE / (mode + "-pending")
    try:
        path.mkdir(mode=0o700)
        pending_sync(STATE)
    except FileExistsError:
        pass
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        fail("Unsafe pending operation index.")
    return path


def pending_ready(mode):
    path = pending_directory(mode) / "ready.json"
    if not os.path.lexists(path):
        return False
    if operation_read(path) != {"schema": 1, "mode": mode}:
        fail("Invalid pending operation index version.")
    return True


def pending_ids(mode):
    directory = pending_directory(mode)
    result = []
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.name == "ready.json":
                continue
            if re.fullmatch(r"\.incident-[a-z0-9_]+", entry.name):
                # Incomplete atomic writes do not establish authority.
                continue
            if not re.fullmatch(r"[0-9a-f]{32}\.json", entry.name):
                fail("Invalid pending operation index member.")
            identity = entry.name[:-5]
            if operation_read(directory / entry.name) != {"schema": 1, "mode": mode, "id": identity}:
                fail("Pending operation index identity differs.")
            result.append(identity)
            if len(result) > PENDING_LIMIT:
                fail("Pending operation index requires offline reconciliation.")
    return result


def pending_begin(mode, identity):
    operation_owner_path(identity)
    directory = pending_directory(mode)
    path = directory / (identity + ".json")
    if os.path.lexists(path):
        fail("Duplicate pending operation identity.")
    persist_json(directory, {"schema": 1, "mode": mode, "id": identity}, path.name)


def pending_finish(mode, identity):
    operation_owner_path(identity)
    directory = pending_directory(mode)
    path = directory / (identity + ".json")
    if not os.path.lexists(path):
        return
    if operation_read(path) != {"schema": 1, "mode": mode, "id": identity}:
        fail("Pending operation index identity differs.")
    path.unlink()
    pending_sync(directory)


def pending_initialize(mode):
    persist_json(pending_directory(mode), {"schema": 1, "mode": mode}, "ready.json")


def operation_reconcile(path):
    """Called only with monitor-wide or manual admission exclusion held.

    No transport, no retry, no deletion. An existing terminal outcome is
    retained; all other unfinished targets become explicitly uncertain.
    """
    record=operation_read(path)
    identity=record.get("id")
    operation_owner_path(identity)
    # Bind an archived journal to its filename before consulting its owner
    # lease or rewriting any evidence, including terminal records.
    if path.name not in ("manual-operation.json",
                         "manual-operation-"+identity+".json",
                         "automatic-operation-"+identity+".json"):
        fail("Operation journal identity differs; evidence preserved.")
    if record.get("status")!="running" or operation_active(record):
        return record
    nodes=record.get("nodes")
    if not isinstance(nodes,dict) or not nodes or any(not isinstance(n,dict) for n in nodes.values()):
        fail("Invalid orphan operation inventory.")
    for target in nodes.values():
        if target.get("state") not in ("accepted","readiness_failed","not_sent","expired","preflight_failed"):
            target.update(state="uncertain",result="Operation interrupted; verify independently")
    record.update(status="interrupted",updated=runtime_wall(),reconciled_at=runtime_wall())
    save_state(record,path.name)
    return record


def reconcile_automatic_startup():
    """Monitor admission held; stream historical records, never replay them.

    The immutable history remains separate from current reservations. One
    bounded journal and incident are resident at a time, rather than retaining
    the complete archive in RAM.
    """
    ready = pending_ready("automatic")
    identities = pending_ids("automatic")
    journals = (STATE / automatic_journal_name(i) for i in identities) if ready else STATE.glob("automatic-operation-*.json")
    for path in journals:
        if not os.path.lexists(path):
            continue
        if not re.fullmatch(r"automatic-operation-[0-9a-f]{32}\.json", path.name):
            continue
        record = operation_reconcile(path)
        if automatic_journal_name(record.get("id")) != path.name:
            fail("Automatic operation identity differs.")
    state = read_state()
    changed = False
    def reconcile_record(record):
        nonlocal changed
        identity = record.get("incident_id")
        operation_owner_path(identity)
        if operation_active({"id": identity}):
            return
        delivery = record.get("delivery", {})
        if not isinstance(delivery, dict):
            fail("Invalid incident delivery evidence.")
        modified = False
        journal = None
        for address, target in delivery.items():
            if not isinstance(target, dict):
                fail("Invalid incident target evidence.")
            if target.get("state") != "dispatching":
                continue
            if journal is None:
                path = STATE / automatic_journal_name(identity)
                journal = operation_read(path) if os.path.lexists(path) else {}
                if journal and journal.get("id") != identity:
                    fail("Automatic operation identity differs.")
            known = journal.get("nodes", {}).get(address, {})
            if (known.get("enrollment_id") == target.get("enrollment_id")
                    and known.get("state") == "accepted"):
                target.update(state="accepted", result=known.get("result"))
            else:
                target.update(state="uncertain", result="Operation interrupted; verify independently")
            modified = True
        if modified:
            record["results"] = [(address, target.get("result")) for address, target in delivery.items()]
            record["reconciled_at"] = runtime_wall()
            persist_incident_evidence(record)
            changed = True
        for scope in state.get("node_scopes", {}).values():
            ref = scope.get("sent")
            if isinstance(ref, dict) and ref.get("incident_id") == identity:
                scope["retry_blocked"] = True
                changed = True
    evidence = (STATE / ("incident-evidence-" + i + ".json") for i in identities) if ready else STATE.glob("incident-evidence-*.json")
    for path in evidence:
        if not os.path.lexists(path):
            continue
        if not re.fullmatch(r"incident-evidence-[0-9a-f]{32}\.json", path.name):
            continue
        record = operation_read(path)
        if path.name != "incident-evidence-" + str(record.get("incident_id")) + ".json":
            fail("Incident evidence identity differs.")
        reconcile_record(record)
    for record in [state.get("sent"), *state.get("incidents", [])]:
        if isinstance(record, dict) and isinstance(record.get("incident_id"), str):
            reconcile_record(record)
    if changed:
        save_state(state)
    # Per-target reservations remain authoritative even without a journal.
    for identity in identities:
        if not operation_active({"id": identity}):
            pending_finish("automatic", identity)
    if not ready:
        pending_initialize("automatic")


def reconcile_manual_history(*, all_archives=False):
    """Caller holds manual-operation.lock, so no new manual writer races."""
    latest=STATE/"manual-operation.json"
    if os.path.lexists(latest):
        record=operation_reconcile(latest)
        identity=record.get("id")
        operation_owner_path(identity)
        archive=STATE/("manual-operation-"+identity+".json")
        if os.path.lexists(archive):
            operation_reconcile(archive)
        else:
            # Preserve pre-coordinator latest history before overwriting it.
            save_state(record,archive.name)
    ready = pending_ready("manual")
    identities = pending_ids("manual")
    paths = (STATE / ("manual-operation-" + i + ".json") for i in identities) if ready else STATE.glob("manual-operation-*.json")
    for path in paths:
        if os.path.lexists(path) and re.fullmatch(r"manual-operation-[0-9a-f]{32}\.json", path.name):
            record = operation_reconcile(path)
            if path.name != "manual-operation-" + str(record.get("id")) + ".json":
                fail("Manual operation identity differs.")
    for identity in identities:
        if not operation_active({"id": identity}):
            pending_finish("manual", identity)
    if not ready:
        pending_initialize("manual")


def reconcile_manual_startup():
    import fcntl
    with open(STATE/"manual-operation.lock","a") as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return
        reconcile_manual_history(all_archives=True)
