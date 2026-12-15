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
    if r is None or r["recovered"]:
        return False
    if r.get("enrollment_id") != node.get("enrollment_id"):
        return True
    return r["state"] not in COORDINATOR_DEFINITE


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


def coordinator_reserve(config, nodes, operation_id, mode):
    # Check all members under their target leases before publishing any intent.
    if any(coordinator_blocked(n) for n in nodes):
        fail("Shutdown held by shared incident evidence; verify the previous operation and utility recovery.")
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


def coordinator_recover(config, readings, clock, epoch, sample_started=None):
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
            if r.get("enrollment_id")!=n.get("enrollment_id"):
                continue
            if sample_started is not None and r["boot_id"]==boot and sample_started <= r["completed_mono"]:
                continue
            # A crash after intent is ambiguous, but verified fresh utility
            # establishes a new outage boundary; its evidence remains on disk.
            feeds=set(r["feeds"])|set(coordinator_feeds(config,n))
            restored=bool(feeds) and all(utility_reading(by_address.get(a)) for a in feeds)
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
