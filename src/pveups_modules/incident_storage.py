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


def incident_storage_health(nodes):
    """Read-only capacity estimate, not a reservation or a delivery guarantee."""
    minimum_bytes = 4*1024*1024 + len(nodes)*256*1024
    minimum_inodes = 64 + len(nodes)*8
    try:
        v = os.statvfs(STATE)
        free = v.f_bavail*v.f_frsize
        inodes = None if v.f_files == 0 else v.f_favail
        if free < 0 or (inodes is not None and inodes < 0):
            raise ValueError("Invalid filesystem capacity.")
    except (OSError, ValueError):
        return dict(status="unknown", free_bytes=None, free_inodes=None,
                    required_bytes=minimum_bytes, required_inodes=minimum_inodes)
    critical = free < minimum_bytes or (inodes is not None and inodes < minimum_inodes)
    low = free < HISTORY_MIN_FREE_BYTES or (inodes is not None and inodes < HISTORY_MIN_FREE_INODES)
    return dict(status="critical" if critical else "low" if low else "ready",
                free_bytes=free, free_inodes=inodes, required_bytes=minimum_bytes,
                required_inodes=minimum_inodes)


def incident_disk_usage():
    """Advisory filesystem utilization, separate from dispatch admission.

    Use occupied blocks plus blocks available to the unprivileged monitor;
    root-only reserved blocks are not usable headroom. Match df's convention.
    """
    unknown = dict(status="unknown", used_percent=None, used_bytes=None, usable_bytes=None)
    try:
        v = os.statvfs(STATE)
        fields = (v.f_blocks, v.f_bfree, v.f_bavail, v.f_frsize)
        if (any(type(n) is not int for n in fields)
                or not 0 <= v.f_bavail <= v.f_bfree <= v.f_blocks
                or v.f_frsize <= 0):
            return unknown
        used = v.f_blocks - v.f_bfree
        usable = used + v.f_bavail
        if usable <= 0:
            return unknown
        # Exact threshold classification; rounded-down whole percent display.
        percent = used * 100 // usable
        level = "critical" if percent >= 95 else "high" if percent >= 85 else "warning" if percent >= 75 else "normal"
        return dict(status=level, used_percent=percent, used_bytes=used*v.f_frsize,
                    usable_bytes=usable*v.f_frsize)
    except (OSError, ValueError, TypeError, AttributeError):
        return unknown


# Disposable allocation, never an evidence file. Linux fallocate is required;
# sparse or partially allocated files do not count as a ready reserve.
INCIDENT_RESERVE_BYTES = 256 * 1024 * 1024
INCIDENT_RELEASE_MARGIN = 16 * 1024 * 1024
INCIDENT_RESERVE_NAME = ".emergency-capacity.reserve"
INCIDENT_RESERVE_LOCK = ".emergency-capacity.lock"


def incident_reserve_safe(st):
    return (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
            and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600)


def incident_reserve_status():
    """Read-only diagnostic; blocks on the guest filesystem, not a host guarantee."""
    try:
        st = (STATE / INCIDENT_RESERVE_NAME).lstat()
        if not incident_reserve_safe(st):
            return dict(status="unsafe", allocated_bytes=0, target_bytes=INCIDENT_RESERVE_BYTES)
        allocated = min(st.st_size, st.st_blocks * 512)
        ready = st.st_size == INCIDENT_RESERVE_BYTES and allocated >= INCIDENT_RESERVE_BYTES
        return dict(status="ready" if ready else "partial", allocated_bytes=allocated,
                    target_bytes=INCIDENT_RESERVE_BYTES)
    except FileNotFoundError:
        return dict(status="missing", allocated_bytes=0, target_bytes=INCIDENT_RESERVE_BYTES)
    except OSError:
        return dict(status="unknown", allocated_bytes=0, target_bytes=INCIDENT_RESERVE_BYTES)


def incident_reserve_lock(create=False):
    import fcntl
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    if create:
        flags |= os.O_CREAT
    fd = os.open(STATE / INCIDENT_RESERVE_LOCK, flags, 0o600)
    try:
        if not incident_reserve_safe(os.fstat(fd)):
            raise OSError("Unsafe emergency reserve lock.")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return os.fdopen(fd, "r+b")
    except BaseException:
        os.close(fd)
        raise


def provision_incident_reserve(nodes):
    """Optional maintenance: allocate only with abundant space; no dispatch."""
    path = STATE / INCIDENT_RESERVE_NAME
    try:
        with incident_reserve_lock(create=True):
            health = incident_storage_health(nodes)
            status = incident_reserve_status()
            if status["status"] == "ready":
                return True
            if (status["status"] not in ("missing", "partial")
                    or health["status"] != "ready"
                    or health["free_bytes"] < HISTORY_MIN_FREE_BYTES + INCIDENT_RESERVE_BYTES
                    or (health["free_inodes"] is not None
                        and health["free_inodes"] < HISTORY_MIN_FREE_INODES + 2)):
                return False
            if status["status"] == "partial":
                path.unlink()
                pending_sync(STATE)
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            try:
                try:
                    os.posix_fallocate(fd, 0, INCIDENT_RESERVE_BYTES)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                if incident_reserve_status()["status"] != "ready":
                    raise OSError("Emergency reserve not fully allocated.")
                pending_sync(STATE)
                return True
            except (OSError, AttributeError):
                # A failed allocation is disposable, not a journal. The lock
                # prevents concurrent legitimate reserve maintenance/release.
                if incident_reserve_status()["status"] in ("partial", "ready"):
                    path.unlink()
                    pending_sync(STATE)
                return False
    except (OSError, ValueError):
        return False


def release_incident_reserve(nodes):
    """Release only disposable capacity on byte pressure; never grant authority."""
    health = incident_storage_health(nodes)
    if (health["free_bytes"] is None
            or health["free_bytes"] >= health["required_bytes"] + INCIDENT_RELEASE_MARGIN):
        return False
    try:
        with incident_reserve_lock():
            # Recheck under the cross-process nonblocking lock.
            health = incident_storage_health(nodes)
            if (health["free_bytes"] is None
                    or health["free_bytes"] >= health["required_bytes"] + INCIDENT_RELEASE_MARGIN
                    or incident_reserve_status()["status"] not in ("ready", "partial")):
                return False
            (STATE / INCIDENT_RESERVE_NAME).unlink()
            pending_sync(STATE)
        LOG.warning("Emergency incident capacity released; restore storage headroom before replenishment.")
        return True
    except (OSError, ValueError):
        return False


def incident_capacity_available(nodes):
    """Conservative pre-intent headroom check; never delete evidence or bypass."""
    return incident_storage_health(nodes)["status"] in ("ready", "low")


def coordinator_reserve(config, nodes, operation_id, mode):
    release_incident_reserve(nodes)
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
                 recovered=False, recovery=0, boot_id=boot, completed_at=runtime_wall(),
                 completed_mono=runtime_monotonic())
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
        r.update(state=state, completed_at=runtime_wall(), completed_mono=runtime_monotonic(),
                 recovery=0, recovery_since=None, recovery_last=None)
        persist_json(STATE,r,coordinator_path(n["ip"]).name)
