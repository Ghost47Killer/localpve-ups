def coordinator_recover(config, readings, clock, epoch, sample_started=None, blocked=()):
    """Only post-operation, continuously valid utility samples can release a latch.

    This releases same-outage suppression, not unresolved evidence. Enrollment
    and both old/current feed dependencies must still match or recover.
    """
    # Both armed and disarmed monitor paths use this recovery authority.
    # A delayed collection must break continuity, not establish utility
    # recovery merely because its final response was successful.
    fresh = (sample_started is None or
             (type(sample_started) in (int, float) and math.isfinite(sample_started)
              and 0 <= clock - sample_started <= max(25, config.get("poll", 5) * 3 + 10)))
    by_address = dict(readings) if fresh else {}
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
                r.update(state="uncertain",boot_id=boot,completed_at=runtime_wall(),completed_mono=runtime_monotonic(),
                         recovery=0,recovery_since=None,recovery_last=None)
                persist_json(STATE,r,coordinator_path(n["ip"]).name)
                # A sample that began before orphan classification is not recovery evidence.
                if sample_started is not None:
                    continue
            if fresh and sample_started is not None and r["boot_id"]==boot and sample_started <= r["completed_mono"]:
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
                r.update(recovered=True,recovered_at=runtime_wall())
            persist_json(STATE,r,coordinator_path(n["ip"]).name)
        finally:
            release_targets(locks)
