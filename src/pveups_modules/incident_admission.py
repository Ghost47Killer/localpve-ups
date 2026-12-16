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


def acquire_automatic_batch(config, targets, busy, worker=None, replay_capture=None):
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
    admission_trace_start(replay_capture, config, targets, busy_stages, remote_planned)
    try:
        for stage, members in stage_batches(config, targets):
            if any(s < stage for s in busy_stages):
                admission_trace_event(replay_capture, stage, [], "earlier-busy")
                break
            if stage == 9 and (remote_planned or admitted):
                admission_trace_event(replay_capture, stage, [], "controller-last")
                break
            deferred = False
            for unit in automatic_units(config, members):
                if (any(n["ip"] in busy for n in unit)
                        or (worker is not None and not worker.can_start(unit))):
                    admission_trace_event(replay_capture, stage, unit, "busy-or-worker")
                    deferred = True
                    continue
                acquired = acquire_targets(unit)
                if acquired is None:
                    admission_trace_event(replay_capture, stage, unit, "lease-unavailable")
                    deferred = True
                    continue
                try:
                    coordinator_import_leased(config, unit)
                    if any(coordinator_blocked(n) for n in unit):
                        admission_trace_event(replay_capture, stage, unit, "coordinator-held")
                        deferred = True
                        continue
                    locks.extend(acquired)
                    acquired = None
                    admitted.extend(unit)
                    admission_trace_event(replay_capture, stage, unit, "admitted")
                finally:
                    if acquired is not None:
                        release_targets(acquired)
            if deferred:
                # Admit other same-stage units first, but do not overtake a
                # contended earlier stage. No intent written for deferred units.
                break
        selected = {n["ip"] for n in admitted}
        result = [n for n in targets if n["ip"] in selected]
        admission_trace_finish(replay_capture, result)
        return result, locks
    except BaseException:
        release_targets(locks)
        raise
