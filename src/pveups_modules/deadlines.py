# SSH has an eight-second subprocess timeout. Three readiness checks, two
# two-second pauses and a single poweroff request can consume 36 seconds.
SSH_WINDOW = 8
POWEROFF_WINDOW = 36
FINAL_BARRIER_WINDOW = 8


def guest_deadline(start, configured_limit, initial_budget, batch_started=None):
    """Reserve the final poweroff window from known battery time, not wall time."""
    end = start + configured_limit
    if initial_budget is not None:
        end = min(end, (start if batch_started is None else batch_started)
                  + initial_budget - POWEROFF_WINDOW)
    return end


def tighten_guest_deadline(end, now, current_budget):
    if current_budget is None:
        return end
    return min(end, now + current_budget - POWEROFF_WINDOW)


def time_for_request(end, now, window=SSH_WINDOW):
    return now + window <= end


def final_dispatch_deadline(start, guest_end, now, emergency=False):
    """Final readiness and power request share one bounded window.

    Explicit native fallback retains one immediate emergency window if the
    estimated battery budget has already been exhausted. This is not a
    guarantee that physical power will remain available.
    """
    end = min(guest_end + POWEROFF_WINDOW, now + POWEROFF_WINDOW)
    if emergency and guest_end <= start:
        end = min(start + POWEROFF_WINDOW, now + POWEROFF_WINDOW)
    return end

def stage_window(config, nodes, cluster_mode, cluster_settings):
    """Maximum wall-clock allocation for one parallel stage, including final send."""
    windows = [POWEROFF_WINDOW]
    for name in {n.get("cluster", "") for n in nodes}:
        if name and cluster_mode(config, name) == "coordinated":
            windows.append(cluster_settings(config, name).get("deadline", 180) + POWEROFF_WINDOW)
    return max(windows)


def stage_cutoff(batch_start, allocated, stage_start, window):
    """Later stages cannot restart the original cumulative budget."""
    return min(batch_start + allocated + window, stage_start + window)


def battery_cutoff(c, nodes, readings, sampled_at, reserve):
    """Absolute monotonic limit; missing estimates never create extra time."""
    if sampled_at is None:
        return None
    budget = runtime_budget(c, nodes, readings, reserve)
    return None if budget is None else sampled_at + budget


def latest_battery_cutoff(c, nodes, reserve):
    readings, sampled_at = latest_runtime_sample(c)
    return battery_cutoff(c, nodes, readings, sampled_at, reserve)


def retain_battery_cutoffs(c, state, readings, clock, sample_started, blocked):
    """Monitor-owned outage estimates; never grant delivery authority.

    Retain the earliest known expiry across polls and same-boot restarts.
    Only continuous utility on all old/current feeds releases the estimate.
    """
    if sample_started is None:
        return {}
    boot = state.get("clock_boot_id")
    if not boot or not 0 <= sample_started <= clock:
        return {}
    if state.get("battery_cutoff_boot") != boot:
        state["battery_cutoff_boot"] = boot
        state["battery_cutoffs"] = {}
    records = state.setdefault("battery_cutoffs", {})
    by_address = dict(readings)
    result = {}
    # Keep records for configured inventory only; delivery evidence is separate.
    active = {n["ip"] for n in c["nodes"]}
    for address in list(records):
        if address not in active:
            del records[address]
    for n in c["nodes"]:
        address = n["ip"]
        feeds = set(coordinator_feeds(c, n))
        rec = records.get(address)
        if rec is not None:
            feeds.update(rec["feeds"])
        relevant = [(a, by_address.get(a)) for a in feeds]
        # Explicit historical dependencies remain relevant until recovery.
        candidate = cluster_budget(dict(c), [dict(n, ups_ips=sorted(feeds))],
                                   relevant, 0, node_policy, validate_reading)
        if candidate is not None:
            cutoff = sample_started + candidate
            if rec is None:
                rec = records[address] = dict(cutoff=cutoff, feeds=sorted(feeds),
                                              recovery=0)
            else:
                previous = rec.get("cutoff")
                rec["cutoff"] = cutoff if previous is None else min(previous, cutoff)
        if rec is None:
            continue
        rec["feeds"] = sorted(feeds)
        restored = bool(feeds) and all(utility_reading(by_address.get(a)) for a in feeds)
        if rec.get("recovery_epoch") != state.get("coordinator_epoch"):
            rec.update(recovery=0, recovery_since=None, recovery_last=None,
                       recovery_epoch=state.get("coordinator_epoch"))
        if recovery_step(c, rec, restored and address not in blocked, clock):
            del records[address]
        else:
            if rec.get("cutoff") is not None:
                result[address] = rec["cutoff"]
    return result


def retain_stage_cutoffs(c, state, targets, clock, sample_started, attempts=None):
    """Allocate once per eligible target/outage, before nonblocking admission.

    Stage windows are cumulative within the initial eligible batch. A later
    independent target gets its own first eligibility time, not a deadline
    inherited from unrelated incidents. Recovery uses the same feed evidence
    and boot identity as retained battery estimates.
    """
    if sample_started is None or not state.get("clock_boot_id"):
        return {}
    if state.get("battery_cutoff_boot") != state["clock_boot_id"]:
        return {}
    records = state["battery_cutoffs"]
    attempts = attempts or {}
    allocated = 0
    for stage, members in stage_batches(c, targets):
        window = stage_window(c, members, cluster_mode, cluster_settings)
        for n in members:
            address = n["ip"]
            name = n.get("cluster", "")
            own_window = window if name and cluster_mode(c, name) == "coordinated" else POWEROFF_WINDOW
            rec = records.setdefault(address, dict(cutoff=None, feeds=coordinator_feeds(c, n), recovery=0))
            # The initial stage allocation never renews. The planner may
            # separately authorize exactly one native readiness retry, with
            # matching enrollment, definite non-send and fresh battery evidence.
            rec.setdefault("stage_cutoff", clock + allocated + own_window)
            if attempts.get(address) == 2 and own_window == POWEROFF_WINDOW:
                rec.setdefault("retry_stage_cutoff", clock + allocated + POWEROFF_WINDOW)
        allocated += window
    return {n["ip"]: records[n["ip"]].get(
                "retry_stage_cutoff", records[n["ip"]]["stage_cutoff"])
            if attempts.get(n["ip"]) == 2 else records[n["ip"]]["stage_cutoff"]
            for n in targets}
