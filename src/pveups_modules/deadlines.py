# SSH has an eight-second subprocess timeout. Three readiness checks, two
# two-second pauses and a single poweroff request can consume 36 seconds.
SSH_WINDOW = globals().get("COORDINATED_SSH_WINDOW", 8)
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


def checkpoint_battery_clock(c, state, boot, clock, wall):
    """Rebase persisted limits without granting a new outage budget on reboot.

    A wall clock cannot prove downtime; use it only as a conservative deduction
    from the last monotonic remainder. Missing/backwards/inconsistent time
    expires old timing authority. Durable operation latches are independent.
    """
    records = state.setdefault("battery_cutoffs", {})
    old_boot = state.get("battery_cutoff_boot")
    prior = state.get("battery_cutoff_checkpoint", {})
    def finite(value):
        return type(value) in (int, float) and math.isfinite(value)
    valid = (isinstance(prior, dict) and prior.get("boot") == old_boot
             and prior.get("reliable") is True
             and all(finite(x) for x in (prior.get("mono"), prior.get("wall"), clock, wall)))
    reliable = finite(clock) and finite(wall)
    if old_boot and old_boot != boot:
        elapsed = wall - prior["wall"] if valid else -1
        def translated(value):
            if not finite(value) or not valid or elapsed < 0:
                return clock
            return clock + value - prior["mono"] - elapsed
        for rec in records.values():
            for key in ("cutoff", "positive_cutoff", "stage_cutoff", "retry_stage_cutoff"):
                if rec.get(key) is not None:
                    rec[key] = translated(rec[key])
            for estimate in rec.get("feed_cutoffs", {}).values():
                estimate["cutoff"] = translated(estimate["cutoff"])
                estimate.update(recovery=0, recovery_since=None, recovery_last=None)
            rec.update(recovery=0, recovery_since=None, recovery_last=None)
    elif old_boot == boot and records and prior:
        reliable = (valid and wall >= prior["wall"] and clock >= prior["mono"]
                    and abs((wall-prior["wall"])-(clock-prior["mono"])) <= max(10, c["poll"]*2))
    state["battery_cutoff_boot"] = boot
    state["battery_cutoff_checkpoint"] = dict(boot=boot, mono=clock, wall=wall, reliable=reliable)


def update_battery_record(c, rules, rec, assigned, feeds, by_address, clock, sample_started, blocked, epoch):
    """Pure per-node battery retention; caller has already rebased the clock."""
    valid = {}
    for feed in assigned:
        try:
            valid[feed] = validate_reading(by_address.get(feed))
        except RuntimeError:
            pass
    battery = {feed: r for feed, r in valid.items() if r["source"] == 5}
    if rec is None:
        if not battery:
            return None
        rec = dict(cutoff=None, feeds=sorted(feeds), recovery=0)
    previous = rec.get("cutoff")
    eligible = "stage_cutoff" in rec
    previous_positive = rec.get("positive_estimate") is not False or rec.get("positive_cutoff") is not None
    # Old scalar records lack per-feed provenance. Keep an already
    # allocated limit; before first ALL eligibility a scalar from a
    # partial outage cannot establish the redundant target's cutoff.
    legacy = "feed_cutoffs" not in rec
    if legacy and eligible and previous is not None:
        rec.setdefault("positive_cutoff", previous)
    estimates = rec.setdefault("feed_cutoffs", {})
    for feed in assigned:
        estimate = estimates.get(feed)
        r = battery.get(feed)
        if r is not None:
            cutoff = sample_started + r["runtime"] * 60
            if estimate is None:
                estimate = estimates[feed] = dict(cutoff=cutoff, recovery=0,
                                                 zero_only=r["runtime"] == 0)
            elif r["runtime"] > 0:
                if estimate.get("zero_only") is True:
                    # No positive authority existed; a quantized zero is
                    # not a hard bound on the first positive observation.
                    estimate.update(cutoff=cutoff, zero_only=False)
                else:
                    estimate["cutoff"] = min(estimate["cutoff"], cutoff)
                    estimate["zero_only"] = False
            # A later zero never erases or tightens an established
            # positive deadline. Legacy records without provenance are
            # conservatively treated as hard bounds.
        if estimate is None:
            continue
        if estimate.get("recovery_epoch") != epoch:
            estimate.update(recovery=0, recovery_since=None, recovery_last=None,
                            recovery_epoch=epoch)
        if recovery_step(c, estimate, utility_reading(valid.get(feed))
                         and not blocked, clock):
            del estimates[feed]
    redundant = rules.get("ups_policy", "any") == "all"
    utility = redundant and any(utility_reading(r) for r in valid.values())
    selected_estimates = [estimates[feed] for feed in (battery if redundant else assigned)
                          if feed in estimates]
    hard = [e["cutoff"] for e in selected_estimates if e.get("zero_only") is not True]
    zero = [e["cutoff"] for e in selected_estimates if e.get("zero_only") is True]
    candidates = hard or zero
    candidate = (max(candidates) if redundant else min(candidates)) if candidates and not utility else None
    if not eligible and utility:
        rec["cutoff"] = None
    elif candidate is not None:
        # An allocated stage is never renewed. A retained zero-only
        # observation can be replaced by the first actual positive bound,
        # but a previously established hard bound cannot be extended.
        retain_previous = (eligible and previous_positive) or (legacy and not redundant)
        rec["cutoff"] = min(previous, candidate) if previous is not None and retain_previous else candidate
    positive = candidate is not None and bool(hard)
    rec["positive_estimate"] = positive
    if eligible and positive:
        current = rec.get("positive_cutoff")
        rec["positive_cutoff"] = candidate if current is None else min(current, candidate)
    rec["feeds"] = sorted(feeds)
    restored = bool(feeds) and all(utility_reading(by_address.get(feed)) for feed in feeds)
    if rec.get("recovery_epoch") != epoch:
        rec.update(recovery=0, recovery_since=None, recovery_last=None, recovery_epoch=epoch)
    if recovery_step(c, rec, restored and not blocked, clock):
        return None
    return rec


def retain_battery_cutoffs(c, state, readings, clock, sample_started, blocked, replay_capture=None, clock_capture=None):
    """Keep per-feed estimates and a nonrenewable limit after eligibility.

    ALL-policy targets can use the last confirmed surviving battery path;
    an exhausted earlier feed cannot consume a different feed's runtime.
    Historical dependencies are still required for outage recovery.
    """
    boot = state.get("clock_boot_id")
    if not boot:
        return {}
    wall = runtime_wall()
    clock_snapshot = None
    old_boot = state.get("battery_cutoff_boot")
    if clock_capture is not None:
        try:
            clock_snapshot = clock_replay_input(c, state, boot, clock, wall)
        except Exception:
            pass
    checkpoint_battery_clock(c, state, boot, clock, wall)
    if clock_snapshot is not None:
        try:
            clock_capture.update(input=clock_snapshot,
                expected=clock_state_projection(state, boot, old_boot, state.get("coordinator_epoch")))
        except Exception:
            clock_capture.clear()
    records = state["battery_cutoffs"]
    if (sample_started is None or not 0 <= sample_started <= clock
            or clock - sample_started > max(25, c["poll"] * 3 + 10)):
        return {a: r["cutoff"] for a, r in records.items()
                if r.get("cutoff") is not None}
    by_address = dict(readings)
    result = {}
    active = {n["ip"] for n in c["nodes"]}
    for address in list(records):
        if address not in active:
            del records[address]
    for n in c["nodes"]:
        address = n["ip"]
        rules, selected = node_policy(c, n)
        assigned = selected or {u["ip"] for u in c["ups"]}
        feeds = set(coordinator_feeds(c, n))
        rec = records.get(address)
        if rec is not None:
            feeds.update(rec["feeds"])
        epoch = state.get("coordinator_epoch")
        snapshot = None
        if replay_capture is not None:
            try:
                snapshot = battery_replay_input(c, rules, rec, assigned, feeds, by_address,
                                                clock, sample_started, address in blocked, epoch)
            except Exception:
                pass
        rec = update_battery_record(c, rules, rec, assigned, feeds, by_address, clock,
                                    sample_started, address in blocked, epoch)
        if rec is None:
            records.pop(address, None)
        else:
            records[address] = rec
            if rec.get("cutoff") is not None:
                result[address] = rec["cutoff"]
        if snapshot is not None:
            try:
                replay_capture[address] = dict(input=snapshot, expected=battery_record_projection(rec, epoch))
            except Exception:
                pass
    return result


def allocate_stage_record(rec, clock, allocated, own_window, attempt):
    """Pure allocation step shared by historical replay and the monitor."""
    rec.setdefault("stage_cutoff", clock + allocated + own_window)
    if rec.get("positive_estimate") and rec.get("cutoff") is not None:
        rec.setdefault("positive_cutoff", rec["cutoff"])
    if attempt == 2 and own_window == POWEROFF_WINDOW:
        rec.setdefault("retry_stage_cutoff", clock + allocated + POWEROFF_WINDOW)
    return rec.get("retry_stage_cutoff", rec["stage_cutoff"]) if attempt == 2 else rec["stage_cutoff"]


def retain_stage_cutoffs(c, state, targets, clock, sample_started, attempts=None, replay_capture=None):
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
            before = None
            if replay_capture is not None:
                try:
                    before = stage_record_projection(rec)
                except Exception:
                    replay_capture["invalid"] = True
            result = allocate_stage_record(rec, clock, allocated, own_window, attempts.get(address, 1))
            if before is not None:
                record_stage_trace(replay_capture, address, stage, window, allocated, own_window,
                                   attempts.get(address, 1), clock, before, rec, result)
        allocated += window
    return {n["ip"]: records[n["ip"]].get(
                "retry_stage_cutoff", records[n["ip"]]["stage_cutoff"])
            if attempts.get(n["ip"]) == 2 else records[n["ip"]]["stage_cutoff"]
            for n in targets}


def deadline_diagnostics(config, state, telemetry, clock, boot):
    """Bounded display-only projection of retained decision limits.

    Never used for admission, power authority or a promise of remaining battery
    runtime. Refuse a mixed telemetry/decision generation, boot or stale poll.
    """
    def finite(v):
        return type(v) in (int,float) and math.isfinite(v)
    if config.get("protection") is not True or not config.get("authorization"):
        return {"status":"disarmed","nodes":{}}
    prior=state.get("battery_cutoff_checkpoint",{})
    sampled=telemetry.get("sample_started")
    tick=prior.get("mono")
    if (telemetry.get("generation")!=config.get("generation") or telemetry.get("boot_id")!=boot
            or state.get("battery_cutoff_boot")!=boot or prior.get("boot")!=boot
            or prior.get("reliable") is not True or not all(finite(v) for v in (clock,sampled,tick))
            or not 0<=sampled<=tick<=clock or clock-sampled>max(25,config["poll"]*3+10)):
        return {"status":"unavailable","nodes":{}}
    records=state.get("battery_cutoffs",{})
    nodes={}
    def seconds(value):
        if value is None:
            return None
        if not finite(value):
            raise ValueError("Invalid retained cutoff.")
        return min(10080 * 60,max(0,math.floor(value-clock)))
    for node in config["nodes"]:
        address=node["ip"]
        scope=state.get("node_scopes",{}).get(address,{})
        if scope.get("authorization")!=config["authorization"]:
            continue
        rec=records.get(address)
        if not isinstance(rec,dict):
            continue
        policy,selected=node_policy(config,node)
        feeds=rec.get("feed_cutoffs",{})
        if not isinstance(feeds,dict):
            continue
        assigned=selected or {u["ip"] for u in config["ups"]}
        estimate=rec.get("cutoff")
        stage=rec.get("stage_cutoff")
        positive=rec.get("positive_cutoff")
        retry=rec.get("retry_stage_cutoff")
        nodes[address]=dict(policy=policy.get("ups_policy","any"), battery_seconds=seconds(estimate),
                            positive_seconds=seconds(positive),stage_seconds=seconds(stage),
                            retry_stage_seconds=seconds(retry),
                            feeds={a:seconds(feeds[a]["cutoff"]) for a in sorted(assigned) if a in feeds},
                            emergency_estimate=estimate is not None and estimate<=sampled and
                                positive is None and rec.get("positive_estimate") is False)
    return {"status":"retained_estimates","nodes":nodes}
