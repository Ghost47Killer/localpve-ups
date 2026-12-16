def validate_reading(r):
    if not isinstance(r, dict) or any(type(r.get(k)) is not int for k in ("battery_status", "seconds", "runtime", "charge", "source")):
        raise RuntimeError("Invalid UPS reading.")
    if (
        r["battery_status"] not in (2, 3, 4)
        or r["source"] not in (1, 2, 3, 4, 5, 6, 7)
        or not 0 <= r["charge"] <= 100
        or not 0 <= r["runtime"] <= 10080
        or r["seconds"] < 0
    ):
        raise RuntimeError("Invalid UPS reading.")
    if r["source"] == 1:
        raise RuntimeError("Unknown UPS output source.")
    if r["source"] == 3 and r["seconds"] > 0:
        raise RuntimeError("Inconsistent utility-power reading.")
    return r


def evaluate(c, history, addr, r, now):
    h = history.setdefault(
        addr, {"battery_count": 0, "threshold_count": 0, "last_battery": None, "confirmed": False}
    )
    # A missed/invalid observation breaks consecutive threshold sampling,
    # but must not restart the elapsed timer of a confirmed, recent outage.
    # Use monotonic sample freshness; never infer outage across a long gap.
    last = h["last_battery"]
    since = h.get("battery_since")
    recent = (since is not None and last is not None
              and since <= last <= now <= last + 2 * c.get("poll", 5) + 10)
    established = h.get("outage_start_confirmed", h["confirmed"])

    def break_sequence():
        h.update(threshold_count=0, battery_count=0)
        h["outage_start_confirmed"] = bool(established and recent)
        if not h["outage_start_confirmed"]:
            h["battery_since"] = None

    if r is not None:
        try:
            validate_reading(r)
        except RuntimeError:
            break_sequence()
            return False, "invalid reading"
    if r is None:
        break_sequence()
        elapsed = now - last if last is not None else -1
        return (
            bool(c["loss_timeout"] and h["confirmed"] and elapsed >= c["loss_timeout"]),
            "communication lost during confirmed outage",
        )
    on = r["source"] == 5
    if not on:
        # Other sources (bypass, booster, reducer, off) do not establish battery outage.
        h.update(battery_count=0, threshold_count=0, last_battery=None,
                 confirmed=False, battery_since=None, outage_start_confirmed=False)
        return False, "not on battery"
    if not recent:
        h.update(battery_since=now, battery_count=0, threshold_count=0,
                 confirmed=False, outage_start_confirmed=False)
    h["battery_count"] += 1
    h["last_battery"] = now
    if h["battery_count"] >= 2:
        h["confirmed"] = True
        h["outage_start_confirmed"] = True
    if r["battery_status"] in (3, 4):
        return True, "UPS reports low/depleted battery while on battery"
    limit = c.get("max_battery_seconds", 0)
    # Preserve the confirmed start, but require two fresh battery samples
    # after a gap before the elapsed-time trigger may authorize shutdown.
    if limit and h["battery_count"] >= 2 and now - h["battery_since"] >= limit:
        return True, "maximum time on battery reached"
    critical = r["charge"] <= c["charge"] or r["runtime"] <= c["runtime"]
    h["threshold_count"] = h["threshold_count"] + 1 if critical else 0
    return h["threshold_count"] >= c["confirm"], "battery charge/runtime threshold"


def utility_reading(r):
    try:
        return validate_reading(r)["source"] == 3
    except (RuntimeError, TypeError, KeyError):
        return False


def recovery_step(c, state, restored, now):
    """Require continuous fresh utility samples; zero retains legacy two-poll behavior."""
    last = state.get("recovery_last")
    if not restored or (last is not None and (now < last or now - last > 2 * c.get("poll", 5) + 10)):
        state.update(recovery=0, recovery_since=None, recovery_last=None)
    if not restored:
        return False
    if state.get("recovery_since") is None:
        state["recovery_since"] = now
    state["recovery_last"] = now
    state["recovery"] = min(2, state.get("recovery", 0) + 1)
    return state["recovery"] >= 2 and now - state["recovery_since"] >= c.get("recovery_seconds", 0)


def incident_step(c, state, readings, now, mode, recovery_blocked=False, allow_latched=False):
    # Shared by the monitor and isolated tests. Never performs network I/O.
    if mode != "cluster":
        return []
    reasons = []
    overrides = {u["ip"]: u.get("thresholds", {}) for u in c.get("ups", [])}
    for address, r in readings:
        local = dict(c)
        for key,value in overrides.get(address, {}).items():
            # Explicit node charge/runtime thresholds take precedence.
            # Node policy does not currently override elapsed time.
            if key in ("charge","runtime") and c.get("_node_threshold_override"):
                continue
            if key in ("charge","runtime","max_battery_seconds"):
                local[key] = value
        trip, reason = evaluate(local, state["history"], address, r, now)
        if trip:
            reasons.append(address + " " + reason)
    restored = bool(readings) and all(utility_reading(r) for _, r in readings)
    if recovery_step(c, state, restored and not recovery_blocked, now):
        state["sent"] = None
    if c.get("ups_policy", "any") == "all" and len(reasons) != len(readings):
        return []
    return reasons if state["sent"] is None or allow_latched else []


def initialize_decision_clock(state, boot_id):
    # Keep durable delivery latches; reset timing evidence on reboot/legacy migration.
    scopes = [state, *state.get("node_scopes", {}).values(), *state.get("cluster_scopes", {}).values()]
    for scope in scopes:
        scope.update(recovery=0, recovery_since=None, recovery_last=None)
        if state.get("clock_boot_id") != boot_id:
            scope["history"] = {}
        else:
            for history in scope.get("history", {}).values():
                # Retain only an established outage start on the same boot.
                # Fresh consecutive readings must requalify any authorization.
                established = bool(history.get("outage_start_confirmed", history.get("confirmed", False))
                                   and history.get("battery_since") is not None
                                   and history.get("last_battery") is not None)
                history.update(battery_count=0, threshold_count=0, confirmed=False,
                               outage_start_confirmed=established)
                if not established:
                    history["battery_since"] = None
    state["clock_boot_id"] = boot_id
