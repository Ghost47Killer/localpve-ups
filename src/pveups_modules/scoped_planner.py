def scoped_plan(c, state, readings, clock, recovery_blocked=False, replay_capture=None, planner_capture=None):
    # Independent durable intent per address; prior global intent is inherited
    # conservatively. Reconfiguration/restart never clears an unrecovered latch.
    by_address = dict(readings)
    readings = [(u["ip"], by_address.get(u["ip"])) for u in c["ups"]]
    scopes = state.setdefault("node_scopes", {})
    previous = state.get("sent")
    # Runtime passes affected addresses; retain the bool contract for pure simulations.
    def blocked(address):
        return recovery_blocked if isinstance(recovery_blocked, bool) else address in recovery_blocked
    authorization = c["authorization"]
    targets, reasons = [], []
    attempts = {}
    known_records = {r.get("incident_id"): r for r in state.get("incidents", [])
                     if isinstance(r, dict) and r.get("incident_id")}
    external_controller = not any(n.get("local") for n in c["nodes"])
    triggered_groups = set()
    selected_groups = []
    for n in c["nodes"]:
        address = n["ip"]
        inherited=previous
        if isinstance(previous,dict) and isinstance(previous.get("delivery"),dict) and address not in previous["delivery"]:
            inherited=None
        ns = scopes.setdefault(address, dict(history={}, sent=inherited, recovery=0))
        if ns.get("authorization") != authorization:
            ns.update(history={}, recovery=0, recovery_since=None, recovery_last=None,
                      authorization=authorization, retry_blocked=True)
        policy, selected = node_policy(c, n)
        relevant = [(a, r) for a, r in readings if not selected or a in selected]
        snapshot = None
        if replay_capture is not None:
            try:
                snapshot = capture_replay_input(policy, ns, relevant, clock, blocked(address))
            except Exception:
                # Diagnostic capture must never change the decision path.
                pass
        trips = incident_step(policy, ns, relevant, clock, "cluster", blocked(address), allow_latched=True)
        if snapshot is not None:
            try:
                replay_capture[address] = capture_replay_result(snapshot, trips, ns)
            except Exception:
                pass
        disabled = n.get("policy_mode", "global") == "disabled"
        name = n.get("cluster", "")
        coordinated = bool(name and cluster_mode(c, name) == "coordinated")
        latched = ns["sent"] is not None
        retry_blocked = bool(ns.get("retry_blocked"))
        budget, retry_ok = None, False
        if trips and not disabled and latched:
            # Keep the original runtime and retry evidence checks and their
            # short-circuit ordering. Record only their bounded outputs.
            ref = ns["sent"]
            prior = known_records.get(ref.get("incident_id")) if isinstance(ref, dict) else None
            budget = runtime_budget(c, [n], relevant, 60)
            if not (coordinated or not external_controller or retry_blocked
                    or budget is None or budget < 45):
                retry_ok = retryable_readiness(prior, n, clock, state.get("clock_boot_id"))
        gates = [bool(trips), disabled, coordinated, latched, external_controller,
                 retry_blocked, budget, bool(retry_ok)]
        choice = planner_node_choice(*gates)
        record_planner_trace(planner_capture, "nodes",
                             lambda: planner_trace_node(address, name, gates, choice))
        if choice in ("none", "hold"):
            continue
        if choice == "retry":
            attempts[address] = 2
        if choice == "group":
            triggered_groups.add(name)
        else:
            targets.append(n)
        reasons.extend(address + " via " + reason for reason in trips)
    cluster_scopes = state.setdefault("cluster_scopes", {})
    for name in c.get("clusters", {}):
        if cluster_mode(c, name) != "coordinated":
            continue
        members = [n for n in c["nodes"] if n.get("cluster") == name]
        if not members:
            continue
        group_state = cluster_scopes.setdefault(name, dict(sent=None, recovery=0))
        member_latched = any(scopes[n["ip"]]["sent"] is not None for n in members)
        selected = [node_policy(c, n)[1] for n in members]
        relevant = [r for a, r in readings if any(not ips or a in ips for ips in selected)]
        restored = bool(relevant) and all(utility_reading(r) for r in relevant)
        group_blocked = any(blocked(n["ip"]) for n in members)
        before = dict(group_state) if planner_capture is not None else None
        choice = planner_group_choice(c, group_state, name in triggered_groups,
                                      member_latched, restored, group_blocked, clock)
        record_planner_trace(planner_capture, "groups", lambda: planner_trace_group(
            name, [n["ip"] for n in members], c, before, restored, group_blocked, clock, choice))
        if choice == "select":
            targets.extend(members)
            selected_groups.append(name)
        elif choice == "hold":
            for n in members:
                if scopes[n["ip"]]["sent"] is None:
                    scopes[n["ip"]]["sent"] = True
    finish_planner_trace(planner_capture, targets, attempts, selected_groups)
    return targets, reasons, attempts, selected_groups, readings
