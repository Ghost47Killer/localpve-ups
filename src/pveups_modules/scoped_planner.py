def scoped_plan(c, state, readings, clock, recovery_blocked=False, replay_capture=None):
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
        if not trips or n.get("policy_mode", "global") == "disabled":
            continue
        name = n.get("cluster", "")
        coordinated = bool(name and cluster_mode(c, name) == "coordinated")
        if ns["sent"] is not None:
            # Do not replay a coordinated guest operation or a local-controller
            # sequence. Extra native retries require fresh battery evidence,
            # enough reserve, the original enrollment, and an exact recorded
            # pre-POWER failure. A crash, ambiguous ACK or inventory edit holds.
            ref = ns["sent"]
            prior = known_records.get(ref.get("incident_id")) if isinstance(ref, dict) else None
            budget = runtime_budget(c, [n], relevant, 60)
            if (coordinated or not external_controller or ns.get("retry_blocked")
                    or budget is None or budget < 45
                    or not retryable_readiness(prior, n, clock, state.get("clock_boot_id"))):
                continue
            attempts[address] = 2
        if coordinated:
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
        if any(scopes[n["ip"]]["sent"] is not None for n in members):
            group_state["sent"] = True
        selected = [node_policy(c, n)[1] for n in members]
        relevant = [r for a, r in readings if any(not ips or a in ips for ips in selected)]
        restored = bool(relevant) and all(utility_reading(r) for r in relevant)
        if recovery_step(c, group_state, restored and not any(blocked(n["ip"]) for n in members), clock):
            group_state["sent"] = None
        if name in triggered_groups and group_state["sent"] is None:
            targets.extend(members)
            selected_groups.append(name)
        elif group_state["sent"]:
            for n in members:
                if scopes[n["ip"]]["sent"] is None:
                    scopes[n["ip"]]["sent"] = True
    return targets, reasons, attempts, selected_groups, readings
