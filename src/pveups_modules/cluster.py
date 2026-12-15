def cluster_snapshot(c, name, nodes, settings, identify, parallel):
    """Return the verified cluster identity and enrolled address-to-name mapping."""
    spec = settings(c, name)
    if not spec.get("outside") or any(n.get("local") for n in nodes) or len(nodes) < 2:
        return None
    identities = parallel(nodes, identify)
    if len(identities) != len(nodes) or any(x is None for x in identities):
        return None
    cluster, names, _ = identities[0]
    if (len(names) != len(nodes) or not all(x[:2] == (cluster, names) for x in identities)
            or set(x[2] for x in identities) != set(names)):
        return None
    return cluster, names, tuple(sorted((n["ip"], x[2]) for n, x in zip(nodes, identities)))


def cluster_ready(c, name, nodes, settings, identify, parallel):
    return cluster_snapshot(c, name, nodes, settings, identify, parallel) is not None


def cluster_budget(c, nodes, readings, reserve, policy, validate):
    """Earliest affected node limit; ALL means any surviving feed can power it.

    Missing or invalid feeds never supply a new runtime estimate. Utility on
    an ALL-policy feed means battery exhaustion on another feed does not yet
    establish a power-loss deadline. ANY remains conservative.
    """
    readings = list(readings)
    limits = []
    for node in nodes:
        rules, selected = policy(c, node)
        known = []
        utility = False
        for address, reading in readings:
            if selected and address not in selected:
                continue
            try:
                r = validate(reading)
            except RuntimeError:
                continue
            if r["source"] == 5:
                known.append(r["runtime"] * 60)
            elif r["source"] == 3:
                utility = True
        redundant = rules.get("ups_policy", "any") == "all"
        if known and not (redundant and utility):
            limits.append(max(known) if redundant else min(known))
    return max(0, min(limits) - reserve) if limits else None
