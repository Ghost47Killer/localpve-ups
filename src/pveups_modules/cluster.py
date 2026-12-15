def cluster_ready(c, name, nodes, settings, identify, parallel):
    spec = settings(c, name)
    if not spec.get("outside") or any(n.get("local") for n in nodes) or len(nodes) < 2:
        return False
    identities = parallel(nodes, identify)
    if any(x is None for x in identities):
        return False
    cluster, names, _ = identities[0]
    return (len(names) == len(nodes) and all(x[:2] == (cluster, names) for x in identities)
            and set(x[2] for x in identities) == set(names))


def cluster_budget(c, nodes, readings, reserve, policy, validate):
    assigned = [policy(c, n)[1] for n in nodes]
    known = []
    for a, r in readings:
        if r is None or not any(not selected or a in selected for selected in assigned):
            continue
        try:
            if validate(r)["source"] == 5:
                known.append(r["runtime"] * 60)
        except RuntimeError:
            continue
    return max(0, min(known) - reserve) if known else None
