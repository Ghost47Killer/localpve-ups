def health_snapshot(config, verify, cluster_check, targets, parallel, now):
    """Read-only checks. No credentials or raw transport output enter the report."""
    nodes = config["nodes"]
    statuses = parallel(nodes, verify)
    node_status = {n["ip"]: status if status in ("live", "legacy", "unverified") else "unverified"
                   for n, status in zip(nodes, statuses)}
    target_ips = {n["ip"] for n in targets}
    clusters = {}
    for name, spec in config.get("clusters", {}).items():
        if isinstance(spec, dict) and spec.get("mode") == "coordinated":
            members = [n for n in nodes if n.get("cluster") == name]
            if any(n["ip"] in target_ips for n in members):
                clusters[name] = bool(cluster_check(config, name, members))
    return dict(at=now(), revision=config.get("revision"), nodes=node_status, clusters=clusters,
                targets=sorted(target_ips), ok=bool(target_ips)
                and all(node_status.get(a) == "live" for a in target_ips) and all(clusters.values()))
