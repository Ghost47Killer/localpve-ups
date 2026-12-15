def effective_stage(config, node):
    """Stages order dispatch batches, not proof of physical shutdown."""
    if node.get("local"):
        return 9
    cluster = config.get("clusters", {}).get(node.get("cluster", ""), {})
    if isinstance(cluster, dict) and cluster.get("mode") == "coordinated":
        value = cluster.get("stage", 1)
    else:
        value = node.get("stage", 1)
    if type(value) is not int or not 1 <= value <= 8:
        raise RuntimeError("Invalid shutdown stage.")
    return value


def stage_batches(config, nodes):
    buckets = {}
    for node in nodes:
        stage = effective_stage(config, node)
        buckets.setdefault(stage, []).append(node)
    return [(stage, buckets[stage]) for stage in sorted(buckets)]
