def topology_groups(s):
    """Derive group membership and feeds from the same sanitized configuration."""
    groups = {}
    for node in s.get("nodes", []):
        groups.setdefault(node.get("cluster") or "", []).append(node)
    def key(name):
        return (1, 0, "") if not name else (0, int(name), name) if name.isascii() and name.isdigit() else (0, 0, name)
    result = []
    for name in sorted(groups, key=key):
        spec = s.get("clusters", {}).get(name, {})
        result.append(dict(name=name, mode=spec.get("mode", "independent") if isinstance(spec, dict) else "independent",
                           nodes=groups[name]))
    return result


def topology_feeds(s, n):
    selected = n.get("ups_ips", [])
    known = {u["ip"]: u for u in s.get("ups", [])}
    return [known[a] for a in selected if a in known] if selected else list(known.values())


def shutdown_preview(s):
    """Describe existing order; does not change the dispatch engine."""
    groups = topology_groups(s)
    coordinated = [g for g in groups if g["mode"] == "coordinated" and g["name"]]
    independent = [n for g in groups if g not in coordinated for n in g["nodes"] if not n.get("local")]
    controller = [n for g in groups for n in g["nodes"] if n.get("local")]
    return dict(coordinated=coordinated, independent=independent, controller=controller)
