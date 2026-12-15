import re

# Two bounded read-only SSH queries for each membership preflight, two
# guest groups (request + status), late and final membership checks, final
# verification, and a twelve-second scheduling allowance. Poweroff has a
# separate reserved window and is not included in the guest deadline.
COORDINATED_SSH_WINDOW = 8
COORDINATED_MIN_DEADLINE = 11 * COORDINATED_SSH_WINDOW + 12


def _configuration_number(value, low, high):
    result = int(value)
    if not low <= result <= high:
        raise RuntimeError(f"Value must be between {low} and {high}.")
    return result


def cluster_settings(c, name):
    value = c.get("clusters", {}).get(name, "independent")
    if value == "independent":
        return dict(mode="independent", deadline=180, reserve=60, fallback="hold", outside=False)
    return value


def cluster_mode(c, name):
    return cluster_settings(c, name)["mode"]


def valid_cluster_name(name):
    return isinstance(name, str) and name == name.strip() and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}", name))


UPS_THRESHOLD_FIELDS = {"charge": (1,100), "runtime": (1,120), "max_battery_seconds": (0,86400)}


def validate_ups_thresholds(u):
    values = u.get("thresholds", {})
    if not isinstance(values, dict) or not set(values) <= set(UPS_THRESHOLD_FIELDS):
        raise RuntimeError("Invalid per-UPS thresholds.")
    for key,value in values.items():
        low,high = UPS_THRESHOLD_FIELDS[key]
        if type(value) is not int or not low <= value <= high:
            raise RuntimeError("Invalid per-UPS " + key + " threshold.")
    return values


def validate_scopes(c):
    clusters = c.get("clusters", {})
    if not isinstance(clusters, dict) or len(clusters) > 32:
        raise RuntimeError("Invalid cluster inventory.")
    for name, mode in clusters.items():
        if not valid_cluster_name(name):
            raise RuntimeError("Cluster ID/name must be 1–40 letters, digits, spaces, dots, hyphens or underscores; start with a letter or digit.")
        spec = cluster_settings(c, name)
        if not isinstance(spec, dict) or spec.get("mode") not in ("independent", "coordinated"):
            raise RuntimeError("Unsupported cluster mode.")
        minimum = COORDINATED_MIN_DEADLINE if spec["mode"] == "coordinated" else 30
        _configuration_number(spec.get("deadline", 180), minimum, 240)
        _configuration_number(spec.get("reserve", 60), 30, 300)
        if type(spec.get("stage", 1)) is not int or not 1 <= spec.get("stage", 1) <= 8:
            raise RuntimeError("Invalid coordinated cluster shutdown stage.")
        if spec.get("fallback", "hold") not in ("hold", "native") or type(spec.get("outside", False)) is not bool:
            raise RuntimeError("Invalid cluster deadline policy.")
    for u in c["ups"]:
        validate_ups_thresholds(u)
    ups = {u["ip"] for u in c["ups"]}
    for n in c["nodes"]:
        protocol = n.get("receiver_protocol", 1)
        if type(protocol) is not int or protocol not in (1, 2):
            raise RuntimeError("Invalid receiver protocol.")
        cluster = n.get("cluster", "")
        if not isinstance(cluster, str) or (cluster and cluster not in clusters):
            raise RuntimeError("Unknown cluster.")
        if type(n.get("late_guests", False)) is not bool:
            raise RuntimeError("Invalid guest dependency setting.")
        if cluster and cluster_mode(c, cluster) == "coordinated" and n.get("local"):
            raise RuntimeError("Coordinated mode requires the active controller outside the protected cluster.")
        if type(n.get("stage", 1)) is not int or not 1 <= n.get("stage", 1) <= 8:
            raise RuntimeError("Invalid node shutdown stage.")
        if n.get("ups_policy", "any") not in ("any", "all"):
            raise RuntimeError("Invalid UPS dependency policy.")
        mode = n.get("policy_mode", "global")
        if mode not in ("global", "custom", "disabled"):
            raise RuntimeError("Invalid node policy mode.")
        selected = n.get("ups_ips", [])
        if not isinstance(selected, list) or any(not isinstance(a, str) for a in selected):
            raise RuntimeError("Invalid UPS assignment.")
        if len(set(selected)) != len(selected) or not set(selected) <= ups:
            raise RuntimeError("Node UPS assignments must refer to configured UPS units.")
        if mode == "custom":
            _configuration_number(n["charge"], 1, 100)
            _configuration_number(n["runtime"], 1, 120)
    return c


def protection_targets(c):
    enabled_groups = {n.get("cluster") for n in c["nodes"]
                      if n.get("policy_mode", "global") != "disabled"
                      and cluster_mode(c, n.get("cluster", "")) == "coordinated"}
    return [n for n in c["nodes"] if n.get("policy_mode", "global") != "disabled"
            or n.get("cluster") in enabled_groups]


def scoped_config(c):
    return bool(c.get("clusters")) or any(
        n.get("policy_mode", "global") != "global" or n.get("ups_ips") or n.get("ups_policy", "any") != "any"
        for n in c["nodes"]
    )


def node_policy(c, n):
    selected = set(n.get("ups_ips", []))
    policy = dict(c, ups_policy=n.get("ups_policy", "any"))
    if n.get("policy_mode") == "custom":
        policy.update(charge=n["charge"], runtime=n["runtime"], _node_threshold_override=True)
    return policy, selected
