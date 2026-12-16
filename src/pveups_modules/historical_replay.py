"""Bounded historical node-trigger replay, using the real decision kernel.

Observations are evidence, never authorization. Do not reconstruct a dispatch,
retry, cluster barrier, physical shutdown or deadline from these snapshots.
"""
import functools
import hashlib
import inspect
import ipaddress
import json
import math

REPLAY_SCHEMA = 1
REPLAY_OBSERVATION_LIMIT = 24576
REPLAY_INPUT_LIMIT = 16384
REPLAY_POLICY_RANGES = {"poll": (5, 60), "charge": (1, 100), "runtime": (1, 120),
                        "confirm": (2, 10), "loss_timeout": (0, 3600),
                        "max_battery_seconds": (0, 86400), "recovery_seconds": (0, 3600)}
REPLAY_HISTORY_FIELDS = ("battery_count", "threshold_count", "last_battery", "confirmed", "battery_since")
REPLAY_READING_FIELDS = ("source", "battery_status", "seconds", "charge", "runtime")


def replay_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


@functools.lru_cache(maxsize=1)
def replay_kernel_id():
    # Bound to the exact shared pure algorithm, not the application version.
    functions = (validate_reading, evaluate, utility_reading, recovery_step, incident_step)
    return hashlib.sha256("\n".join(inspect.getsource(fn) for fn in functions).encode()).hexdigest()


def replay_address(address):
    if not isinstance(address, str) or str(ipaddress.IPv4Address(address)) != address:
        raise ValueError("Invalid replay IPv4 address.")
    return address


def replay_number(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("Invalid replay integer.")
    return value


def replay_time(value, optional=False):
    if optional and value is None:
        return None
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 2**53:
        raise ValueError("Invalid replay clock.")
    return value


def replay_scope_projection(state, addresses):
    if not isinstance(state, dict) or not isinstance(state.get("history"), dict) or "sent" not in state:
        raise ValueError("Invalid replay scope.")
    # Only presence of a latch is consumed by incident_step. Never export the
    # operation ID, authorization, enrollment ID or delivery metadata.
    result = dict(history={}, sent=True if state["sent"] is not None else None)
    for name in ("recovery_since", "recovery_last"):
        if name in state:
            result[name] = replay_time(state[name], optional=True)
    if "recovery" in state:
        result["recovery"] = replay_number(state["recovery"], 0, 2)
    for address in addresses:
        if address not in state["history"]:
            continue
        h = state["history"][address]
        if not isinstance(h, dict):
            raise ValueError("Invalid replay history.")
        item = {}
        for key in REPLAY_HISTORY_FIELDS:
            if key not in h:
                continue
            val = h[key]
            if key in ("battery_count", "threshold_count"):
                item[key] = replay_number(val, 0, 2**53)
            elif key == "confirmed":
                if type(val) is not bool:
                    raise ValueError("Invalid confirmed-outage marker.")
                item[key] = val
            else:
                item[key] = replay_time(val, optional=True)
        if not {"battery_count", "threshold_count", "last_battery", "confirmed"} <= set(item):
            raise ValueError("Incomplete replay history.")
        result["history"][address] = item
    return result


def capture_replay_input(policy, state, readings, clock, recovery_blocked):
    if type(recovery_blocked) is not bool:
        raise ValueError("Invalid replay recovery gate.")
    clock = replay_time(clock)
    if not isinstance(readings, list) or not 1 <= len(readings) <= 20:
        raise ValueError("Invalid replay feed count.")
    values, addresses = [], []
    for address, reading in readings:
        address = replay_address(address)
        if address in addresses:
            raise ValueError("Duplicate replay feed.")
        addresses.append(address)
        if reading is None:
            data = None
        else:
            try:
                validate_reading(reading)
            except RuntimeError:
                # A malformed non-null observation and a communication loss
                # have different paths in evaluate; preserve the distinction
                # without retaining arbitrary malformed input or credentials.
                data = {}
            else:
                data = {k: reading[k] for k in REPLAY_READING_FIELDS}
                replay_number(data["seconds"], 0, 2**53)
        values.append([address, data])
    p = {k: replay_number(policy.get(k, 0) if k in ("max_battery_seconds", "recovery_seconds") else policy[k], lo, hi)
         for k, (lo, hi) in REPLAY_POLICY_RANGES.items()}
    p["ups_policy"] = policy.get("ups_policy", "any")
    if p["ups_policy"] not in ("any", "all"):
        raise ValueError("Invalid replay dependency policy.")
    p["_node_threshold_override"] = bool(policy.get("_node_threshold_override"))
    overrides = {}
    for item in policy.get("ups", []):
        address = replay_address(item["ip"])
        if address not in addresses:
            continue
        if address in overrides:
            raise ValueError("Duplicate replay override.")
        thresholds = item.get("thresholds", {})
        if not isinstance(thresholds, dict):
            raise ValueError("Invalid replay override.")
        overrides[address] = {k: replay_number(v, *REPLAY_POLICY_RANGES[k])
                              for k, v in thresholds.items() if k in ("charge", "runtime", "max_battery_seconds")}
    p["ups"] = [{"ip": a, "thresholds": v} for a, v in overrides.items()]
    data = dict(schema=REPLAY_SCHEMA, kernel=replay_kernel_id(), policy=p,
                state=replay_scope_projection(state, addresses), readings=values,
                clock=clock, recovery_blocked=recovery_blocked)
    if len(replay_bytes(data)) > REPLAY_INPUT_LIMIT:
        raise ValueError("Replay input exceeds limit.")
    return data


def capture_replay_result(snapshot, reasons, state):
    if (not isinstance(reasons, list) or len(reasons) > 20
            or any(not isinstance(x, str) or len(x) > 160 for x in reasons)):
        raise ValueError("Invalid replay result.")
    return dict(input=snapshot, expected=dict(reasons=list(reasons),
        state=replay_scope_projection(state, [a for a, _ in snapshot["readings"]])))


def replay_node_trigger(record):
    # Clone through bounded JSON; caller input and historical evidence are
    # never mutated. Replay accepts only the exact closed projection.
    if len(replay_bytes(record)) > REPLAY_INPUT_LIMIT * 2:
        raise ValueError("Replay record exceeds limit.")
    if not isinstance(record, dict) or set(record) != {"input", "expected"}:
        raise ValueError("Invalid replay record.")
    data = json.loads(replay_bytes(record["input"]))
    if not isinstance(data, dict) or data.get("schema") != REPLAY_SCHEMA or data.get("kernel") != replay_kernel_id():
        raise ValueError("Historical decision kernel differs or is unavailable.")
    normalized = capture_replay_input(data["policy"], data["state"], data["readings"],
                                      data["clock"], data["recovery_blocked"])
    if replay_bytes(normalized) != replay_bytes(data):
        raise ValueError("Replay snapshot is not the closed historical projection.")
    reasons = incident_step(data["policy"], data["state"], data["readings"], data["clock"],
                            "cluster", data["recovery_blocked"], allow_latched=True)
    actual = capture_replay_result(normalized, reasons, data["state"])["expected"]
    return dict(match=replay_bytes(actual) == replay_bytes(record["expected"]),
                reasons=actual["reasons"], recovery=actual["state"].get("recovery", 0),
                latched=actual["state"]["sent"] is not None)


def attach_decision_replay(observation, targets, captured):
    # Prefer planned targets, and report omissions explicitly. Preserve the
    # existing observation budget and never sacrifice the original evidence.
    addresses = [n["ip"] for n in targets]
    block = dict(schema=REPLAY_SCHEMA, scope="node-trigger-only", records={}, missing=list(addresses))
    observation["decision_replay"] = block
    if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
        observation.pop("decision_replay", None)
        return
    for address in addresses:
        if address not in captured:
            continue
        block["records"][address] = captured[address]
        block["missing"].remove(address)
        if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
            del block["records"][address]
            block["missing"].append(address)
    block["missing"].sort()


def replay_observation(observation):
    if not isinstance(observation, dict) or len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
        raise ValueError("Invalid historical observation.")
    block = observation.get("decision_replay")
    if block is None:
        return dict(scope="node-trigger-only", status="unavailable", results={}, missing=[])
    if (not isinstance(block, dict) or set(block) != {"schema", "scope", "records", "missing"}
            or type(block["schema"]) is not int or block["schema"] != REPLAY_SCHEMA
            or block["scope"] != "node-trigger-only" or not isinstance(block["records"], dict)
            or not isinstance(block["missing"], list) or len(block["records"]) + len(block["missing"]) > 32):
        raise ValueError("Invalid historical replay envelope.")
    missing = [replay_address(a) for a in block["missing"]]
    if len(set(missing)) != len(missing) or set(missing) & set(block["records"]):
        raise ValueError("Duplicate historical replay target.")
    planned = observation.get("planned")
    if not isinstance(planned, dict) or set(planned) != set(missing) | set(block["records"]):
        raise ValueError("Historical replay targets differ from planned targets.")
    results = {replay_address(a): replay_node_trigger(item) for a, item in block["records"].items()}
    status = ("mismatch" if any(not item["match"] for item in results.values()) else
              "partial" if missing else "matched")
    return dict(scope="node-trigger-only", status=status, results=results, missing=missing)
