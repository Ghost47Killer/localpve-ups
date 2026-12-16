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
REPLAY_HISTORY_FIELDS = ("battery_count", "threshold_count", "last_battery", "confirmed", "battery_since", "outage_start_confirmed")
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
            elif key in ("confirmed", "outage_start_confirmed"):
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
    planner = replay_planner_observation(observation)
    stage = replay_stage_observation(observation)
    battery = replay_battery_observation(observation)
    clock = replay_clock_observation(observation)
    admission = replay_admission_observation(observation)
    block = observation.get("decision_replay")
    if block is None:
        return dict(scope="node-trigger-only", status="unavailable", results={}, missing=[], planner=planner, stage=stage, battery=battery, clock=clock, admission=admission)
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
    return dict(scope="node-trigger-only", status=status, results=results, missing=missing, planner=planner, stage=stage, battery=battery, clock=clock, admission=admission)

# Planner selection replay records exact inputs at the pure selection gates.
# Runtime budget and readiness eligibility are observed inputs, not claims
# that transport, durable admission or original retry evidence was replayed.
def planner_node_choice(tripped, disabled, coordinated, latched, external_controller,
                        retry_blocked, budget, retry_ok):
    if not tripped or disabled:
        return "none"
    if latched and (coordinated or not external_controller or retry_blocked
                    or budget is None or budget < 45 or not retry_ok):
        return "hold"
    if coordinated:
        return "group"
    return "retry" if latched else "native"


def planner_group_choice(policy, state, triggered, member_latched, restored, blocked, clock):
    if member_latched:
        state["sent"] = True
    if recovery_step(policy, state, restored and not blocked, clock):
        state["sent"] = None
    if triggered and state["sent"] is None:
        return "select"
    return "hold" if state["sent"] else "none"


@functools.lru_cache(maxsize=1)
def planner_kernel_id():
    return hashlib.sha256("\n".join(inspect.getsource(fn) for fn in
        (planner_node_choice, planner_group_choice, recovery_step)).encode()).hexdigest()


def planner_recovery_state(state):
    result = {"sent": None if state["sent"] is None else bool(state["sent"])}
    if "recovery" in state:
        result["recovery"] = replay_number(state["recovery"], 0, 2)
    for key in ("recovery_since", "recovery_last"):
        if key in state:
            result[key] = replay_time(state[key], optional=True)
    return result


def planner_trace_node(address, group, inputs, choice):
    if not isinstance(group, str) or group and not valid_cluster_name(group):
        raise ValueError("Invalid planner cluster.")
    if (not isinstance(inputs, list) or len(inputs) != 8
            or any(type(inputs[i]) is not bool for i in (0, 1, 2, 3, 4, 5, 7))):
        raise ValueError("Invalid planner selection gates.")
    budget = inputs[6]
    if budget is not None and (type(budget) not in (int, float) or not math.isfinite(budget)
                               or not -2**53 <= budget <= 2**53):
        raise ValueError("Invalid planner runtime budget.")
    if inputs[2] and not group:
        raise ValueError("Missing coordinated group.")
    if choice not in ("none", "hold", "group", "retry", "native"):
        raise ValueError("Invalid planner node choice.")
    return dict(address=replay_address(address), group=group, inputs=list(inputs), choice=choice)


def planner_trace_group(name, members, policy, before, restored, blocked, clock, choice):
    if not valid_cluster_name(name) or not isinstance(members, list) or not 1 <= len(members) <= 32:
        raise ValueError("Invalid planner group.")
    members = [replay_address(a) for a in members]
    if len(set(members)) != len(members) or type(restored) is not bool or type(blocked) is not bool:
        raise ValueError("Invalid planner group gates.")
    if choice not in ("select", "hold", "none"):
        raise ValueError("Invalid planner group choice.")
    return dict(name=name, members=members, policy={
        "poll": replay_number(policy["poll"], 5, 60),
        "recovery_seconds": replay_number(policy.get("recovery_seconds", 0), 0, 3600)},
        before=planner_recovery_state(before), restored=restored, blocked=blocked,
        clock=replay_time(clock), choice=choice)


def record_planner_trace(capture, kind, factory):
    if capture is not None and not capture.get("invalid"):
        try:
            capture.setdefault(kind, []).append(factory())
        except Exception:
            capture["invalid"] = True


def finish_planner_trace(capture, targets, attempts, groups):
    if capture is None or capture.get("invalid"):
        return
    try:
        capture.update(schema=1, kernel=planner_kernel_id(),
                       expected=dict(targets=[n["ip"] for n in targets],
                                     attempts=dict(attempts), groups=list(groups)))
        capture.setdefault("groups", [])
        capture.setdefault("nodes", [])
        if len(replay_bytes(capture)) > REPLAY_OBSERVATION_LIMIT:
            capture.clear()
            capture["invalid"] = True
    except Exception:
        capture.clear()
        capture["invalid"] = True


def replay_planner_trace(trace):
    if (not isinstance(trace, dict) or set(trace) != {"schema", "kernel", "nodes", "groups", "expected"}
            or type(trace["schema"]) is not int or trace["schema"] != 1
            or trace["kernel"] != planner_kernel_id()
            or not isinstance(trace["nodes"], list) or not 1 <= len(trace["nodes"]) <= 32
            or not isinstance(trace["groups"], list) or len(trace["groups"]) > 32
            or len(replay_bytes(trace)) > REPLAY_OBSERVATION_LIMIT):
        raise ValueError("Invalid or incompatible planner trace.")
    targets, attempts, selected = [], {}, []
    nodes, triggered, mismatches = {}, set(), []
    for row in trace["nodes"]:
        item = planner_trace_node(row["address"], row["group"], row["inputs"], row["choice"])
        if replay_bytes(item) != replay_bytes(row) or item["address"] in nodes:
            raise ValueError("Invalid or duplicate planner node.")
        address, group, inputs = item["address"], item["group"], item["inputs"]
        nodes[address] = item
        choice = planner_node_choice(*inputs)
        if choice != item["choice"]:
            mismatches.append(address)
        if choice == "group":
            triggered.add(group)
        elif choice in ("native", "retry"):
            targets.append(address)
            if choice == "retry":
                attempts[address] = 2
    seen = set()
    for row in trace["groups"]:
        item = planner_trace_group(row["name"], row["members"], row["policy"], row["before"],
                                   row["restored"], row["blocked"], row["clock"], row["choice"])
        name = item["name"]
        if replay_bytes(item) != replay_bytes(row) or name in seen:
            raise ValueError("Invalid or duplicate planner group.")
        seen.add(name)
        members = [a for a, node in nodes.items() if node["group"] == name and node["inputs"][2]]
        if members != item["members"]:
            raise ValueError("Incomplete coordinated planner group.")
        choice = planner_group_choice(item["policy"], dict(item["before"]), name in triggered,
                                      any(nodes[a]["inputs"][3] for a in members),
                                      item["restored"], item["blocked"], item["clock"])
        if choice != item["choice"]:
            mismatches.append(name)
        if choice == "select":
            targets.extend(members)
            selected.append(name)
    if seen != {n["group"] for n in nodes.values() if n["inputs"][2]}:
        raise ValueError("Missing coordinated group decision.")
    actual = dict(targets=targets, attempts=attempts, groups=selected)
    return dict(scope="planner-selection-with-recorded-retry-gates",
                match=not mismatches and replay_bytes(actual) == replay_bytes(trace["expected"]),
                actual=actual, mismatches=mismatches)


def attach_planner_trace(observation, capture, available):
    if not capture or capture.get("invalid"):
        return
    # The planner targets precede coordinator availability filtering; store the
    # actual post-filter addresses separately, never simulate live leases.
    block = dict(trace=capture, available=[n["ip"] for n in available])
    observation["planner_replay"] = block
    if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
        observation.pop("planner_replay", None)


def replay_planner_observation(observation):
    block = observation.get("planner_replay")
    if block is None:
        return dict(scope="planner-selection-with-recorded-retry-gates", status="unavailable")
    if not isinstance(block, dict) or set(block) != {"trace", "available"} or not isinstance(block["available"], list):
        raise ValueError("Invalid planner observation envelope.")
    result = replay_planner_trace(block["trace"])
    available = [replay_address(a) for a in block["available"]]
    planned = observation.get("planned")
    if (not isinstance(planned, dict) or len(set(available)) != len(available)
            or set(available) != set(planned)
            or not set(available) <= set(block["trace"]["expected"]["targets"])):
        raise ValueError("Planner availability evidence differs from observation.")
    result["available_after_coordinator"] = available
    result["status"] = "matched" if result["match"] else "mismatch"
    return result

# Exact arithmetic replay of initial and retained stage allocations.
# Battery estimates entering this gate are recorded, not re-derived.
STAGE_RECORD_FIELDS = ("cutoff", "positive_cutoff", "stage_cutoff", "retry_stage_cutoff")


def stage_number(value, optional=False):
    # Reboot rebasing can legitimately leave a negative expired cutoff.
    if value is None and optional:
        return None
    if type(value) not in (int, float) or not math.isfinite(value) or not -2**53 <= value <= 2**53:
        raise ValueError("Invalid historical deadline.")
    return value


def stage_record_projection(record):
    if not isinstance(record, dict):
        raise ValueError("Invalid stage record.")
    out = {key: stage_number(record[key], optional=True) for key in STAGE_RECORD_FIELDS if key in record}
    if "positive_estimate" in record:
        if type(record["positive_estimate"]) is not bool:
            raise ValueError("Invalid positive estimate flag.")
        out["positive_estimate"] = record["positive_estimate"]
    return out


@functools.lru_cache(maxsize=1)
def stage_replay_kernel_id():
    return hashlib.sha256((str(POWEROFF_WINDOW) + "\n" + inspect.getsource(allocate_stage_record)).encode()).hexdigest()


def stage_trace_row(address, stage, window, allocated, own_window, attempt, clock, before, after, result):
    stage = replay_number(stage, 1, 9)
    window = replay_number(window, POWEROFF_WINDOW, 240 + POWEROFF_WINDOW)
    allocated = replay_number(allocated, 0, 9 * (240 + POWEROFF_WINDOW))
    own_window = replay_number(own_window, POWEROFF_WINDOW, window)
    if own_window not in (POWEROFF_WINDOW, window):
        raise ValueError("Invalid individual stage window.")
    attempt = replay_number(attempt, 1, 2)
    return dict(address=replay_address(address), stage=stage, window=window, allocated=allocated,
                own_window=own_window, attempt=attempt, clock=replay_time(clock),
                before=stage_record_projection(before), after=stage_record_projection(after),
                result=stage_number(result))


def record_stage_trace(capture, *args):
    if capture.get("invalid"):
        return
    try:
        capture.setdefault("rows", []).append(stage_trace_row(*args))
        if len(capture["rows"]) > 32:
            raise ValueError("Too many stage replay rows.")
        capture["kernel"] = stage_replay_kernel_id()
    except Exception:
        capture.clear()
        capture["invalid"] = True


def attach_stage_trace(observation, capture, targets):
    if not capture or capture.get("invalid") or not capture.get("rows"):
        return
    if {row["address"] for row in capture["rows"]} != {n["ip"] for n in targets}:
        return
    observation["stage_replay"] = dict(schema=1, kernel=capture["kernel"], rows=capture["rows"])
    if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
        observation.pop("stage_replay", None)


def replay_stage_observation(observation):
    block = observation.get("stage_replay")
    if block is None:
        return dict(scope="stage-allocation-with-recorded-battery-cutoffs", status="unavailable")
    if (not isinstance(block, dict) or set(block) != {"schema", "kernel", "rows"}
            or type(block["schema"]) is not int or block["schema"] != 1
            or block["kernel"] != stage_replay_kernel_id()
            or not isinstance(block["rows"], list) or not 1 <= len(block["rows"]) <= 32):
        raise ValueError("Invalid or incompatible stage replay.")
    results = {}
    prior_stage, prior_window, allocated, clock = 0, 0, 0, None
    for row in block["rows"]:
        item = stage_trace_row(row["address"], row["stage"], row["window"], row["allocated"],
                               row["own_window"], row["attempt"], row["clock"], row["before"],
                               row["after"], row["result"])
        if replay_bytes(row) != replay_bytes(item) or item["address"] in results:
            raise ValueError("Invalid or duplicate stage replay row.")
        if item["stage"] < prior_stage or (clock is not None and clock != item["clock"]):
            raise ValueError("Invalid historical stage order or clock.")
        clock = item["clock"]
        if item["stage"] != prior_stage:
            allocated += prior_window
            prior_stage, prior_window = item["stage"], item["window"]
        if item["window"] != prior_window or item["allocated"] != allocated:
            raise ValueError("Invalid cumulative historical stage allocation.")
        rec = dict(item["before"])
        actual = allocate_stage_record(rec, clock, allocated, item["own_window"], item["attempt"])
        match = replay_bytes(rec) == replay_bytes(item["after"]) and actual == item["result"]
        results[item["address"]] = dict(match=match, cutoff=actual, offset_seconds=actual-clock,
                                        retained="stage_cutoff" in item["before"], attempt=item["attempt"])
    if set(results) != set(observation.get("planned", {})):
        raise ValueError("Stage replay targets differ from observation.")
    return dict(scope="stage-allocation-with-recorded-battery-cutoffs",
                status="matched" if all(r["match"] for r in results.values()) else "mismatch",
                results=results)

# Replay one per-node retention step after clock checkpoint/rebase. Keep
# exact floats, historical feed membership and epoch equality without IDs.
BATTERY_REPLAY_EPOCH = "current"


def battery_recovery_projection(record, epoch):
    out = {}
    if "recovery" in record:
        out["recovery"] = replay_number(record["recovery"], 0, 2)
    for key in ("recovery_since", "recovery_last"):
        if key in record:
            out[key] = stage_number(record[key], optional=True)
    if "recovery_epoch" in record:
        out["recovery_epoch"] = BATTERY_REPLAY_EPOCH if record["recovery_epoch"] == epoch else "previous"
    elif epoch is None:
        # Missing and None are equivalent in the actual retention algorithm.
        out["recovery_epoch"] = BATTERY_REPLAY_EPOCH
    return out


def battery_addresses(values):
    if not isinstance(values, (list, tuple, set)) or not 1 <= len(values) <= 64:
        raise ValueError("Invalid battery replay feed inventory.")
    values = [replay_address(a) for a in values]
    if len(set(values)) != len(values):
        raise ValueError("Duplicate battery replay feed.")
    return sorted(values)


def battery_record_projection(record, epoch):
    if record is None:
        return None
    out = stage_record_projection(record)
    out.update(battery_recovery_projection(record, epoch))
    out["feeds"] = battery_addresses(record["feeds"])
    if "feed_cutoffs" in record:
        items = record["feed_cutoffs"]
        if not isinstance(items, dict) or len(items) > 64:
            raise ValueError("Invalid retained feed records.")
        out["feed_cutoffs"] = {}
        for address, item in items.items():
            projected = dict(cutoff=stage_number(item["cutoff"]))
            if "zero_only" in item:
                if type(item["zero_only"]) is not bool:
                    raise ValueError("Invalid zero-only flag.")
                projected["zero_only"] = item["zero_only"]
            projected.update(battery_recovery_projection(item, epoch))
            out["feed_cutoffs"][replay_address(address)] = projected
    return out


@functools.lru_cache(maxsize=1)
def battery_replay_kernel_id():
    return hashlib.sha256("\n".join(inspect.getsource(fn) for fn in
        (update_battery_record, recovery_step, validate_reading, utility_reading)).encode()).hexdigest()


def battery_replay_input(c, rules, rec, assigned, feeds, by_address, clock, sampled, blocked, epoch):
    assigned, feeds = battery_addresses(assigned), battery_addresses(feeds)
    if len(assigned) > 20 or not set(assigned) <= set(feeds):
        raise ValueError("Invalid assigned battery replay feeds.")
    if type(blocked) is not bool or rules.get("ups_policy", "any") not in ("any", "all"):
        raise ValueError("Invalid battery replay policy.")
    clock, sampled = replay_time(clock), replay_time(sampled)
    policy = dict(poll=replay_number(c["poll"], 5, 60),
                  recovery_seconds=replay_number(c.get("recovery_seconds", 0), 0, 3600),
                  ups_policy=rules.get("ups_policy", "any"))
    if not 0 <= clock-sampled <= max(25, policy["poll"]*3+10):
        raise ValueError("Battery replay requires a fresh original sample.")
    readings = {}
    for address in feeds:
        try:
            reading = validate_reading(by_address.get(address))
        except RuntimeError:
            readings[address] = None
        else:
            readings[address] = {key: reading[key] for key in REPLAY_READING_FIELDS}
            replay_number(readings[address]["seconds"], 0, 2**53)
    result = dict(schema=1, kernel=battery_replay_kernel_id(), policy=policy,
                  before=battery_record_projection(rec, epoch), assigned=assigned, feeds=feeds,
                  readings=readings, clock=clock, sampled=sampled, blocked=blocked)
    if len(replay_bytes(result)) > REPLAY_INPUT_LIMIT:
        raise ValueError("Battery replay input exceeds limit.")
    return result


def attach_battery_replay(observation, captured, targets):
    addresses = [n["ip"] for n in targets]
    block = dict(schema=1, scope="post-checkpoint-battery-retention", records={}, missing=addresses[:])
    observation["battery_replay"] = block
    if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
        observation.pop("battery_replay", None)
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


def replay_battery_record(record):
    if not isinstance(record, dict) or set(record) != {"input", "expected"}:
        raise ValueError("Invalid battery replay record.")
    d = json.loads(replay_bytes(record["input"]))
    if not isinstance(d, dict) or d.get("schema") != 1 or d.get("kernel") != battery_replay_kernel_id():
        raise ValueError("Historical battery kernel differs or is unavailable.")
    policy = d["policy"]
    normalized = battery_replay_input(policy, policy, d["before"], d["assigned"], d["feeds"], d["readings"],
                                      d["clock"], d["sampled"], d["blocked"], BATTERY_REPLAY_EPOCH)
    if replay_bytes(normalized) != replay_bytes(d):
        raise ValueError("Invalid battery replay projection.")
    actual = update_battery_record(policy, policy, d["before"], set(d["assigned"]), set(d["feeds"]),
                                   d["readings"], d["clock"], d["sampled"], d["blocked"], BATTERY_REPLAY_EPOCH)
    expected = record["expected"]
    if replay_bytes(battery_record_projection(expected, BATTERY_REPLAY_EPOCH)) != replay_bytes(expected):
        raise ValueError("Invalid expected battery state.")
    projected = battery_record_projection(actual, BATTERY_REPLAY_EPOCH)
    return dict(match=replay_bytes(projected) == replay_bytes(expected),
                cutoff=projected.get("cutoff") if projected else None,
                positive_cutoff=projected.get("positive_cutoff") if projected else None,
                recovered=projected is None)


def replay_battery_observation(observation):
    block = observation.get("battery_replay")
    scope = "post-checkpoint-battery-retention"
    if block is None:
        return dict(scope=scope, status="unavailable", results={}, missing=[])
    if (not isinstance(block, dict) or set(block) != {"schema", "scope", "records", "missing"}
            or type(block["schema"]) is not int or block["schema"] != 1 or block["scope"] != scope
            or not isinstance(block["records"], dict) or not isinstance(block["missing"], list)
            or len(block["records"])+len(block["missing"]) > 32):
        raise ValueError("Invalid battery replay envelope.")
    missing = [replay_address(a) for a in block["missing"]]
    if len(set(missing)) != len(missing) or set(missing) & set(block["records"]):
        raise ValueError("Duplicate battery replay targets.")
    if set(observation.get("planned", {})) != set(missing) | set(block["records"]):
        raise ValueError("Battery replay targets differ from observation.")
    results = {replay_address(a): replay_battery_record(item) for a, item in block["records"].items()}
    status = ("mismatch" if any(not r["match"] for r in results.values()) else
              "partial" if missing else "matched")
    return dict(scope=scope, status=status, results=results, missing=missing)

# Checkpoint replay retains equality relationships rather than real boot IDs.
CLOCK_REPLAY_BOOT = "current-boot"


def clock_boot_alias(value, boot, old):
    if value is None:
        return None
    if not isinstance(value, str) or not value or len(value) > 128:
        raise ValueError("Invalid historical boot identity.")
    if value == boot:
        return CLOCK_REPLAY_BOOT
    if value == old:
        return "previous-boot"
    return "other-boot"


def clock_state_projection(state, boot, old, epoch):
    if not isinstance(state, dict):
        raise ValueError("Invalid clock checkpoint state.")
    records = state.get("battery_cutoffs", {})
    if not isinstance(records, dict) or len(records) > 32:
        raise ValueError("Too many retained clock records.")
    projected = dict(battery_cutoffs={replay_address(a): battery_record_projection(rec, epoch)
                                    for a, rec in records.items()})
    if any(rec is None for rec in projected["battery_cutoffs"].values()):
        raise ValueError("Invalid retained clock record.")
    if "battery_cutoff_boot" in state:
        projected["battery_cutoff_boot"] = clock_boot_alias(state["battery_cutoff_boot"], boot, old)
    if "battery_cutoff_checkpoint" in state:
        prior = state["battery_cutoff_checkpoint"]
        if not isinstance(prior, dict):
            raise ValueError("Invalid prior clock checkpoint.")
        item = {}
        if "boot" in prior:
            item["boot"] = clock_boot_alias(prior["boot"], boot, old)
        for key in ("mono", "wall"):
            if key in prior:
                item[key] = stage_number(prior[key], optional=True)
        if "reliable" in prior:
            if type(prior["reliable"]) is not bool:
                raise ValueError("Invalid clock reliability.")
            item["reliable"] = prior["reliable"]
        projected["battery_cutoff_checkpoint"] = item
    return projected


@functools.lru_cache(maxsize=1)
def clock_replay_kernel_id():
    return hashlib.sha256(inspect.getsource(checkpoint_battery_clock).encode()).hexdigest()


def clock_replay_input(c, state, boot, clock, wall):
    if not isinstance(boot, str) or not boot:
        raise ValueError("Missing current boot identity.")
    old = state.get("battery_cutoff_boot")
    before = clock_state_projection(state, boot, old, state.get("coordinator_epoch"))
    snapshot = dict(schema=1, kernel=clock_replay_kernel_id(),
                    policy={"poll": replay_number(c["poll"], 5, 60)},
                    clock=replay_time(clock), wall=stage_number(wall), before=before)
    if len(replay_bytes(snapshot)) > REPLAY_INPUT_LIMIT:
        raise ValueError("Clock replay input exceeds limit.")
    return snapshot


def attach_clock_replay(observation, captured):
    if not captured:
        return
    observation["clock_replay"] = captured
    if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
        observation.pop("clock_replay", None)


def replay_clock_observation(observation):
    scope = "battery-clock-checkpoint"
    block = observation.get("clock_replay")
    if block is None:
        return dict(scope=scope, status="unavailable")
    if not isinstance(block, dict) or set(block) != {"input", "expected"}:
        raise ValueError("Invalid historical clock envelope.")
    d = json.loads(replay_bytes(block["input"]))
    if not isinstance(d, dict) or d.get("schema") != 1 or d.get("kernel") != clock_replay_kernel_id():
        raise ValueError("Historical checkpoint kernel differs or is unavailable.")
    before = d["before"]
    old = before.get("battery_cutoff_boot")
    if old not in (None, CLOCK_REPLAY_BOOT, "previous-boot"):
        raise ValueError("Invalid prior boot alias.")
    state = dict(before, coordinator_epoch=BATTERY_REPLAY_EPOCH)
    canonical = clock_replay_input(d["policy"], state, CLOCK_REPLAY_BOOT, d["clock"], d["wall"])
    if replay_bytes(canonical) != replay_bytes(d):
        raise ValueError("Invalid clock replay projection.")
    checkpoint_battery_clock(d["policy"], state, CLOCK_REPLAY_BOOT, d["clock"], d["wall"])
    actual = clock_state_projection(state, CLOCK_REPLAY_BOOT, old, BATTERY_REPLAY_EPOCH)
    matched = replay_bytes(actual) == replay_bytes(block["expected"])
    return dict(scope=scope, status="matched" if matched else "mismatch",
                reboot=old not in (None, CLOCK_REPLAY_BOOT),
                reliable=actual["battery_cutoff_checkpoint"]["reliable"],
                cutoffs={a: {k: rec.get(k) for k in STAGE_RECORD_FIELDS}
                         for a, rec in actual["battery_cutoffs"].items()})

# Recorded gate outcomes, never a replay of locks or network operations.
ADMISSION_UNIT_OUTCOMES = ("busy-or-worker", "lease-unavailable", "coordinator-held", "admitted")
ADMISSION_STOP_OUTCOMES = ("earlier-busy", "controller-last")


def admission_trace_start(capture, config, targets, busy_stages, remote_planned):
    if capture is None:
        return
    try:
        capture.update(schema=1, targets=[replay_address(n["ip"]) for n in targets],
                       busy_stages=sorted(busy_stages), remote_planned=bool(remote_planned),
                       stages=[dict(stage=stage, units=[[replay_address(n["ip"]) for n in unit]
                                    for unit in automatic_units(config, members)])
                               for stage, members in stage_batches(config, targets)], events=[])
    except Exception:
        capture.clear()
        capture["invalid"] = True


def admission_trace_event(capture, stage, unit, outcome):
    if capture is None or capture.get("invalid"):
        return
    try:
        capture["events"].append(dict(stage=stage, members=[replay_address(n["ip"]) for n in unit],
                                      outcome=outcome))
        if len(capture["events"]) > 33:
            raise ValueError("Admission trace exceeds bound.")
    except Exception:
        capture.clear()
        capture["invalid"] = True


def admission_trace_finish(capture, admitted):
    if capture is None or capture.get("invalid"):
        return
    try:
        capture["expected"] = [replay_address(n["ip"]) for n in admitted]
        if len(replay_bytes(capture)) > 8192:
            raise ValueError("Admission trace exceeds bound.")
    except Exception:
        capture.clear()
        capture["invalid"] = True


def attach_admission_replay(observation, capture):
    if not isinstance(observation, dict) or not capture or capture.get("invalid"):
        return
    observation["admission_replay"] = capture
    if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
        observation.pop("admission_replay", None)


def replay_admission_observation(observation):
    scope = "admission-with-recorded-external-gates"
    block = observation.get("admission_replay")
    if block is None:
        return dict(scope=scope, status="unavailable")
    if (not isinstance(block, dict) or set(block) != {"schema", "targets", "busy_stages",
            "remote_planned", "stages", "events", "expected"}
            or type(block["schema"]) is not int or block["schema"] != 1
            or type(block["remote_planned"]) is not bool or len(replay_bytes(block)) > 8192):
        raise ValueError("Invalid admission replay envelope.")
    def addresses(values):
        if not isinstance(values, list) or len(values) > 32:
            raise ValueError("Invalid admission address list.")
        values = [replay_address(a) for a in values]
        if len(set(values)) != len(values):
            raise ValueError("Duplicate admission address.")
        return values
    targets = addresses(block["targets"])
    expected = addresses(block["expected"])
    if not targets or set(targets) != set(observation.get("planned", {})) or not set(expected) <= set(targets):
        raise ValueError("Admission targets differ from observation.")
    busy = block["busy_stages"]
    if (not isinstance(busy, list) or len(busy) > 9
            or any(type(s) is not int or not 1 <= s <= 9 for s in busy)
            or sorted(set(busy)) != busy):
        raise ValueError("Invalid busy stage inventory.")
    stages, events = block["stages"], block["events"]
    if not isinstance(stages, list) or not 1 <= len(stages) <= 9 or not isinstance(events, list) or len(events) > 33:
        raise ValueError("Invalid admission trace dimensions.")
    seen, prior_stage = [], 0
    for spec in stages:
        if not isinstance(spec, dict) or set(spec) != {"stage", "units"}:
            raise ValueError("Invalid admission stage.")
        stage = replay_number(spec["stage"], 1, 9)
        if stage <= prior_stage or not isinstance(spec["units"], list) or not 1 <= len(spec["units"]) <= 32:
            raise ValueError("Invalid admission stage order.")
        prior_stage = stage
        for unit in spec["units"]:
            unit = addresses(unit)
            if not unit:
                raise ValueError("Empty admission unit.")
            seen.extend(unit)
    if len(seen) != len(targets) or set(seen) != set(targets):
        raise ValueError("Admission unit inventory differs.")
    if block["remote_planned"] != any(s["stage"] != 9 for s in stages):
        raise ValueError("Invalid controller-last gate.")
    selected, index = set(), 0
    def event(stage, members, allowed):
        nonlocal index
        if index >= len(events):
            raise ValueError("Incomplete admission trace.")
        row = events[index]
        index += 1
        if (not isinstance(row, dict) or set(row) != {"stage", "members", "outcome"}
                or row["stage"] != stage or row["members"] != members or row["outcome"] not in allowed):
            raise ValueError("Admission gate order or outcome differs.")
        return row["outcome"]
    for spec in stages:
        stage = spec["stage"]
        if any(s < stage for s in busy):
            event(stage, [], ("earlier-busy",))
            break
        if stage == 9 and (block["remote_planned"] or selected):
            event(stage, [], ("controller-last",))
            break
        deferred = False
        for unit in spec["units"]:
            outcome = event(stage, unit, ADMISSION_UNIT_OUTCOMES)
            if outcome == "admitted":
                selected.update(unit)
            else:
                deferred = True
        if deferred:
            break
    if index != len(events):
        raise ValueError("Unexpected admission events after stage hold.")
    actual = [a for a in targets if a in selected]
    return dict(scope=scope, status="matched" if actual == expected else "mismatch",
                admitted=actual, deferred=[a for a in targets if a not in selected], events=events)


# Replay delivery classification from bounded closed categories. No raw SSH
# text, receiver enrollment identity or physical shutdown claim is exported.
DELIVERY_REPLAY_STATES = ("accepted", "readiness_failed", "not_sent", "expired",
                          "preflight_failed", "guest_barrier_failed", "uncertain", "dispatching")


def delivery_replay_evidence(record):
    try:
        delivery = record.get("delivery", {})
        if not isinstance(delivery, dict) or not 1 <= len(delivery) <= 32:
            return None
        results = record.get("results")
        answers = {}
        if isinstance(results, (list, tuple)):
            for item in results:
                if isinstance(item, (list, tuple)) and len(item) == 2 and isinstance(item[0], str) and item[0] in delivery:
                    count, category = answers.get(item[0], (0, "uncertain"))
                    answers[item[0]] = (min(2, count+1), delivery_status(item[1]) if count == 0 else "uncertain")
        rows = {}
        for address, target in delivery.items():
            state = target["state"]
            if state not in DELIVERY_REPLAY_STATES:
                raise ValueError("Unknown delivery state.")
            count, category = answers.get(address, (0, "uncertain"))
            rows[replay_address(address)] = dict(answer_count=count, category=category,
                recorded_state=state, attempt=replay_number(target["attempt"], 1, 2))
        return dict(schema=1, rows=rows)
    except Exception:
        return None


def replay_delivery_evidence(evidence, delivery=None, admission=None):
    scope = "recorded-delivery-classification"
    if evidence is None:
        return dict(scope=scope, status="unavailable")
    if (not isinstance(evidence, dict) or set(evidence) != {"schema", "rows"}
            or type(evidence["schema"]) is not int or evidence["schema"] != 1
            or not isinstance(evidence["rows"], dict) or not 1 <= len(evidence["rows"]) <= 32):
        raise ValueError("Invalid delivery replay envelope.")
    results = {}
    for address, row in evidence["rows"].items():
        replay_address(address)
        if (not isinstance(row, dict) or set(row) != {"answer_count", "category", "recorded_state", "attempt"}
                or row["category"] not in DELIVERY_REPLAY_STATES[:-1] or row["recorded_state"] not in DELIVERY_REPLAY_STATES):
            raise ValueError("Invalid delivery replay row.")
        count = replay_number(row["answer_count"], 0, 2)
        attempt = replay_number(row["attempt"], 1, 2)
        if count != 1 and row["category"] != "uncertain":
            raise ValueError("Nonunique answer cannot supply delivery evidence.")
        recorded = row["recorded_state"]
        actual = row["category"] if count == 1 else "uncertain"
        match = recorded == actual if recorded != "dispatching" else None
        if delivery is not None:
            item = delivery.get(address, {})
            if item.get("state") != recorded or item.get("attempt") != attempt:
                match = False
        results[address] = dict(state=actual, recorded=recorded, attempt=attempt,
                                match=match, physical_poweroff_verified=False)
    if delivery is not None and set(delivery) != set(results):
        raise ValueError("Delivery targets differ from record.")
    if admission and admission.get("status") == "matched" and set(admission["admitted"]) != set(results):
        raise ValueError("Delivery targets differ from admitted targets.")
    status = ("mismatch" if any(r["match"] is False for r in results.values()) else
              "pending" if any(r["match"] is None for r in results.values()) else "matched")
    return dict(scope=scope, status=status, results=results)
