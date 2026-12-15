"""Synthetic timeline using the shared, side-effect-free scoped planner."""

SIMULATION_OUTCOMES = ("accepted", "readiness_failed", "uncertain", "expired", "preflight_failed", "guest_barrier_failed")


def simulate_topology(config, phases):
    """Predict shutdown intent with optional explicit synthetic outcomes.

    No live SSH/SNMP, subprocesses, state files, clock or global monkeypatches.
    """
    if not 1 <= len(phases) <= 12:
        raise ValueError("Use one to twelve simulation phases.")
    addresses = {u["ip"] for u in config["ups"]}
    if not addresses or not config["nodes"] or len(addresses)>20 or len(config["nodes"])>32:
        raise ValueError("Configure UPS devices and nodes before simulating.")
    c = dict(config, authorization="simulation")
    poll = c["poll"]
    if type(poll) is not int or not 5 <= poll <= 60:
        raise ValueError("Invalid simulation poll.")
    targets_known = {n["ip"] for n in config["nodes"]}
    # Validate all inputs before evaluating any phase.
    for phase in phases:
        if (not isinstance(phase,dict) or not {"duration","charge","runtime","feeds"} <= set(phase) <= {"duration","charge","runtime","feeds","outcomes"}
                or type(phase["duration"]) is not int or not 5<=phase["duration"]<=3600
                or type(phase["charge"]) is not int or not 0<=phase["charge"]<=100
                or type(phase["runtime"]) is not int or not 0<=phase["runtime"]<=10080
                or not isinstance(phase["feeds"],dict) or set(phase["feeds"])!=addresses
                or any(v not in ("utility","battery","low","unknown") for v in phase["feeds"].values())):
            raise ValueError("Invalid simulated phase.")
        outcomes = phase.get("outcomes", {})
        if (not isinstance(outcomes,dict) or not set(outcomes) <= targets_known
                or any(value not in SIMULATION_OUTCOMES for value in outcomes.values())):
            raise ValueError("Invalid simulated delivery outcome.")
    battery_since = {}
    state = {"history":{}, "sent":None}
    elapsed = 0
    events = ["SIMULATION ONLY — starts with a fresh incident state; delivery outcomes are injected, not observed.",
              "Actual receiver timing, guest barriers, quorum, runtime reserve and deadlines are not simulated. Every injected result holds the scope until simulated recovery; automatic retry timing is deliberately not modeled."]
    count = 0
    for index, phase in enumerate(phases,1):
        ticks = (phase["duration"]+poll-1)//poll
        events.append("Phase "+str(index)+" at +"+str(elapsed)+"s · "+", ".join(a+"="+v for a,v in sorted(phase["feeds"].items())))
        for tick in range(ticks):
            readings=[]
            for address, source in sorted(phase["feeds"].items()):
                r = None
                if source == "utility":
                    battery_since.pop(address, None)
                elif source == "unknown":
                    # Unknown does not prove recovery or reset the outage clock.
                    pass
                else:
                    battery_since.setdefault(address, elapsed)
                if source != "unknown":
                    r = dict(source=3 if source=="utility" else 5, seconds=0 if source=="utility" else elapsed-battery_since[address],
                             battery_status=3 if source=="low" else 2,
                             charge=100 if source=="utility" else phase["charge"],
                             runtime=120 if source=="utility" else phase["runtime"])
                readings.append((address,r))
            prior = {a for a,n in state.get("node_scopes",{}).items() if n["sent"] is not None}
            targets,reasons,attempts,groups,_ = scoped_plan(c,state,readings,elapsed)
            current = {a for a,n in state["node_scopes"].items() if n["sent"] is not None}
            recovered = sorted(prior-current)
            if recovered and len(events)<96:
                events.append("+"+str(elapsed)+"s · rearmed: "+", ".join(recovered))
            if targets:
                count += 1
                if len(events)<96:
                    events.append("+"+str(elapsed)+"s · planned shutdown batch "+str(count))
                    for stage,nodes in stage_batches(c,targets):
                        if len(events)<96:
                            events.append("Stage "+str(stage)+": "+", ".join(n["ip"] for n in nodes))
                    if reasons and len(events)<96:
                        events.append("Trigger: "+"; ".join(reasons)[:600])
                for n in targets:
                    address=n["ip"]
                    outcome=phase.get("outcomes",{}).get(address,"accepted")
                    if len(events)<96:
                        events.append("Synthetic delivery "+address+": "+outcome.replace("_"," ")+" (not physical evidence)")
                    state["node_scopes"][address]["sent"]=True
                for name in groups:
                    state["cluster_scopes"][name]["sent"]=True
            elapsed += poll
    events.append("Total simulated shutdown batches: "+str(count)+" · elapsed "+str(elapsed)+"s (rounded to poll intervals).")
    return dict(scenario="Configured topology timeline",status="SIMULATED",events=events)
