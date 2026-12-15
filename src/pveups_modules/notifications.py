"""Pure notification events and a bounded, per-destination retry queue.

No socket, process, credential, shutdown, or configuration mutation occurs
here. The eventual isolated sender owns its queue and egress privileges.
"""
import hashlib
import json

MAX_QUEUE = 128
MAX_ATTEMPTS = 5
MAX_DESTINATIONS = 8
SEVERITIES = {"info": 0, "warning": 1, "critical": 2}
EVENTS = {
    "utility_lost": "warning", "utility_restored": "info",
    "ups_unreachable": "warning", "ups_reachable": "info",
    "receiver_failed": "warning", "receiver_restored": "info",
    "shutdown_started": "critical", "shutdown_accepted": "info",
    "shutdown_failed": "critical", "shutdown_uncertain": "critical",
    "protection_disabled": "warning", "update_completed": "info",
    "update_failed": "critical", "test_notification": "info",
}


def make_event(kind, subject, occurrence, at):
    if kind not in EVENTS or not isinstance(subject, str) or not 1 <= len(subject) <= 128:
        raise ValueError("Invalid notification event.")
    if not isinstance(occurrence, str) or not 1 <= len(occurrence) <= 128:
        raise ValueError("Invalid event occurrence.")
    if type(at) not in (int, float) or not 0 <= at < 2**53:
        raise ValueError("Invalid event timestamp.")
    # No arbitrary diagnostic text, SNMP profile, host key or credentials.
    digest = hashlib.sha256(json.dumps([kind, subject, occurrence], separators=(",", ":")).encode()).hexdigest()
    return dict(id=digest, kind=kind, severity=EVENTS[kind], subject=subject, at=at)


def power_transitions(previous, current, at, occurrence):
    """Return power events without interpreting an invalid reading as restoration.

    Reachability and last known power are distinct. The caller provides only
    validated source states: utility, battery, other or unknown.
    """
    history = dict(previous)
    events = []
    for address, state in current.items():
        if state not in ("utility", "battery", "other", "unknown"):
            state = "unknown"
        old = previous.get(address, {})
        known = old.get("known")
        reachable = state != "unknown"
        if old and reachable != old.get("reachable"):
            events.append(make_event("ups_reachable" if reachable else "ups_unreachable", address, occurrence, at))
        elif not old and not reachable:
            events.append(make_event("ups_unreachable", address, occurrence, at))
        if state == "battery" and known != "battery":
            events.append(make_event("utility_lost", address, occurrence, at))
        elif state == "utility" and known == "battery":
            events.append(make_event("utility_restored", address, occurrence, at))
        history[address] = dict(reachable=reachable, known=state if state in ("utility", "battery") else known)
    return {a: history[a] for a in current}, events


def delivery_events(operation, at):
    """Build stable events from persisted operation phases; no raw result text."""
    events = []
    incident = operation["id"]
    for address, node in operation["nodes"].items():
        state = node.get("state")
        kind = {"accepted": "shutdown_accepted", "readiness_failed": "shutdown_failed",
                "not_sent": "shutdown_failed", "guest_barrier_failed": "shutdown_failed",
                "preflight_failed": "shutdown_failed", "uncertain": "shutdown_uncertain"}.get(state)
        if kind:
            events.append(make_event(kind, address, incident, at))
        elif state == "dispatching":
            events.append(make_event("shutdown_started", address, incident, at))
    return events


def enqueue(queue, events, destinations, now):
    """Return a new bounded queue and explicit count of dropped jobs.

    Destinations contain public IDs, enabled flags and severity filters only.
    Secrets belong exclusively to the sender's root-provisioned config.
    """
    if len(destinations) > MAX_DESTINATIONS:
        raise ValueError("Too many notification destinations.")
    result = list(queue)
    existing = {(job["destination"], job["event"]["id"]) for job in result}
    dropped = 0
    for event in events:
        for dest in destinations:
            if not dest.get("enabled") or (event["kind"] != "test_notification" and SEVERITIES[event["severity"]] < SEVERITIES[dest.get("minimum", "info")]):
                continue
            key = (dest["id"], event["id"])
            if key in existing:
                continue
            if len(result) >= MAX_QUEUE:
                # Never silently evict an in-flight or more severe message.
                dropped += 1
                continue
            result.append(dict(destination=dest["id"], event=event, status="queued", attempts=0, due=now))
            existing.add(key)
    return result, dropped


def next_due(queue, now):
    return next((j for j in queue if j["status"] in ("queued", "retry") and j["due"] <= now), None)


def begin_attempt(job, now):
    if job["status"] not in ("queued", "retry") or job["due"] > now or job["attempts"] >= MAX_ATTEMPTS:
        raise ValueError("Notification attempt unavailable.")
    return dict(job, status="sending", attempts=job["attempts"]+1, started=now)


def finish_attempt(job, result, now):
    if job["status"] != "sending":
        raise ValueError("No notification attempt in progress.")
    if result == "accepted":
        return dict(job, status="accepted", finished=now)
    if result == "uncertain":
        # SMTP and HTTPS can have accepted a message before disconnecting.
        return dict(job, status="uncertain", finished=now)
    if result == "permanent" or job["attempts"] >= MAX_ATTEMPTS:
        return dict(job, status="failed", finished=now)
    if result != "retryable":
        raise ValueError("Invalid notification result.")
    return dict(job, status="retry", due=now + min(3600, 30 * 2**(job["attempts"]-1)))


def recover_queue(queue, now):
    """Interrupted sends are uncertain and never blindly replayed."""
    return [finish_attempt(j, "uncertain", now) if j["status"] == "sending" else j for j in queue]
