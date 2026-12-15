def check_receiver(n, ssh, capability, sleep, attempts=3, can_probe=None):
    """Read-only capability retries. Never send a power-changing request."""
    if n.get("receiver") != "live" or not n.get("hostkey"):
        return False
    for attempt in range(attempts):
        if can_probe is not None and not can_probe():
            return False
        try:
            if ssh(n, "capabilities-v1") == (0, capability):
                return True
        except Exception:
            pass
        if attempt + 1 < attempts:
            if can_probe is not None and not can_probe():
                return False
            sleep(2)
    return False


def unconfirmed_delivery(n, result):
    """Closed support diagnostics, never permission to resend.

    Do not echo arbitrary SSH output or credentials into persistent evidence.
    Even a known refusal after a send attempt remains uncertain to the
    coordinator; operator reconciliation is separate from transport status.
    """
    prefix = "SEND ATTEMPTED — DELIVERY UNCONFIRMED"
    suffix = " — verify independently, no automatic retry"
    if isinstance(result, tuple) and len(result) == 2:
        code, response = result
        if type(code) is int and code == 255:
            return prefix + " — SSH transport failed or timed out" + suffix
        if receiver_protocol(n) == 2:
            if (code, response) == (0, "PVEUPS_V2_BUSY"):
                return prefix + " — receiver request lock busy" + suffix
            if (code, response) == (0, "PVEUPS_V2_UNCERTAIN"):
                return prefix + " — receiver recorded an uncertain outcome" + suffix
            if (code, response) == (1, "PVEUPS_V2_REFUSED"):
                return prefix + " — receiver rejected request; inspect clock, ledger and policy" + suffix
    return prefix + suffix


def deliver_once(n, authorization, ready, power, progress=None):
    """No retry after an ambiguous power-changing request."""
    if progress:
        progress(n["ip"], "checking_readiness")
    if not ready(n):
        return "NOT SENT — capability or SSH unavailable"
    if progress:
        # Persist before the first power-changing call. Storage failure blocks dispatch.
        progress(n["ip"], "dispatching")
    try:
        result = power(n, authorization)
        if result is None:
            return "NOT SENT — inventory changed"
        if result == "deadline":
            return "NOT SENT — shutdown request deadline expired"
        if accepted_power(n, result):
            return "SENT — ACCEPTED — physical poweroff unverified"
        return unconfirmed_delivery(n, result)
    except Exception:
        return unconfirmed_delivery(n, None)


def delivery_status(message):
    """Closed classification: unknown results are never eligible for automatic replay."""
    if not isinstance(message, str):
        return "uncertain"
    if message.startswith("NATIVE DEADLINE FALLBACK — "):
        message = message.removeprefix("NATIVE DEADLINE FALLBACK — ")
    if message.startswith("SENT — ACCEPTED"):
        return "accepted"
    if message.startswith("NOT SENT — capability or SSH unavailable"):
        return "readiness_failed"
    if message.startswith("NOT SENT — inventory changed"):
        return "not_sent"
    if message.startswith("NOT SENT — shutdown request deadline expired"):
        return "expired"
    if message.startswith("NOT SENT — coordinated preflight failed") or message.startswith("NOT SENT — cluster receiver preflight failed"):
        return "preflight_failed"
    if message.startswith("HOST POWEROFF NOT SENT"):
        return "guest_barrier_failed"
    return "uncertain"


def record_delivery_results(record, results):
    """Record exact per-node results; missing or duplicate answers stay uncertain."""
    record["results"] = results
    answers = {}
    if isinstance(results, (list, tuple)):
        for item in results:
            if isinstance(item, (list, tuple)) and len(item) == 2 and isinstance(item[0], str):
                answers.setdefault(item[0], []).append(item[1])
    for address, target in record.get("delivery", {}).items():
        messages = answers.get(address, [])
        result = messages[0] if len(messages) == 1 else None
        target.update(state=delivery_status(result), result=result)


def retryable_readiness(record, node, clock, boot_id):
    """One bounded extra native attempt only after a recorded, definite non-send."""
    if not isinstance(record, dict) or record.get("clock_boot_id") != boot_id:
        return False
    if not node.get("enrollment_id"):
        return False
    target = record.get("delivery", {}).get(node["ip"], {})
    started = record.get("decision_at")
    return (target.get("state") == "readiness_failed"
            and target.get("enrollment_id") == node["enrollment_id"]
            and target.get("attempt") == 1
            and isinstance(started, (int, float))
            and 45 <= clock - started <= 180)
