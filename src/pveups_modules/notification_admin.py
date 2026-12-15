"""Bounded redaction of unprivileged notification queue status."""


def summarize_notification_queue(data):
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise ValueError("Invalid notification queue.")
    jobs, history = data["jobs"], data["history"]
    if not isinstance(jobs, list) or len(jobs) > 128 or not isinstance(history, list) or len(history) > 1024:
        raise ValueError("Invalid notification queue.")
    dropped = data["dropped"]
    if type(dropped) is not int or not 0 <= dropped < 2**63:
        raise ValueError("Invalid notification queue.")
    counts = dict(accepted=0, failed=0, uncertain=0)
    for item in history:
        state = item.get("status")
        if state not in counts:
            raise ValueError("Invalid notification history.")
        counts[state] += 1
    return dict(queued=len(jobs), dropped=dropped, **counts)
