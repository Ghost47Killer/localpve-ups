# SSH has an eight-second subprocess timeout. Three readiness checks, two
# two-second pauses and a single poweroff request can consume 36 seconds.
SSH_WINDOW = 8
POWEROFF_WINDOW = 36
FINAL_BARRIER_WINDOW = 8


def guest_deadline(start, configured_limit, initial_budget, batch_started=None):
    """Reserve the final poweroff window from known battery time, not wall time."""
    end = start + configured_limit
    if initial_budget is not None:
        end = min(end, (start if batch_started is None else batch_started)
                  + initial_budget - POWEROFF_WINDOW)
    return end


def tighten_guest_deadline(end, now, current_budget):
    if current_budget is None:
        return end
    return min(end, now + current_budget - POWEROFF_WINDOW)


def time_for_request(end, now, window=SSH_WINDOW):
    return now + window <= end
