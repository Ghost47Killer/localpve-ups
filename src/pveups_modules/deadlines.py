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


def final_dispatch_deadline(start, guest_end, now, emergency=False):
    """Final readiness and power request share one bounded window.

    Explicit native fallback retains one immediate emergency window if the
    estimated battery budget has already been exhausted. This is not a
    guarantee that physical power will remain available.
    """
    end = min(guest_end + POWEROFF_WINDOW, now + POWEROFF_WINDOW)
    if emergency and guest_end <= start:
        end = min(start + POWEROFF_WINDOW, now + POWEROFF_WINDOW)
    return end

def stage_window(config, nodes, cluster_mode, cluster_settings):
    """Maximum wall-clock allocation for one parallel stage, including final send."""
    windows = [POWEROFF_WINDOW]
    for name in {n.get("cluster", "") for n in nodes}:
        if name and cluster_mode(config, name) == "coordinated":
            windows.append(cluster_settings(config, name).get("deadline", 180) + POWEROFF_WINDOW)
    return max(windows)


def stage_cutoff(batch_start, allocated, stage_start, window):
    """Later stages cannot restart the original cumulative budget."""
    return min(batch_start + allocated + window, stage_start + window)
