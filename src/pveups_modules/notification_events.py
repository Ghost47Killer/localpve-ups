import socket


NOTIFICATION_SOCKET = "/run/pveups-notify.sock"


def emit_notifications(events, socket_factory=socket.socket):
    """Best-effort local datagrams only, with no waits or network egress."""
    if not events:
        return
    try:
        with socket_factory(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK) as sock:
            for event in events:
                try:
                    sock.sendto(json.dumps(event, allow_nan=False, separators=(",", ":")).encode(),
                                NOTIFICATION_SOCKET)
                except (OSError, ValueError, TypeError):
                    # A missing/full notification socket must never inhibit poweroff.
                    continue
    except (OSError, ValueError, TypeError):
        pass


def notification_power_states(readings, validate):
    states = {}
    for address, reading in readings:
        try:
            source = validate(reading)["source"]
            states[address] = "utility" if source == 3 else "battery" if source == 5 else "other"
        except (RuntimeError, TypeError, KeyError, ValueError):
            states[address] = "unknown"
    return states
