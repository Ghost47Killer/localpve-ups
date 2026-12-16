"""Bounded read-only NUT transport for compatibility diagnostics.

No credentials, SET, INSTCMD, FSD, LOGIN, or shutdown authorization.
The candidate runtime supports disarmed monitoring only; no recovery authority.
"""
import ipaddress
import re
import socket
import time
from decimal import Decimal

NUT_MAX_BYTES = 65536
NUT_MAX_LINE = 4096
NUT_MAX_LINES = 512
NUT_FIELDS = frozenset(("ups.status", "battery.charge", "battery.runtime"))


class NutReadError(RuntimeError):
    pass


def device_name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value):
        raise NutReadError("Invalid NUT device name.")
    return value


def parse_variables(payload, name):
    name = device_name(name)
    if not isinstance(payload, bytes) or len(payload) > NUT_MAX_BYTES or not payload.endswith(b"\n"):
        raise NutReadError("Incomplete or oversized NUT response.")
    lines = payload.split(b"\n")[:-1]
    if not 2 <= len(lines) <= NUT_MAX_LINES or any(len(line) > NUT_MAX_LINE for line in lines):
        raise NutReadError("Invalid NUT response bounds.")
    try:
        rows = [line.decode("ascii").removesuffix("\r") for line in lines]
    except UnicodeError as exc:
        raise NutReadError("Non-ASCII NUT response.") from exc
    if rows[0] != f"BEGIN LIST VAR {name}" or rows[-1] != f"END LIST VAR {name}":
        raise NutReadError("NUT list refused, incomplete, or wrong device.")
    values = {}
    seen = set()
    for row in rows[1:-1]:
        match = re.fullmatch(r'VAR ([A-Za-z0-9_.-]+) ([A-Za-z0-9_.-]+) "((?:[^"\\\x00-\x1f\x7f]|\\["\\])*)"', row)
        if not match or match[1] != name or match[2] in seen:
            raise NutReadError("Invalid or duplicate NUT variable.")
        seen.add(match[2])
        if match[2] in NUT_FIELDS:
            values[match[2]] = match[3]
    if set(values) != NUT_FIELDS:
        raise NutReadError("Required NUT telemetry unavailable.")
    return values


def normalize(values):
    """Return diagnostic observations, NOT the controller reading schema."""
    if set(values) != NUT_FIELDS:
        raise NutReadError("Incomplete NUT telemetry.")
    tokens = values["ups.status"].split()
    flags = set(tokens)
    if (len(tokens) != len(flags) or flags - {"OL", "OB", "LB", "CHRG", "DISCHRG"}
            or len(flags & {"OL", "OB"}) != 1
            or {"CHRG", "DISCHRG"} <= flags
            or ("OL" in flags and "DISCHRG" in flags)
            or ("OB" in flags and "CHRG" in flags)):
        raise NutReadError("Ambiguous or unsupported NUT power state.")
    def number(key, maximum):
        raw = values[key]
        if not re.fullmatch(r"[0-9]{1,7}(?:\.[0-9]{1,3})?", raw):
            raise NutReadError("Invalid NUT numeric telemetry.")
        value = Decimal(raw)
        if not 0 <= value <= maximum:
            raise NutReadError("NUT numeric telemetry outside bounds.")
        return int(value)
    charge = number("battery.charge", 100)
    runtime = number("battery.runtime", 604800)
    if charge == 0 and "LB" not in flags:
        raise NutReadError("Zero charge without low-battery status.")
    return dict(power="battery" if "OB" in flags else "utility",
                low_battery="LB" in flags, charge_percent=charge,
                runtime_seconds=runtime, runtime_minutes=runtime // 60,
                elapsed_on_battery_seconds=None, diagnostic_only=True)


def read_variables(address, name, port=3493, timeout=3.0):
    """One LIST VAR command, one connection and one absolute time budget."""
    name = device_name(name)
    try:
        ip = ipaddress.IPv4Address(address)
    except (ValueError, TypeError) as exc:
        raise NutReadError("Use a literal IPv4 NUT server address.") from exc
    if ip.is_unspecified or ip.is_multicast or int(ip) == 0xffffffff:
        raise NutReadError("Invalid NUT server address.")
    if type(port) is not int or not 1 <= port <= 65535:
        raise NutReadError("Invalid NUT port.")
    if type(timeout) not in (int, float) or not 0 < timeout <= 5:
        raise NutReadError("Invalid NUT timeout.")
    deadline = time.monotonic() + timeout
    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise NutReadError("NUT read deadline exceeded.")
        return left
    data = bytearray()
    end = f"END LIST VAR {name}".encode("ascii")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(remaining())
            sock.connect((str(ip), port))
            sock.settimeout(remaining())
            sock.sendall(f"LIST VAR {name}\n".encode("ascii"))
            while True:
                sock.settimeout(remaining())
                chunk = sock.recv(min(4096, NUT_MAX_BYTES + 1 - len(data)))
                remaining()
                if not chunk:
                    raise NutReadError("NUT connection closed before complete list.")
                data.extend(chunk)
                if len(data) > NUT_MAX_BYTES:
                    raise NutReadError("NUT response too large.")
                lines = data.split(b"\n")
                if len(lines) > NUT_MAX_LINES + 1 or any(len(line) > NUT_MAX_LINE for line in lines):
                    raise NutReadError("NUT response exceeds line bounds.")
                if lines[0].startswith(b"ERR "):
                    raise NutReadError("NUT server refused read.")
                if any(line.removesuffix(b"\r") == end for line in lines[:-1]):
                    return parse_variables(bytes(data), name)
    except OSError as exc:
        raise NutReadError("NUT connection or read failed.") from exc


def read_observation(address, name, port=3493, timeout=3.0):
    return normalize(read_variables(address, name, port, timeout))

# Explicit, closed candidate contract for the controller. This adapter does
# not enable configured polling, firewall changes, recovery or live dispatch.
# One configured endpoint per IPv4 address is retained for compatibility with
# the existing dependency graph; sharing an upsd address needs a new identity model.
NUT_CANDIDATE_FIELDS = frozenset(("driver", "ip", "port", "nut_device",
                                 "nut_isolated_network", "name", "thresholds", "brand", "location"))
NUT_READING_FIELDS = frozenset(("transport", "battery_status", "seconds",
                               "runtime", "runtime_seconds", "charge", "source"))


def nut_candidate_endpoint(ups):
    if (not isinstance(ups, dict) or not set(ups) <= NUT_CANDIDATE_FIELDS
            or ups.get("driver") != "nut" or ups.get("nut_isolated_network") is not True):
        raise NutReadError("Explicit isolated-network NUT profile required.")
    address = ups.get("ip")
    if not isinstance(address, str):
        raise NutReadError("Use a literal IPv4 NUT server address.")
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError as exc:
        raise NutReadError("Invalid NUT server address.") from exc
    if (str(ip) != address or ip.is_unspecified or ip.is_multicast or ip.is_loopback
            or ip.is_link_local or int(ip) == 0xffffffff or not ip.is_private):
        raise NutReadError("Use a reviewed private isolated-network IPv4 NUT endpoint.")
    name = device_name(ups.get("nut_device"))
    port = ups.get("port", 3493)
    if type(port) is not int or not 1 <= port <= 65535:
        raise NutReadError("Invalid NUT port.")
    return address, name, port


def validate_nut_controller_reading(reading):
    """Validate a tagged NUT reading without manufacturing elapsed telemetry."""
    if (not isinstance(reading, dict) or set(reading) != NUT_READING_FIELDS
            or reading["transport"] != "nut" or reading["seconds"] is not None
            or any(type(reading[k]) is not int for k in
                   ("battery_status", "runtime", "runtime_seconds", "charge", "source"))
            or reading["battery_status"] not in (2, 3)
            or reading["source"] not in (3, 5)
            or not 0 <= reading["runtime_seconds"] <= 604800
            or reading["runtime"] != reading["runtime_seconds"] // 60
            or not 0 <= reading["charge"] <= 100
            or (reading["charge"] == 0 and reading["battery_status"] != 3)):
        raise NutReadError("Invalid tagged NUT controller reading.")
    return reading


def nut_controller_reading(observation):
    fields = {"power", "low_battery", "charge_percent", "runtime_seconds",
              "runtime_minutes", "elapsed_on_battery_seconds", "diagnostic_only"}
    if (not isinstance(observation, dict) or set(observation) != fields
            or observation["power"] not in ("utility", "battery")
            or type(observation["low_battery"]) is not bool
            or observation["elapsed_on_battery_seconds"] is not None
            or observation["diagnostic_only"] is not True):
        raise NutReadError("Invalid normalized NUT observation.")
    return validate_nut_controller_reading(dict(
        transport="nut", battery_status=3 if observation["low_battery"] else 2,
        seconds=None, runtime=observation["runtime_minutes"],
        runtime_seconds=observation["runtime_seconds"], charge=observation["charge_percent"],
        source=3 if observation["power"] == "utility" else 5))


def candidate_reading_validator(reading, validate_snmp):
    """SNMP contract is unchanged; an invalid NUT reading never falls back."""
    if isinstance(reading, dict) and "transport" in reading:
        return validate_nut_controller_reading(reading)
    return validate_snmp(reading)


def read_nut_candidate(ups, *, reader=None):
    address, name, port = nut_candidate_endpoint(ups)
    reader = read_observation if reader is None else reader
    return nut_controller_reading(reader(address, name, port))

def nut_poll_inventory(profiles, *, reader=None, clock=None):
    """Bounded parallel read-only candidate polling, never a dispatch loop.

    Validate the entire inventory before opening any connection. One failed
    or malformed endpoint is missing data, not a utility or zero reading.
    """
    from concurrent.futures import ThreadPoolExecutor
    if not isinstance(profiles, list) or not 1 <= len(profiles) <= 20:
        raise NutReadError("NUT candidate inventory must contain 1–20 endpoints.")
    endpoints = [nut_candidate_endpoint(u) for u in profiles]
    addresses = [a for a, _, _ in endpoints]
    if len(set(addresses)) != len(addresses):
        raise NutReadError("Duplicate NUT endpoint address.")
    clock = time.monotonic if clock is None else clock
    reader = read_observation if reader is None else reader
    started = clock()
    def poll(endpoint):
        address, name, port = endpoint
        try:
            return address, nut_controller_reading(reader(address, name, port))
        except (NutReadError, OSError, ValueError, TypeError, KeyError):
            return address, None
    with ThreadPoolExecutor(max_workers=len(endpoints)) as pool:
        readings = dict(pool.map(poll, endpoints))
    completed = clock()
    # The actual transport has a 3-second absolute deadline. A stalled batch
    # must never be considered fresh even if some endpoints returned values.
    fresh = 0 <= completed-started <= 5
    return dict(sample_started=started, sample_completed=completed,
                readings=readings if fresh else dict.fromkeys(addresses),
                fresh=fresh, diagnostic_only=True)


def nut_firewall_candidates(profiles):
    """Return exact nftables rule fragments; no firewall mutation."""
    if not isinstance(profiles,list) or len(profiles)>20:
        raise NutReadError("Invalid NUT firewall inventory.")
    endpoints=[nut_candidate_endpoint(u) for u in profiles]
    if len({a for a,_,_ in endpoints})!=len(endpoints):
        raise NutReadError("Duplicate NUT firewall endpoint.")
    incoming=[f"ip saddr {a} tcp sport {p} ct state established accept" for a,_,p in endpoints]
    outgoing=[f'meta skuid "pveups-monitor" ip daddr {a} tcp dport {p} ct state new,established accept'
              for a,_,p in endpoints]
    return incoming,outgoing


def has_nut_endpoints(config):
    return any(u.get("driver") == "nut" for u in config.get("ups", []))


def require_snmp_protection(config):
    if has_nut_endpoints(config):
        raise NutReadError("NUT is monitoring-only in this candidate. Automatic protection is unavailable.")


def validate_telemetry_reading(reading):
    return candidate_reading_validator(reading, validate_reading)

