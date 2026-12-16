"""Bounded read-only NUT transport for compatibility diagnostics.

No credentials, SET, INSTCMD, FSD, LOGIN, or shutdown authorization.
This is not yet connected to the controller's polling or recovery engine.
"""
import ipaddress
import re
import socket
import time
from decimal import Decimal

MAX_BYTES = 65536
MAX_LINE = 4096
MAX_LINES = 512
FIELDS = frozenset(("ups.status", "battery.charge", "battery.runtime"))


class NutReadError(RuntimeError):
    pass


def device_name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value):
        raise NutReadError("Invalid NUT device name.")
    return value


def parse_variables(payload, name):
    name = device_name(name)
    if not isinstance(payload, bytes) or len(payload) > MAX_BYTES or not payload.endswith(b"\n"):
        raise NutReadError("Incomplete or oversized NUT response.")
    lines = payload.split(b"\n")[:-1]
    if not 2 <= len(lines) <= MAX_LINES or any(len(line) > MAX_LINE for line in lines):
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
        if match[2] in FIELDS:
            values[match[2]] = match[3]
    if set(values) != FIELDS:
        raise NutReadError("Required NUT telemetry unavailable.")
    return values


def normalize(values):
    """Return diagnostic observations, NOT the controller reading schema."""
    if set(values) != FIELDS:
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
                chunk = sock.recv(min(4096, MAX_BYTES + 1 - len(data)))
                remaining()
                if not chunk:
                    raise NutReadError("NUT connection closed before complete list.")
                data.extend(chunk)
                if len(data) > MAX_BYTES:
                    raise NutReadError("NUT response too large.")
                lines = data.split(b"\n")
                if len(lines) > MAX_LINES + 1 or any(len(line) > MAX_LINE for line in lines):
                    raise NutReadError("NUT response exceeds line bounds.")
                if lines[0].startswith(b"ERR "):
                    raise NutReadError("NUT server refused read.")
                if any(line.removesuffix(b"\r") == end for line in lines[:-1]):
                    return parse_variables(bytes(data), name)
    except OSError as exc:
        raise NutReadError("NUT connection or read failed.") from exc


def read_observation(address, name, port=3493, timeout=3.0):
    return normalize(read_variables(address, name, port, timeout))
