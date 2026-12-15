"""Separate socket-activated notification sender. Never controls shutdowns.

Development candidate: deployment must provision the dedicated user, private
configuration/state, exact endpoint firewall rules and root-owned modules.
"""
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import struct
import time

MODULES = Path(__file__).resolve().parent / "pveups_modules"
CONFIG = Path("/etc/pveups-notify/config.json")
STATE = Path("/var/lib/pveups-notify")
SOCKET_PATH = "/run/pveups-notify.sock"
LIMIT = 16384


def load(name):
    path = MODULES / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


logic = load("notifications")
transport = load("notification_transport")
worker = load("notification_worker")


def validate_destinations(data):
    if not isinstance(data, list) or len(data) > logic.MAX_DESTINATIONS:
        raise ValueError("Invalid notification destination inventory.")
    result = {}
    for dest in data:
        if not isinstance(dest, dict) or type(dest.get("enabled")) is not bool:
            raise ValueError("Invalid notification destination.")
        ident = dest.get("id")
        if not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", ident):
            raise ValueError("Invalid destination ID.")
        if dest.get("minimum", "info") not in logic.SEVERITIES:
            raise ValueError("Invalid minimum severity.")
        common = {"id", "enabled", "minimum", "type", "address", "hostname", "port"}
        kind = dest.get("type")
        if kind == "webhook":
            allowed = common | {"path", "token"}
            required = common - {"minimum"} | {"path"}
        elif kind == "email":
            allowed = common | {"mode", "sender", "recipients", "username", "password"}
            required = common - {"minimum"} | {"mode", "sender", "recipients"}
        else:
            raise ValueError("Unsupported notification transport.")
        if not required <= set(dest) <= allowed:
            raise ValueError("Invalid notification fields.")
        (transport.webhook_config if kind == "webhook" else transport.email_config)(dest)
        # Destination changes cannot redirect old queued messages.
        public = {k: v for k, v in dest.items() if k not in ("token", "username", "password", "enabled", "minimum")}
        generation = hashlib.sha256(json.dumps(public, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]
        if ident in result:
            raise ValueError("Duplicate notification destination ID.")
        result[ident] = dict(dest, id=ident + "-" + generation)
    return {d["id"]: d for d in result.values()}


def read_config(path=CONFIG):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1 or st.st_mode & 0o027:
            raise RuntimeError("Notification configuration ownership or mode is unsafe.")
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise RuntimeError("Notification configuration too large.")
    return validate_destinations(json.loads(raw))


def firewall_rules(destinations, protected=()):
    """Return a narrow, dedicated-UID policy for future atomic firewall wiring."""
    pairs = set()
    for dest in destinations.values():
        if not dest["enabled"]:
            continue
        address, _, port = transport.endpoint(dest)
        if address in protected:
            raise ValueError("Notification destination overlaps a protected endpoint.")
        pairs.add((address, port))
    inp = [f"ip saddr {a} tcp sport {p} ct state established accept" for a, p in sorted(pairs)]
    out = [f'meta skuid "pveups-notify" ip daddr {a} tcp dport {p} accept' for a, p in sorted(pairs)]
    return inp, out


def accepted_event(raw, now):
    if len(raw) > LIMIT:
        return None
    try:
        event = json.loads(raw)
        transport.message_bytes(event)
        if event["kind"] not in logic.EVENTS or event["severity"] != logic.EVENTS[event["kind"]]:
            return None
        if (not isinstance(event["subject"], str)
                or not re.fullmatch(r"[A-Za-z0-9_. :_-]{1,128}", event["subject"])):
            return None
        at = event["at"]
        if type(at) not in (int, float) or not 0 <= at < 2**53 or not -60 <= now - at <= 604800:
            return None
        return event
    except (ValueError, TypeError, KeyError, UnicodeError):
        return None


def receive(sock, allowed, now):
    raw, ancillary, flags, _ = sock.recvmsg(LIMIT, socket.CMSG_SPACE(struct.calcsize("3i")))
    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        return None
    creds = [struct.unpack("3i", data[:struct.calcsize("3i")]) for level, kind, data in ancillary
             if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS and len(data) == struct.calcsize("3i")]
    if len(creds) != 1 or creds[0][1] not in allowed:
        return None
    event = accepted_event(raw, now)
    if event and event["kind"] == "test_notification" and creds[0][1] != 0:
        return None
    return event


def activated_socket():
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise RuntimeError("Notification sender requires its fixed systemd socket.")
    sock = socket.socket(fileno=3)
    if sock.family != socket.AF_UNIX or sock.type != socket.SOCK_DGRAM or sock.getsockname() != SOCKET_PATH:
        raise RuntimeError("Unexpected notification socket.")
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    sock.settimeout(0.5)
    return sock


def send(dest, event):
    if dest["type"] == "webhook":
        return transport.webhook(dest, event)
    if dest["type"] == "email":
        return transport.email(dest, event)
    return "permanent"


def main():
    if os.getuid() == 0 or pwd.getpwuid(os.getuid()).pw_name != "pveups-notify":
        raise RuntimeError("Run only under the isolated notification service identity.")
    destinations = read_config()
    allowed = {0, pwd.getpwnam("pveups-monitor").pw_uid}
    with activated_socket() as sock, worker.DurableQueue(STATE, logic) as queue:
        while True:
            try:
                event = receive(sock, allowed, time.time())
                if event:
                    queue.submit([event], list(destinations.values()))
            except TimeoutError:
                pass
            queue.tick(destinations, send)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Never print exception arguments from secrets or transport libraries.
        raise SystemExit("Notification service unavailable; inspect local configuration and state.")
