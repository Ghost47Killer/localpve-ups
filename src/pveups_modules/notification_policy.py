"""Closed notification egress policy; no credentials or network operations."""
import ipaddress
import json
import os
from pathlib import Path
import stat

NOTIFY_POLICY = Path("/etc/pveups-notify/egress.json")


def notification_pairs(entries, protected=()):
    if not isinstance(entries, list) or len(entries) > 8:
        raise ValueError("Invalid notification egress inventory.")
    result = set()
    for item in entries:
        if not isinstance(item, dict) or set(item) != {"address", "port"}:
            raise ValueError("Invalid notification egress endpoint.")
        address = ipaddress.IPv4Address(item["address"])
        port = item["port"]
        if (address.is_unspecified or address.is_multicast or address.is_loopback
                or address.is_link_local or address.is_reserved or type(port) is not int
                or port not in (443, 465, 587)):
            raise ValueError("Invalid notification egress endpoint.")
        if str(address) in protected:
            # An inventory edit must never accidentally grant access to a UPS,
            # Proxmox receiver or the controller management address.
            continue
        result.add((str(address), port))
    return sorted(result)


def read_notification_policy(path=NOTIFY_POLICY, owner=0):
    try:
        parent = path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != owner or parent.st_mode & 0o022:
            raise ValueError("Unsafe notification configuration directory.")
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022 or st.st_nlink != 1:
                raise ValueError("Unsafe notification egress policy.")
            raw = stream.read(16385)
        if len(raw) > 16384:
            raise ValueError("Oversized notification egress policy.")
        entries = json.loads(raw)
        notification_pairs(entries)
        return entries
    except FileNotFoundError:
        return []
    except (OSError, ValueError, TypeError, KeyError):
        # Optional notifications fail closed without blocking the UPS firewall.
        return []


def notification_firewall(entries, protected=()):
    pairs = notification_pairs(entries, protected)
    inp = [f"ip saddr {a} tcp sport {p} ct state established accept" for a, p in pairs]
    out = [f'meta skuid "pveups-notify" ip daddr {a} tcp dport {p} accept' for a, p in pairs]
    return inp, out
