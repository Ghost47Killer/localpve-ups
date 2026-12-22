#!/usr/bin/python3
"""PVEUPS controller: local HTTPS UI and bounded Unix-socket maintenance broker."""

import base64, zlib
import contextlib
import copy
import fcntl
import hashlib
import hmac
import html
import http.cookies
import http.server
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import pwd
import grp
import re
import secrets
import socket
import ssl
import stat
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
import urllib.parse

WEB = "pveups-web"
WCFG = Path("/etc/pveups-web")
LIB = Path("/usr/local/libexec")
SOCKET = "/run/pveups-web-broker.sock"
PORT = 8443
LIMIT = 65536


def parse_action_form(raw, path):
    # Three phases x (20 feeds + 4 parameters), CSRF/action and page hint.
    # Keep the historical 32-field ceiling for every other action.
    values = urllib.parse.parse_qs(raw.decode(), keep_blank_values=True,
                                   max_num_fields=80 if path == '/action' else 32,
                                   strict_parsing=True)
    if any(len(v) != 1 for v in values.values()):
        raise ValueError('Invalid form')
    fields = {k: v[0] for k, v in values.items()}
    if len(fields) > 32 and not (path == '/action' and fields.get('action') == 'topology_simulation'):
        raise ValueError('Too many form fields')
    return fields
POLICY = {"poll": 5, "charge": 30, "runtime": 10, "confirm": 3, "loss_timeout": 0, "recovery_seconds": 300, "max_battery_seconds": 0, "health_interval": 3600, "history_days": 14}
CORE = None


def core():
    global CORE
    if CORE is None:
        spec = importlib.util.spec_from_file_location("pveups_core", LIB / "pveups.py")
        CORE = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(CORE)
    return CORE


def cmd(args, timeout=45, **kwargs):
    return sp.run(
        args, check=True, text=True, capture_output=True, timeout=timeout, **kwargs
    ).stdout.strip()


def normalize_clients(value):
    value = value.replace("\x1b[200~", "").replace("\x1b[201~", "").strip()
    nets = [ipaddress.IPv4Network(x.strip(), strict=False) for x in value.split(",")]
    if not 1 <= len(nets) <= 16 or any(n.prefixlen == 0 for n in nets):
        raise ValueError("Specify 1–16 restricted IPv4 client networks.")
    nets = list(ipaddress.collapse_addresses(nets))
    if not nets[0].prefixlen:
        fail("Unrestricted access is forbidden.")
    return ",".join(map(str, nets))


def settings():
    s = json.loads((WCFG / "settings.json").read_text())
    s["bind"] = str(ipaddress.IPv4Address(s["bind"]))
    s["clients"] = normalize_clients(s["clients"])
    if "ssh_clients" in s:
        s["ssh_clients"] = normalize_clients(s["ssh_clients"])
    if type(s.get("ssh_enabled", False)) is not bool:
        raise ValueError("Invalid SSH setting.")
    s.setdefault("ssh_enabled", False)
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", s["interface"]):
        raise ValueError("Invalid interface.")
    if s["clients"] == "0.0.0.0/0":
        raise ValueError("Unrestricted clients are forbidden.")
    return s


def default_config():
    return dict(
        POLICY, ups=[], nodes=[], monitor_enabled=True, protection=False, revision=secrets.token_hex(16)
    )


def draft():
    c = core()
    p = c.CFG / "config.json"
    return json.loads(p.read_text()) if p.exists() else default_config()


def fail(msg):
    raise ValueError(msg)


def addr(v):
    return core().ip(v)


def text(v, maximum=128):
    if not isinstance(v, str) or not 0 < len(v) <= maximum or not all(32 <= ord(x) < 127 for x in v):
        fail("Enter a nonempty printable ASCII value of at most " + str(maximum) + " characters.")
    return v


def credential(v, minimum=1):
    # Core encodes every secret as a quoted Net-SNMP token; reject controls.
    v = text(v, 255)
    if len(v) < minimum:
        fail("SNMP passphrases require at least " + str(minimum) + " characters.")
    return v


def label(v):
    return text(v, 80)


def validate_policy(f):
    c = core()
    p = {
        k: c.number(f.get(k, 3600 if k == "health_interval" else 0) if k in ("recovery_seconds", "max_battery_seconds", "health_interval", "history_days") else f[k], lo, hi)
        for k, lo, hi in [
            ("poll", 5, 60),
            ("charge", 1, 100),
            ("runtime", 1, 120),
            ("confirm", 2, 10),
            ("loss_timeout", 0, 3600),
            ("recovery_seconds", 0, 3600),
            ("max_battery_seconds", 0, 86400),
            ("health_interval", 0, 86400),
            ("history_days", 0, 90),
        ]
    }
    if 0 < p["health_interval"] < 900:
        fail("Health interval must be zero or at least 900 seconds.")
    if 0 < p["loss_timeout"] < 30:
        fail("Communication loss timeout must be 0 or at least 30 seconds.")
    return p


def ups_metadata(value):
    if not isinstance(value, str):
        fail("Invalid UPS metadata.")
    value = value.strip()
    if len(value) > 80 or (value and not value.isprintable()):
        fail("Brand and location must be printable text of at most 80 characters.")
    return value


def validate_draft(d):
    if len(d["ups"]) > 20 or len(d["nodes"]) > 32:
        fail("Maximum 20 UPS units and 32 nodes.")
    ips = [addr(x["ip"]) for x in d["ups"] + d["nodes"]]
    if len(ips) != len(set(ips)):
        fail("Duplicate or overlapping endpoint.")
    if sum(n["local"] for n in d["nodes"]) > 1:
        fail("Only one physical hosting node is allowed.")
    s = settings()
    if s["bind"] in ips:
        fail("An endpoint cannot be the web interface address.")
    validate_policy(d)
    if (d.get("protection") or d.get("authorization")) and any(u.get("driver")=="nut" for u in d["ups"]):
        core().require_snmp_protection(d)
    for u in d["ups"]:
        label(u["name"])
        for k in ("brand", "location"):
            ups_metadata(u.get(k, ""))
        try:
            if u.get("driver") == "nut":
                core().nut_candidate_endpoint(u)
            else:
                core().profile(u)
        except (RuntimeError, KeyError, ValueError):
            fail("Invalid UPS profile, port or credentials.")
    for n in d["nodes"]:
        label(n["name"])
        if type(n["local"]) is not bool:
            fail("Invalid hosting-node value.")
        if n.get("hostkey"):
            core().keyline(n["hostkey"])
    try:
        core().validate_scopes(d)
    except (RuntimeError, KeyError, ValueError, TypeError) as e:
        fail(str(e))
    return d


def ui_protection_targets(s):
    groups = {name for name, spec in s.get("clusters", {}).items()
              if isinstance(spec, dict) and spec.get("mode") == "coordinated"}
    active_groups = {n.get("cluster") for n in s["nodes"]
                     if n.get("cluster") in groups and n.get("policy_mode", "global") != "disabled"}
    return [n for n in s["nodes"] if n.get("policy_mode", "global") != "disabled"
            or n.get("cluster") in active_groups]


def observed_receiver_checks(s):
    """Advisory evidence only. Never use a monitor report as authorization."""
    if not s.get("monitor",True) or not s.get("revision"):
        return {}
    telemetry = s.get("telemetry")
    health = telemetry.get("health") if isinstance(telemetry,dict) else None
    if not isinstance(health,dict) or health.get("revision") != s["revision"]:
        return {}
    at = health.get("at")
    interval = s.get("policy",{}).get("health_interval",3600)
    nodes = health.get("nodes")
    if (type(at) not in (int,float) or type(interval) is not int or not 900<=interval<=86400
            or not 0<=time.time()-at<=interval+120 or not isinstance(nodes,dict)
            or set(nodes)!={n["ip"] for n in s["nodes"]}
            or any(not isinstance(status,str) or status not in ("live","legacy","unverified") for status in nodes.values())):
        return {}
    return nodes


def missing(s, *, defer_receiver=False):
    issues = []
    observed = observed_receiver_checks(s)
    if not s["ups"]:
        issues.append("Add a UPS.")
    if any(u.get("driver")=="nut" for u in s["ups"]):
        issues.append("NUT is monitoring-only in this candidate.")
    if not s["nodes"]:
        issues.append("Add a Proxmox node.")
    targets = ui_protection_targets(s)
    if s["nodes"] and not targets:
        issues.append("No automatic shutdown targets enabled.")
    for n in targets:
        if not n["pinned"]:
            issues.append(n["name"] + " — pin the host key.")
        elif not defer_receiver:
            status = observed.get(n["ip"],n.get("receiver","unverified"))
            if status == "legacy":
                issues.append(n["name"] + " — disconnect the old receiver and re-enroll.")
            elif status != "live":
                issues.append(n["name"] + " — verify restricted SSH and shutdown capability.")
    if not s.get("firewall"):
        issues.append("Restore the managed firewall.")
    if s.get("protection") and not s.get("monitor", True):
        issues.append("Automatic protection unavailable. Check the monitoring service.")
    if not s.get("monitor_enabled", True):
        issues.append("Enable UPS monitoring.")
    return issues


def stop_monitor():
    cmd(["systemctl", "disable", "--now", "pveups.service"])


def reconcile(d):
    if d.get("monitor_enabled", True) and d["ups"]:
        cmd(["systemctl", "enable", "--now", "pveups.service"])
    else:
        stop_monitor()


def disarm(d):
    d["protection"] = False
    d.pop("authorization", None)


def save_config(new, arming=False):
    c = core()
    old = draft()
    if not arming:
        disarm(new)
    validate_draft(new)
    new["revision"] = secrets.token_hex(16)
    # Node changes alone need no interruption to UPS-only polling.
    restart = (
        old.get("protection")
        or arming
        or any(new.get(k) != old.get(k) for k in ("ups", "poll", "monitor_enabled", "history_days"))
    )
    if restart:
        new["generation"] = secrets.token_hex(16)
        cmd(["systemctl", "stop", "pveups.service"])
    try:
        if any(new[k] != old[k] for k in ("ups", "nodes")):
            c.firewall_apply_config(new)
        write_config(new)
        reconcile(new)
    except Exception:
        # Never re-arm following a failed change.
        disarm(old)
        if restart:
            stop_monitor()
        write_config(old)
        c.firewall_apply_config(old)
        reconcile(old)
        raise


def write_config(d):
    c = core()
    c.put(
        c.CFG / "known_hosts",
        "".join(n["ip"] + " " + n["hostkey"] + "\n" for n in d["nodes"] if n.get("hostkey")),
        0o640,
        c.group(),
    )
    c.put(c.CFG / "config.json", json.dumps(d, indent=2) + "\n", 0o640, c.group())


def find(xs, a):
    for x in xs:
        if x["ip"] == a:
            return x
    fail("Endpoint not found.")


def replace(xs, item):
    return [x for x in xs if x["ip"] != item["ip"]] + [item]


def sanitized(d):
    return {
        "ups": [
            {
                k: u[k]
                for k in (
                    "ip",
                    "name",
                    "version",
                    "brand",
                    "location",
                    "port",
                    "level",
                    "auth",
                    "privacy",
                    "thresholds",
                    "driver",
                    "nut_device",
                    "nut_isolated_network",
                )
                if k in u
            }
            for u in d["ups"]
        ],
        "nodes": [
            {k: n[k] for k in ("ip", "name", "local", "receiver", "receiver_protocol", "enrollment_id", "cluster", "policy_mode", "ups_ips", "charge", "runtime", "late_guests", "ups_policy", "stage") if k in n}
            | {"pinned": bool(n.get("hostkey"))}
            for n in d["nodes"]
        ],
        "clusters": d.get("clusters", {}),
        "policy": {k: d.get(k, 3600 if k == "health_interval" else 0) if k in ("recovery_seconds", "max_battery_seconds", "health_interval", "history_days") else d[k] for k in POLICY},
        "protection": d.get("protection") is True,
        "monitor_enabled": d.get("monitor_enabled", True),
        "revision": d.get("revision", ""),
        "manual_override": override_offer(d),
    }


def monitor_command(*args, timeout=360):
    # Diagnostics never run with root privileges. Fixed executable and modes only.
    p = sp.run(
        ["runuser", "-u", core().MON, "--", "/usr/bin/python3", "-I", str(LIB / "pveups.py"), *args],
        timeout=timeout,
        text=True,
        capture_output=True,
    )
    if p.returncode:
        raise DiagnosticError(
            "Diagnostics failed:\n"
            + (p.stdout[-18000:] if args[0] == "web-test-all-ups" else "")
            + "\nCheck UPS credentials, host key and endpoint connectivity."
        )
    return p.stdout.strip()


class DiagnosticError(ValueError):
    pass


def enroll(n):
    c = core()
    a = addr(n["ip"])
    p = c.keypath(a)
    if p.parent.is_symlink() or p.is_symlink():
        fail("Unsafe key path.")
    if not p.exists():
        p.with_name(a + ".pub").unlink(missing_ok=True)
        cmd(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "pveups-" + a, "-f", str(p)])
        os.chown(p, 0, c.group())
        p.chmod(0o440)
    st = p.lstat()
    if (
        not p.is_file()
        or st.st_nlink != 1
        or p.is_symlink()
        or (st.st_uid, st.st_gid, st.st_mode & 0o777)
        not in ((0, c.group(), 0o440), (pwd.getpwnam(c.MON).pw_uid, c.group(), 0o400))
    ):
        fail("Private key ownership or mode is unsafe.")
    route = json.loads(cmd(["ip", "-j", "-4", "route", "get", a]))
    if len(route) != 1:
        fail("Ambiguous route to node.")
    src = addr(route[0].get("prefsrc") or route[0].get("src") or "")
    key = c.keyline(cmd(["runuser", "-u", c.MON, "--", "ssh-keygen", "-y", "-f", str(p)]))
    return c.enrollment_text(a, src, key)


INITIAL_PASSWORD = "password"


def password_record(password, initial=False):
    if initial:
        if password != INITIAL_PASSWORD:
            fail("Invalid initial password.")
    elif not isinstance(password, str) or not 12 <= len(password) <= 256:
        fail("Web password must be 12–256 characters.")
    salt = secrets.token_bytes(32)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)
    return {"salt": salt.hex(), "digest": digest.hex(), "must_change_password": bool(initial)}


def setup_required(record):
    # Missing flag is the historical, already-established password format.
    return record.get("must_change_password", False) is not False


def credential_identity(record):
    return (record["salt"], record["digest"], setup_required(record))


def check_password(password, rec):
    if not isinstance(password, str) or len(password) > 256:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(rec["salt"]), 600000)
    return hmac.compare_digest(digest, bytes.fromhex(rec["digest"]))


def auth_record():
    return json.loads((WCFG / "auth.json").read_text())


def set_password(password, initial=False):
    core().put(
        WCFG / "auth.json", json.dumps(password_record(password, initial)) + "\n", 0o640, grp.getgrnam(WEB).gr_gid
    )


def active(unit):
    return sp.run(["systemctl", "is-active", "--quiet", unit], timeout=10).returncode == 0


def fresh_save_network(action, d, f):
    # Allowlist edits use the authenticated admin session and CSRF checks.
    # SSH access changes retain explicit password reauthorization.
    if action == "save_ssh" and not check_password(f.get("current", ""), auth_record()):
        fail("Current password is incorrect.")
    if not active("pveups-firewall.service"):
        fail("Managed firewall must be active.")
    old = settings()
    new = dict(old)
    if action == "save_management":
        if f.get("confirm") != "yes":
            fail("Confirm console access before changing the browser allowlist.")
        if f.get("management") != old["interface"] + "|" + old["bind"]:
            fail("Changing the management address requires console maintenance.")
        new["clients"] = normalize_clients(f.get("clients", ""))
        if not any(
            ipaddress.IPv4Address(f["client"]) in ipaddress.IPv4Network(net)
            for net in new["clients"].split(",")
        ):
            fail(
                "Keep the current browser address in the allowlist. Add the new network before switching clients."
            )
        previous = [ipaddress.IPv4Network(net) for net in old["clients"].split(",")]
        proposed = [ipaddress.IPv4Network(net) for net in new["clients"].split(",")]
        # Normalized networks are collapsed: a previously allowed range is
        # retained only if it is wholly covered by the proposed allowlist.
        if any(not any(net.subnet_of(allowed) for allowed in proposed) for net in previous):
            if f.get("previous_clients") != old["clients"]:
                fail("The allowlist changed. Refresh before removing access.")
            if f.get("remove_review") != "yes" or f.get("remove_confirm") != "yes":
                fail("Complete both confirmations before removing allowed access.")
    elif action == "save_ssh":
        if f.get("enabled") not in ("yes", "no"):
            fail("Choose a valid SSH setting.")
        new["ssh_enabled"] = f["enabled"] == "yes"
    else:
        fail("Invalid network action.")
    if new == old:
        return "No changes required."
    c = core()
    gid = grp.getgrnam(WEB).gr_gid
    c.put(WCFG / "settings.json", json.dumps(new) + "\n", 0o640, gid)
    try:
        c.firewall_apply_config(d)
    except Exception:
        c.put(WCFG / "settings.json", json.dumps(old) + "\n", 0o640, gid)
        c.firewall_apply_config(d)
        raise
    return "Management firewall policy saved."


def local_all_ups(d):
    if not d["ups"]:
        fail("Add at least one UPS first.")
    return monitor_command("web-test-all-ups", timeout=90)


def firewall_ok():
    if not active("pveups-firewall.service"):
        return False
    try:
        cmd(["nft", "list", "table", "inet", "pveups_guard"])
    except (OSError, sp.SubprocessError):
        return False
    return True


def authorize_protection_enable(d, f):
    if any(u.get("driver")=="nut" for u in d.get("ups",[])):
        core().require_snmp_protection(d)
    if f.get("confirm") != "yes":
        fail("Confirm automatic shutdown authorization.")
    if not d.get("revision") or f.get("revision") != d["revision"]:
        fail("Configuration changed or request already consumed. Refresh and review.")
    if not firewall_ok():
        fail("Restore the managed firewall first.")


def persist_recovered(d):
    """Broker lock held. Telemetry can trigger a probe but cannot set status."""
    c = core()
    if (not d.get("revision") or d.get("protection") is not False or d.get("authorization")
            or not d.get("generation") or not d.get("health_interval", 3600) or not d.get("monitor_enabled", True)
            or c.receiver_maintenance_active() or os.path.lexists(c.CFG / ".removal")):
        return False
    candidates = [n for n in d["nodes"] if n.get("hostkey") and n.get("receiver") != "live"]
    if not candidates or not active("pveups.service"):
        return False
    def eligible():
        t = json.loads(monitor_command("web-telemetry", timeout=10))
        if (not d["ups"] or t.get("generation") != d.get("generation")
                or not 0 <= time.time()-t["at"] < max(25, d["poll"]*3+10)
                or not all(c.utility_reading(t["readings"].get(u["ip"])) for u in d["ups"])):
            return set()
        observed = observed_receiver_checks(dict(sanitized(d), telemetry=t))
        return {n["ip"] for n in candidates if observed.get(n["ip"]) == "live"}
    wanted = eligible()
    if not wanted:
        return False
    started = time.monotonic()
    verified = json.loads(monitor_command("web-test-all-nodes", timeout=85))
    if (not isinstance(verified, dict) or set(verified) != {n["ip"] for n in d["nodes"]}
            or any(status not in ("unverified","live","legacy") for status in verified.values())):
        return False
    recovered = {ip for ip in wanted if verified[ip] == "live"} & eligible()
    current = draft()
    if not recovered or current != d or time.monotonic()-started > 95 or not active("pveups.service"):
        return False
    for node in current["nodes"]:
        if node["ip"] in recovered:
            node["receiver"] = "live"
    current["revision"] = secrets.token_hex(16)
    validate_draft(current)
    if c.receiver_maintenance_active() or os.path.lexists(c.CFG / ".removal") or draft() != d:
        return False
    # Do not rewrite known_hosts or restart monitoring for verification alone.
    c.put(c.CFG / "config.json", json.dumps(current, indent=2) + "\n", 0o640, c.group())
    return True


def refresh_receiver_statuses(d):
    """Reverify existing enrollments. Caller holds the management lock."""
    if not d["nodes"]:
        return {}
    statuses = json.loads(monitor_command("web-test-all-nodes", timeout=85))
    if (not isinstance(statuses, dict) or set(statuses) != {n["ip"] for n in d["nodes"]}
            or any(v not in ("live", "legacy", "unverified") for v in statuses.values())
            or any(not n.get("hostkey") and statuses[n["ip"]] != "unverified" for n in d["nodes"])):
        fail("Invalid receiver verification results.")
    current = draft()
    if current != d:
        fail("Configuration changed during receiver verification. Refresh and retry.")
    if d.get("protection") is not False or d.get("authorization"):
        return statuses
    if any(n.get("receiver", "unverified") != statuses[n["ip"]] for n in d["nodes"]):
        for n in current["nodes"]:
            n["receiver"] = statuses[n["ip"]]
        current["revision"] = secrets.token_hex(16)
        validate_draft(current)
        write_config(current)
    return statuses


def verify_receiver(d, n):
    if not n.get("hostkey"):
        fail("Pin the host key first.")
    try:
        status = monitor_command("web-test-node", n["ip"], timeout=40)
    except (OSError, sp.SubprocessError, DiagnosticError):
        status = "unverified"
    if status not in ("legacy", "live"):
        status = "unverified"
    if n.get("receiver") != status and d.get("protection") is False and not d.get("authorization"):
        n["receiver"] = status
        d["revision"] = secrets.token_hex(16)
        validate_draft(d)
        write_config(d)
    if status == "unverified":
        return "Host key pinned. Restricted SSH or receiver verification failed. Shutdown unavailable."
    capability = (
        "verified"
        if status == "live"
        else "unavailable — legacy receiver. Use Host cleanup, then re-enroll."
    )
    return (
        "Host key pinned\nSSH authentication verified\nReceiver verified\nShutdown capability "
        + capability
        + "\nUnauthorized commands blocked\nInteractive shell blocked\nTechnical details\ncheck: PVEUPS_CHECK_SAFE\ncapabilities-v1: "
        + status
        + "\nUnknown command and shell: PVEUPS_REJECTED (126)"
    )


def manual_cluster_shutdown(d, f, name, native=False):
    if name not in d.get("clusters", {}) or not any(n.get("cluster") == name for n in d["nodes"]):
        fail("Select an existing nonempty cluster.")
    if f.get("confirm") != "yes" or not d.get("revision") or f.get("revision") != d["revision"]:
        fail("Confirm cluster shutdown on the current configuration.")
    if not firewall_ok():
        fail("Restore the managed firewall first.")
    members = [n for n in d["nodes"] if n.get("cluster") == name]
    if not native and any(not n.get("hostkey") or n.get("receiver") != "live" for n in members):
        fail("Verify every cluster receiver in Testing before requesting shutdown.")
    if native and not any(n.get("hostkey") and n.get("receiver") == "live" for n in members):
        fail("No previously verified pinned receiver in this cluster.")
    d["revision"] = secrets.token_hex(16)
    write_config(d)
    try:
        result = json.loads(monitor_command("manual-cluster-native-internal" if native else "manual-cluster-internal", name, timeout=330))
        events = [str(a) + " — " + str(status) for a, status in result]
    except (ValueError, OSError, sp.SubprocessError):
        events = ["DELIVERY UNCONFIRMED — inspect every cluster member; no automatic retry."]
    return testing_save([dict(scenario=("Native emergency cluster shutdown: " if native else "Actual cluster shutdown: ") + name, status="Review per-node delivery", events=events)])


def override_offer(d):
    offer = d.get("manual_override")
    if not isinstance(offer, dict) or offer.get("revision") != d.get("revision"):
        return None
    if not 0 <= time.time() - offer.get("at", 0) <= 120:
        return None
    n = next((n for n in d["nodes"] if n["ip"] == offer.get("ip")), None)
    if not n or not n.get("hostkey") or n.get("receiver") != "live":
        return None
    if not n.get("enrollment_id") or n["enrollment_id"] != offer.get("enrollment_id"):
        return None
    return dict(ip=n["ip"], name=n["name"])


def manual_shutdown(d, f):
    # Authenticated administrator session and CSRF are checked by the web handler.
    # Both explicit confirmations are required for every manual target.
    if f.get("review") != "yes" or f.get("confirm") != "yes":
        fail("Complete both shutdown confirmations.")
    raw = f.get("ip", "")
    override = f.get("override") == "yes"
    if override and raw.startswith(("cluster:", "cluster-native:")):
        fail("Send anyway is only available for an individually verified node.")
    if raw.startswith("cluster-native:"):
        return manual_cluster_shutdown(d, f, raw[15:], native=True)
    if raw.startswith("cluster:"):
        return manual_cluster_shutdown(d, f, raw[8:])
    a = addr(raw)
    n = find(d["nodes"], a)
    if f.get("confirm") != "yes":
        fail("Confirm actual shutdown.")
    if not d.get("revision") or f.get("revision") != d["revision"]:
        fail("Configuration changed or request already consumed. Refresh and review.")
    if not firewall_ok():
        fail("Restore the managed firewall first.")
    if not n.get("hostkey"):
        fail("Enroll the host and pin its key first.")
    if override and n.get("receiver_protocol",1) == 2:
        fail("V2 receiver requires a fresh clock/capability check; readiness override unavailable.")
    if override and (override_offer(d) or {}).get("ip") != a:
        fail("Readiness override expired or unavailable. Run normal shutdown readiness again.")
    if n.get("receiver") != "live":
        # Safe verification before allowing a real request from an enrolled host.
        verify_receiver(d, n)
        if n.get("receiver") != "live":
            fail("No shutdown sent: live receiver verification failed.")
    # Consume the offer and page revision before invoking the monitor to prevent replay.
    d.pop("manual_override", None)
    d["revision"] = secrets.token_hex(16)
    write_config(d)
    try:
        result = monitor_command("manual-override-internal" if override else "manual-internal", a, timeout=45)
    except (ValueError, OSError, sp.SubprocessError):
        result = "DELIVERY UNCONFIRMED — inspect host before any further attempt."
    if (not override and result == "NOT SENT — capability or SSH unavailable"
            and n.get("enrollment_id") and n.get("receiver_protocol",1) == 1):
        d["manual_override"] = dict(ip=a, enrollment_id=n["enrollment_id"], revision=d["revision"], at=time.time())
        write_config(d)
        result += "\nThree readiness attempts failed. Send anyway is available below for two minutes; or cancel by leaving it unused."
    return testing_save(
        [
            {
                "scenario": "Actual shutdown (readiness override)" if override else "Actual shutdown",
                "status": result,
                "events": [
                    "Target " + a,
                    "Confirm power state independently using the physical console or BMC.",
                ],
            }
        ]
    )


def ups_from_form(d, f):
    a = addr(f["ip"])
    v = f["version"]
    if any(x["ip"]==a and x.get("driver")=="nut" for x in d["ups"]):
        fail("NUT endpoint editing requires the dedicated configuration workflow.")
    old = next((x for x in d["ups"] if x["ip"] == a and x.get("version") == v), {})
    u = dict(ip=a, name=label(f["name"]), version=v, port=core().number(f.get("port", "161"), 1, 65535))
    for k in ("brand", "location"):
        u[k] = ups_metadata(f.get(k, old.get(k, "")))

    # Preserve per-device policy on legacy form submissions and protocol changes.
    existing = next((x for x in d["ups"] if x["ip"] == a), {})
    driver=f.get("driver",existing.get("driver","rfc1628"))
    if driver not in core().UPS_DRIVERS:
        fail("Unsupported UPS telemetry driver.")
    if driver!="rfc1628" or "driver" in existing:
        u["driver"]=driver
    thresholds = dict(existing.get("thresholds", {}))
    for key,(low,high) in core().UPS_THRESHOLD_FIELDS.items():
        field_name = "ups_threshold_" + key
        if field_name not in f:
            continue
        value = f[field_name].strip()
        if not value:
            thresholds.pop(key, None)
        else:
            thresholds[key] = core().number(value, low, high)
    if thresholds:
        u["thresholds"] = thresholds
    core().validate_ups_thresholds(u)

    def secret(k, m=1):
        return credential(f.get(k) or old.get(k, ""), m)

    if v == "3":
        u.update(level=f.get("level", "authPriv"), user=secret("user"))
        if u["level"] != "noAuthNoPriv":
            u.update(auth=f["auth"], authpass=secret("authpass", 8))
        if u["level"] == "authPriv":
            u.update(privacy=f["privacy"], privpass=secret("privpass", 8))
    elif v == "2c":
        u["community"] = secret("community")
    else:
        fail("Unsupported SNMP version.")
    return u


def local_probe(d, u):
    proposal = dict(d, ups=replace(d["ups"], u))
    validate_draft(proposal)
    if not firewall_ok():
        fail("Firewall must be active before testing.")
    a = addr(u["ip"])
    port = str(u["port"])
    added = False
    cmd(["nft", "list", "set", "inet", "pveups_guard", "probe_ups"])
    try:
        cmd(
            [
                "nft",
                "add",
                "element",
                "inet",
                "pveups_guard",
                "probe_ups",
                "{",
                a,
                ".",
                port,
                "timeout",
                "90s",
                "}",
            ]
        )
        added = True
        p = sp.run(
            [
                "runuser",
                "-u",
                "pveups-monitor",
                "--",
                "/usr/bin/python3",
                "-I",
                "/usr/local/libexec/pveups.py",
                "web-probe-ups",
            ],
            input=json.dumps(u),
            text=True,
            capture_output=True,
            timeout=75,
        )
        if p.returncode:
            fail(
                "SNMP connection test failed. Check credentials, algorithms and UPS network. No settings saved."
            )
        return p.stdout.strip()
    finally:
        if added:
            sp.run(
                [
                    "nft",
                    "delete",
                    "element",
                    "inet",
                    "pveups_guard",
                    "probe_ups",
                    "{",
                    a,
                    ".",
                    port,
                    "}",
                ],
                stdout=sp.DEVNULL,
                stderr=sp.DEVNULL,
                timeout=10,
            )


def local_telemetry(d):
    try:
        t = json.loads(monitor_command("web-telemetry", timeout=10))
    except (sp.SubprocessError, OSError, ValueError):
        t = {}
    return {
        "ups": sanitized(d)["ups"],
        "nodes": [{"ip": n["ip"], "pinned": bool(n.get("hostkey")), "receiver": n.get("receiver", "unverified")} for n in d["nodes"]],
        "telemetry": t,
        "manual_job": manual_job_status() if manual_worker_available() else {"state":"disabled"},
        "monitor": active("pveups.service"),
        "protection": d.get("protection", False),
        "firewall": firewall_ok(),
        "poll": d["poll"],
    }


def local_control(csrf, action, inside, title, style="", inline=False, disabled=False):
    out = form(csrf, action, inside, title, style, inline)
    return out.replace("<button", '<button disabled aria-disabled="true"', 1) if disabled else out


def testing_history():
    path = Path("/var/lib/pveups-testing.json")
    if not path.exists():
        return []
    st = path.lstat()
    if path.is_symlink() or st.st_uid != 0 or st.st_mode & 0o077 or st.st_size > 262144:
        fail("Unsafe test history file; inspect from VM console.")
    data = json.loads(path.read_text())
    if not isinstance(data, list):
        fail("Invalid test history.")
    return data[-20:]


def testing_save(report):
    history = testing_history()
    report = {"at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()), "tests": report}
    history = (history + [report])[-20:]
    while len(history) > 1 and len(json.dumps(history).encode()) > 250000:
        history.pop(0)
    path = Path("/var/lib/pveups-testing.json")
    fd, tmp = tempfile.mkstemp(prefix=".pveups-testing-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(history, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return "\n".join(
        [report["at"]]
        + [x["scenario"] + " — " + x["status"] + "\n" + "\n".join(x["events"]) for x in report["tests"]]
    )


def testing_action(c, d, f):
    scenario = f.get("scenario", "")
    allowed = (
        "normal",
        "outage",
        "battery",
        "runtime",
        "emergency",
        "short",
        "recovery",
        "loss",
        "offline",
        "wrong_ack",
        "invalid",
        "duplicate",
        "ups_only",
    )
    if scenario == "all":
        reports = [c.simulation_report(d, k) for k in allowed]
    elif scenario == "custom":
        charge = c.number(f.get("charge", ""), 0, 100)
        runtime = c.number(f.get("runtime", ""), 0, 10080)
        reports = [c.simulation_report(d, scenario, charge, runtime)]
    elif scenario in allowed:
        reports = [c.simulation_report(d, scenario)]
    else:
        fail("Unknown testing scenario.")
    return testing_save(reports)


def protection_confirmation(s, message):
    return (
        hidden("revision", s.get("revision", ""))
        + check("confirm", message).replace('type="checkbox"', 'type="checkbox" required')
    )


def topology_simulation_panel(csrf,s):
    if not s.get("ups") or not s.get("nodes"):
        return ""
    fields = '<p class="muted">Configure three synthetic power phases. This uses saved UPS-to-node assignments, AND/OR, thresholds, elapsed battery time, recovery and cluster/stage ordering. It does not contact any equipment.</p>'
    for index,(title,duration,default) in enumerate((("Initial utility",15,"utility"),("Outage",90,"battery"),("Recovery",300,"utility"))):
        fields += '<h3>'+title+'</h3><div class="grid">'
        fields += field("duration"+str(index),"Duration (seconds; 5–3600)",duration,"number")
        fields += field("charge"+str(index),"Synthetic battery charge (%)",20,"number")
        fields += field("runtime"+str(index),"Synthetic runtime (minutes)",5,"number")
        for u in s["ups"]:
            fields += select("feed"+str(index)+"_"+u["ip"],u["name"]+" · "+u["ip"],
                [("utility","Utility"),("battery","Battery"),("low","Low battery alarm"),("unknown","Unreachable")],default)
        fields += select("fault"+str(index),"Synthetic delivery outcome for this phase",
            [("accepted","Assume accepted"),("readiness_failed","Receiver not ready"),("uncertain","Uncertain transport"),("expired","Deadline expired"),("preflight_failed","Cluster preflight failed"),("guest_barrier_failed","Guest barrier failed")],"accepted")
        fields += '</div>'
    return '<section class="test-card"><h2>Configured topology simulation</h2>'+form(csrf,"topology_simulation",fields,"Simulate topology")+'</section>'


def testing_panel(csrf, s):
    scenarios = [
        ("normal", "Normal utility power"),
        ("outage", "Battery power above threshold"),
        ("battery", "Critical charge"),
        ("runtime", "Critical runtime"),
        ("emergency", "UPS low-battery alarm"),
        ("short", "Short outage"),
        ("recovery", "Power restored"),
        ("loss", "Communication loss"),
        ("offline", "Unreachable node"),
        ("wrong_ack", "Invalid acknowledgment"),
        ("invalid", "Invalid UPS reading"),
        ("duplicate", "Duplicate incident prevention"),
        ("ups_only", "UPS-only mode"),
        ("custom", "Custom readings"),
    ]
    policy = s.get("policy", {})

    def metric(label, key, unit=""):
        v = policy.get(key)
        return (
            '<div class="tile"><small>'
            + esc(label)
            + '</small><div class="metric">'
            + (esc(str(v)) + unit if v is not None else "—")
            + "</div></div>"
        )

    def step(n, title, description):
        return (
            '<div class="test-step"><span class="test-step-num" aria-hidden="true">'
            + str(n)
            + "</span><div><h2>"
            + esc(title)
            + "</h2><p>"
            + esc(description)
            + "</p></div></div>"
        )

    p = '<div data-page="testing" id="testing"><div class="test-title"><div><h1>Test &amp; Simulation Center</h1><p>Virtual simulations stay inside the controller. Actual shutdown powers off the selected host.</p></div></div>'
    p += (
        '<div class="test-policy">'
        + metric("Critical charge", "charge", "%")
        + metric("Runtime threshold", "runtime", " min")
        + metric("Confirmation samples", "confirm")
        + '<div class="tile"><small>Mode</small><div class="metric test-mode">ANY UPS</div></div></div>'
    )
    p += (
        '<div class="test-layout"><div class="test-workflow"><section class="test-card" id="test-virtual">'
        + step(
            1,
            "Virtual simulation",
            "Uses the saved shutdown policy and actual incident engine. All readings and nodes are synthetic; no physical SSH or SNMP requests.",
        )
    )
    p += (
        '<form id="test-virtual-form" method="post" action="/action">'
        + hidden("csrf", csrf)
        + hidden("action", "testing_run")
        + '<div class="test-fields">'
        + select("scenario", "Scenario", scenarios, "battery")
        + field("charge", "Custom battery %", "25", "number")
        + field("runtime", "Custom runtime (min)", "8", "number")
        + '</div></form><p class="muted small">Custom values apply only when Custom readings is selected.</p><div class="test-actions"><button type="submit" form="test-virtual-form">Run simulation</button>'
        + form(csrf, "testing_run", hidden("scenario", "all"), "Run all simulations", "secondary", True)
        + "</div></section>"
    )
    p += topology_simulation_panel(csrf, s)
    p += '<section class="test-card"><h2>Connection tests</h2>' + local_control(
        csrf, "test_ups_all", "", "Test all UPS", "secondary", True, not s["ups"]
    )
    for n in s["nodes"]:
        p += local_control(
            csrf,
            "test_node",
            hidden("ip", n["ip"]),
            "Verify " + n["name"] + " · " + n["ip"],
            "secondary",
            True,
            not n["pinned"],
        )
    p += '</section></div><section class="test-card" id="actual-shutdown"><h2>Actual shutdown</h2><p class="critical">This requests real graceful poweroff of a selected host or cluster. Schedule downtime first.</p>'
    nodes = [
        (n["ip"], n["name"] + " · " + n["ip"])
        for n in s["nodes"]
    ]
    if nodes:
        for name in sorted(s.get("clusters", {})):
            members = [n["name"] + " · " + n["ip"] for n in s["nodes"] if n.get("cluster") == name]
            if members:
                nodes.append(("cluster:" + name, "Cluster " + name + " — " + ", ".join(members)))
                nodes.append(("cluster-native:" + name, "NATIVE EMERGENCY " + name + " (quorum/guest risk) — " + ", ".join(members)))
        p += select("shutdown_target", "Target Proxmox node or cluster", nodes, nodes[0][0])
        p += '<p class="muted">Unverified receivers will be checked before poweroff. A missing host key must be pinned first.</p>'
        p += '<button type="button" class="danger" id="shutdown-open"' + ("" if s["firewall"] else " disabled") + '>Shut down selected target</button>'
        p += (
            '<dialog id="shutdown-dialog" aria-labelledby="shutdown-title"><h2 id="shutdown-title">Confirm actual shutdown?</h2>'
            '<p>Power off <strong id="shutdown-target-name"></strong> and its guests now?</p>'
            '<p class="critical">This is a real shutdown, not a simulation. Normal cluster requests follow the configured mode and deadline. Native emergency requests bypass the guest-first barrier; guests may be forcibly stopped and quorum may be lost.</p>'
            + form(csrf, "manual_shutdown", hidden("ip", "") + hidden("revision", s.get("revision", "")) + hidden("review", "") + hidden("confirm", "")
                   + '<p id="shutdown-step" role="status">Step 1 of 2 — Review the target.</p>'
                   + '<button type="button" class="secondary" id="shutdown-cancel" autofocus>Cancel</button>'
                   + '<button type="button" class="danger" id="shutdown-next">Continue</button>',
                   "Confirm shutdown", "danger") + "</dialog>"
        )
    else:
        p += "<p>No Proxmox nodes configured. Add a node first.</p>"
    offer = s.get("manual_override")
    if offer and s.get("firewall"):
        p += '<div class="result error"><h3>Readiness failed — ' + esc(offer["name"]) + '</h3><p>No poweroff request was sent. Send anyway bypasses only the read-only readiness check, not pinned SSH or receiver permissions. This offer expires after two minutes.</p>'
        p += form(csrf, "manual_shutdown", hidden("ip", offer["ip"]) + hidden("revision", s["revision"])
                  + hidden("override", "yes") + check("review", "Review target and accept connectivity risk")
                  + check("confirm", "Confirm one actual shutdown request"), "Send anyway", "danger")
        p += '<p class="muted">To cancel, leave this offer unused.</p></div>'
    p += '<p>Check the host console or BMC independently. If delivery is uncertain, inspect it before requesting again.</p><pre id="test-journal-command">journalctl -t pveups -f -n 0</pre><button type="button" class="secondary" id="test-copy-journal">Copy command</button><span id="test-copy-note"></span></section></div>'
    p += (
        '<section class="test-card test-history"><div><h2>Test history</h2><p>Separate from real UPS incidents. Last 20 reports retained locally.</p></div>'
        + form(csrf, "testing_history", "", "View test history", "secondary", True)
        + "</section></div>"
    )
    return p


def actual_shutdown_panel(csrf, s):
    p = '<section id="actual-shutdown"><h2>Manual shutdown</h2><p class="critical">This powers off real hosts and guests. Confirm the target before continuing.</p>'
    nodes = [
        (n["ip"], n["name"] + " · " + n["ip"])
        for n in s["nodes"]
    ]
    if nodes:
        for name in sorted(s.get("clusters", {})):
            members = [n["name"] + " · " + n["ip"] for n in s["nodes"] if n.get("cluster") == name]
            if members:
                nodes.append(("cluster:" + name, "Cluster " + name + " — " + ", ".join(members)))
                nodes.append(("cluster-native:" + name, "NATIVE EMERGENCY " + name + " (quorum/guest risk) — " + ", ".join(members)))
        p += select("shutdown_target", "Target Proxmox node or cluster", nodes, nodes[0][0])
        p += '<p class="muted">Unverified receivers will be checked before poweroff. A missing host key must be pinned first.</p>'
        p += '<button type="button" class="danger" id="shutdown-open"' + ("" if s["firewall"] else " disabled") + '>Shut down selected target</button>'
        p += (
            '<dialog id="shutdown-dialog" aria-labelledby="shutdown-title"><h2 id="shutdown-title">Confirm actual shutdown?</h2>'
            '<p>Power off <strong id="shutdown-target-name"></strong> and its guests now?</p>'
            '<p class="critical">This requests real shutdown. Normal cluster requests follow the configured mode and deadline. Native emergency requests bypass the guest-first barrier; guests may be forcibly stopped and quorum may be lost.</p>'
            + form(csrf, "manual_shutdown", hidden("ip", "") + hidden("revision", s.get("revision", "")) + hidden("review", "") + hidden("confirm", "")
                   + '<p id="shutdown-step" role="status">Step 1 of 2 — Review the target.</p>'
                   + '<button type="button" class="secondary" id="shutdown-cancel" autofocus>Cancel</button>'
                   + '<button type="button" class="danger" id="shutdown-next">Continue</button>',
                   "Confirm shutdown", "danger") + "</dialog>"
        )
    else:
        p += "<p>No Proxmox nodes configured. Add a node first.</p>"
    offer = s.get("manual_override")
    if offer and s.get("firewall"):
        p += '<div class="result error"><h3>Readiness failed — ' + esc(offer["name"]) + '</h3><p>No poweroff request was sent. Send anyway bypasses only the read-only readiness check, not pinned SSH or receiver permissions. This offer expires after two minutes.</p>'
        p += form(csrf, "manual_shutdown", hidden("ip", offer["ip"]) + hidden("revision", s["revision"])
                  + hidden("override", "yes") + check("review", "Review target and accept connectivity risk")
                  + check("confirm", "Confirm one actual shutdown request"), "Send anyway", "danger")
        p += '<p class="muted">To cancel, leave this offer unused.</p></div>'
    return p + '<p class="muted">Verify poweroff independently using the host console or BMC.</p></section>'


def ensure_cluster(d, name):
    if not isinstance(name, str):
        fail("Invalid cluster ID/name.")
    name = name.strip()
    if not name:
        return ""
    if not core().valid_cluster_name(name):
        fail("Cluster ID/name: 1–40 letters, digits, spaces, dots, hyphens or underscores; start with a letter or digit.")
    groups = d.setdefault("clusters", {})
    if name not in groups:
        # New inline groups are native/independent until coordinated topology is explicitly reviewed.
        groups[name] = dict(mode="independent", deadline=180, reserve=60, fallback="hold", outside=False)
    return name


def save_node_assignments(d, f):
    if not d.get("revision") or f.get("revision") != d["revision"]:
        fail("Configuration changed. Refresh the node inventory before saving assignments.")
    try:
        rows = json.loads(f.get("assignments", ""))
    except (ValueError, TypeError):
        fail("Invalid node assignments.")
    if not isinstance(rows, list) or len(rows) != len(d["nodes"]) or not rows:
        fail("Submit all current nodes together.")
    nodes = {n["ip"]: n for n in d["nodes"]}
    available = {u["ip"] for u in d["ups"]}
    seen = set()
    for row in rows:
        if not isinstance(row, list) or len(row) != 4:
            fail("Invalid node assignment row.")
        ip, group, scope, selected = row
        if not isinstance(ip, str) or ip not in nodes or ip in seen:
            fail("Unknown or duplicate node. Refresh the inventory.")
        if scope not in ("all", "selected") or not isinstance(selected, list) or any(not isinstance(a, str) for a in selected):
            fail("Invalid UPS selection.")
        if len(set(selected)) != len(selected) or not set(selected) <= available or (scope == "selected" and not selected):
            fail("Select at least one registered UPS, or explicitly choose All UPS devices.")
        seen.add(ip)
        nodes[ip]["cluster"] = ensure_cluster(d, group)
        nodes[ip]["ups_ips"] = sorted(selected) if scope == "selected" else []
    save_config(d)
    return "Node assignments saved together. Automatic protection is off; review and enable it again."


# BEGIN MODULE notification_admin.py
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
# END MODULE notification_admin.py


# BEGIN MODULE ui_theme_worker.py
# Fixed, production browser theme worker. No remote executable payloads.
UI_FETCH_USER = "pveups-ui-fetch"
UI_FETCH_UNIT = "pveups-ui-theme-update.service"
UI_FETCH_TAG = "pveups-ui-theme-fetch-v1"
UI_FETCH_SETS = {"ui_theme_dns", "ui_theme_https"}
UI_FETCH_PENDING = {"queued", "checking", "downloading", "verifying", "backing_up", "installing", "validating", "rolling_back"}
UI_FETCH_STATES = UI_FETCH_PENDING | {"idle", "applied", "unchanged", "rolled_back", "failed"}
UI_FETCH_UNIT_TEXT = """[Unit]
Description=UPS Control production theme update
After=network-online.target pveups-firewall.service
[Service]
Type=oneshot
User=root
Group=root
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups-web.py ui-theme-worker
ExecStopPost=/usr/bin/python3 -I /usr/local/libexec/pveups-web.py ui-theme-cleanup
TimeoutStartSec=150
TimeoutStopSec=20
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
"""


def ui_update_read(path, limit, mode=None):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1 or st.st_mode & 0o022
                or mode is not None and stat.S_IMODE(st.st_mode) != mode):
            fail("Unsafe theme update file.")
        raw = stream.read(limit + 1)
        if len(raw) > limit:
            fail("Theme update file exceeds limit.")
        return raw


def ui_update_status():
    try:
        d = json.loads(ui_update_read(WCFG / ".ui-theme-status.json", 4096, 0o644))
        if (set(d) != {"state", "available", "installed", "digest", "run", "at"}
                or d["state"] not in UI_FETCH_STATES
                or any(not isinstance(d[k], str) or d[k] and not re.fullmatch(p, d[k])
                       for k, p in (("available", r"[0-9a-f]{40}"), ("installed", r"[0-9a-f]{40}"), ("digest", r"[0-9a-f]{64}")))
                or type(d["run"]) is not int or not 0 <= d["run"] < 2**63
                or type(d["at"]) is not int or d["at"] < 0):
            fail("Invalid theme update receipt.")
        if d["installed"]:
            try:
                raw = ui_update_read(WCFG / "ui-theme.json", 4096, 0o644)
                if hashlib.sha256(raw).hexdigest() != d["digest"]:
                    d["installed"] = ""
                    d["digest"] = ""
            except (OSError, ValueError):
                d["installed"] = ""
                d["digest"] = ""
        return d
    except (OSError, ValueError, KeyError, TypeError):
        return dict(state="unavailable", available="", installed="", digest="", run=0, at=0)


def ui_update_record(state, **changes):
    d = ui_update_status()
    if state not in UI_FETCH_STATES or set(changes) - {"available", "installed", "digest", "run"}:
        fail("Invalid theme update state.")
    d.update(state=state, at=int(time.time()), **changes)
    core().put(WCFG / ".ui-theme-status.json", json.dumps(d, sort_keys=True) + "\n", 0o644)
    return d


def ui_update_guard(*, theme_only=True):
    c = core()
    c.root()
    c.vm_only()
    for name in (".receiver-maintenance.json", ".update-recovery.json", ".update-write-in-progress",
                 ".signed-release.json", ".signed-provision.json", ".removal"):
        if os.path.lexists(c.CFG / name):
            fail("Theme download blocked by maintenance or signed-only installation.")
    installed = ui_update_read(c.CFG / ".managed", 128).strip()
    if theme_only:
        if installed != b"1.0.5":
            fail("Legacy theme-only update requires the v1.0.5 baseline; use full application update.")
    elif (not re.fullmatch(rb"1\.0\.(0|[1-9][0-9]?)", installed)
            or installed != c.VERSION.encode("ascii")):
        fail("Installed version marker does not match the controller; inspect the console.")
    if not firewall_ok():
        fail("Active managed firewall required for updates.")
    st = WCFG.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        fail("Unsafe web configuration directory.")
    ui_update_read(LIB / "pveups-web.py", 4 * 1024 * 1024)
    if os.path.lexists(WCFG / ".ui-theme-pending.json"):
        fail("Previous UI update requires recovery; inspect the trusted console.")


def ui_update_identity():
    u = pwd.getpwnam(UI_FETCH_USER)
    g = grp.getgrnam(UI_FETCH_USER)
    shadow = [line.split(":")[1] for line in Path("/etc/shadow").read_text().splitlines()
              if line.split(":", 1)[0] == UI_FETCH_USER]
    if (not 0 < u.pw_uid < 1000 or u.pw_gid != g.gr_gid or not 0 < g.gr_gid < 1000 or g.gr_mem
            or u.pw_dir != "/nonexistent" or u.pw_shell != "/usr/sbin/nologin"
            or os.getgrouplist(UI_FETCH_USER, u.pw_gid) != [u.pw_gid]
            or len(shadow) != 1 or not shadow[0].startswith("!")):
        fail("Unexpected UI download account.")
    if any(other.pw_name != UI_FETCH_USER and (other.pw_uid == u.pw_uid or other.pw_gid == u.pw_gid)
           for other in pwd.getpwall()):
        fail("UI download account is not exclusive.")
    return u


def ui_update_unit_ok():
    path = Path("/etc/systemd/system") / UI_FETCH_UNIT
    if ui_update_read(path, 8192, 0o644) != UI_FETCH_UNIT_TEXT.encode():
        fail("UI update service differs from the reviewed unit.")
    output = cmd(["/usr/bin/systemctl", "show", "--property=FragmentPath", "--property=DropInPaths",
                  "--property=NeedDaemonReload", "--property=User", "--property=Group", UI_FETCH_UNIT])
    values = dict(line.split("=", 1) for line in output.splitlines())
    if values != dict(FragmentPath=str(path), DropInPaths="", NeedDaemonReload="no", User="root", Group="root"):
        fail("Effective UI update unit differs.")
    return ui_update_identity()


@contextlib.contextmanager
def ui_update_lock(path, wait=15, directory=False):
    flags = os.O_RDONLY | os.O_DIRECTORY if directory else os.O_RDWR | os.O_CREAT
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        st = os.fstat(fd)
        if (not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
                or st.st_uid != 0 or st.st_mode & 0o022):
            fail("Unsafe UI update lock.")
        end = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= end:
                    fail("Another maintenance operation is active.")
                time.sleep(.2)
        if not os.path.samestat(st, Path(path).lstat()):
            fail("UI update lock inode changed.")
        yield
    finally:
        os.close(fd)


def provision_ui_update(*, theme_only=True):
    c = core()
    c.administrator()
    with ui_update_lock(LIB, directory=True), ui_update_lock("/run/pveups-web-broker.lock"):
        ui_update_guard(theme_only=theme_only)
        if setup_required(auth_record()) or draft().get("protection") or draft().get("authorization"):
            fail("Change the initial password and disarm protection for one-time UI service provisioning.")
        path = Path("/etc/systemd/system") / UI_FETCH_UNIT
        if os.path.lexists(path) and ui_update_read(path, 8192, 0o644) != UI_FETCH_UNIT_TEXT.encode():
            fail("Existing UI update service differs.")
        try:
            pwd.getpwnam(UI_FETCH_USER)
        except KeyError:
            try:
                grp.getgrnam(UI_FETCH_USER)
            except KeyError:
                pass
            else:
                fail("Unexpected existing UI download group.")
            cmd(["/usr/sbin/useradd", "--system", "--user-group", "--no-create-home",
                 "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin",
                 "--password", "!", UI_FETCH_USER])
        ui_update_identity()
        if not os.path.lexists(path):
            c.put(path, UI_FETCH_UNIT_TEXT, 0o644)
        cmd(["/usr/bin/systemctl", "daemon-reload"])
        ui_update_unit_ok()
        if not os.path.lexists(WCFG / ".ui-theme-status.json"):
            ui_update_record("idle")
        elif ui_update_status()["state"] == "unavailable":
            fail("Existing UI update receipt needs console inspection.")
        print("Dashboard UI updater provisioned. No network opened or update started.")


def request_ui_update(d, f):
    # The authenticated, CSRF-protected admin session and restricted web
    # broker socket authorize bounded theme data only. Application updates
    # retain their independent password and confirmation requirements.
    if set(f) != {"revision"} or not d.get("revision") or f["revision"] != d["revision"]:
        fail("Refresh the dashboard before updating the UI.")
    ui_update_guard()
    ui_update_unit_ok()
    state = ui_update_status()["state"]
    if state == "unavailable" or state in UI_FETCH_PENDING:
        fail("UI updater unavailable or already running.")
    ui_update_record("queued", available="", run=0)
    try:
        cmd(["/usr/bin/systemctl", "start", "--no-block", UI_FETCH_UNIT])
    except (OSError, sp.SubprocessError):
        ui_update_record("failed")
        raise
    return "UI update queued. UPS monitoring and protection remain unchanged."


def ui_update_nft(batch):
    cmd(["/usr/sbin/nft", "-c", "-f", "-"], input=batch)
    cmd(["/usr/sbin/nft", "-f", "-"], input=batch)


def ui_update_cleanup_rules():
    data = json.loads(cmd(["/usr/sbin/nft", "-j", "list", "table", "inet", "pveups_guard"], timeout=10))
    rules, sets = [], set()
    for obj in data["nftables"]:
        rule = obj.get("rule", {})
        if rule.get("comment") == UI_FETCH_TAG:
            if (rule.get("family"), rule.get("table")) != ("inet", "pveups_guard") or rule.get("chain") not in ("input", "output") or type(rule.get("handle")) is not int:
                fail("Unexpected UI egress rule.")
            rules.append(f'delete rule inet pveups_guard {rule["chain"]} handle {rule["handle"]}')
        item = obj.get("set", {})
        if item.get("name") in UI_FETCH_SETS:
            if (item.get("family"), item.get("table")) != ("inet", "pveups_guard"):
                fail("Unexpected UI egress set.")
            sets.add(item["name"])
    if rules or sets:
        ui_update_nft("\n".join(rules + ["delete set inet pveups_guard " + name for name in sorted(sets)]) + "\n")


def ui_update_open_egress(user):
    ui_update_cleanup_rules()
    batch = ["add set inet pveups_guard " + name + " { type ipv4_addr; flags timeout; timeout 90s; }"
             for name in sorted(UI_FETCH_SETS)]
    for name, ports in (("ui_theme_dns", (("udp", 53), ("tcp", 53))), ("ui_theme_https", (("tcp", 443),))):
        for proto, port in ports:
            batch.append(f'insert rule inet pveups_guard output meta skuid {user.pw_uid} ip daddr @{name} {proto} dport {port} accept comment "{UI_FETCH_TAG}"')
            batch.append(f'insert rule inet pveups_guard input ip saddr @{name} {proto} sport {port} ct state established accept comment "{UI_FETCH_TAG}"')
    dns = set()
    for line in Path("/etc/resolv.conf").read_text().splitlines():
        fields = line.split()
        if len(fields) > 1 and fields[0] == "nameserver":
            ip = ipaddress.ip_address(fields[1])
            if ip.version == 4 and not ip.is_loopback and not ip.is_multicast and not ip.is_unspecified:
                dns.add(str(ip))
    if len(dns) > 8:
        fail("Unexpected DNS configuration.")
    if dns:
        batch.append("add element inet pveups_guard ui_theme_dns { " + ", ".join(sorted(dns)) + " }")
    ui_update_nft("\n".join(batch) + "\n")


def ui_update_child(user, args, *, timeout=15):
    return sp.run(args, check=True, stdout=sp.PIPE, stderr=sp.DEVNULL, stdin=sp.DEVNULL,
                  user=user.pw_uid, group=user.pw_gid, extra_groups=[], umask=0o077, cwd="/",
                  env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"},
                  timeout=timeout).stdout


def ui_update_addresses(user, child=ui_update_child):
    result = {}
    for host in ("api.github.com", "raw.githubusercontent.com"):
        raw = child(user, ["/usr/bin/getent", "ahostsv4", host], timeout=10)
        if len(raw) > 8192:
            fail("Unexpected DNS result.")
        candidates = []
        for line in raw.decode("ascii").splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[1] == "STREAM":
                ip = ipaddress.IPv4Address(fields[0])
                if ip.is_global and not ip.is_multicast:
                    candidates.append(str(ip))
        if not candidates:
            fail("No public IPv4 result for fixed update destination.")
        result[host] = candidates[0]
    return result


def ui_update_download(user, addresses, path, limit, child=ui_update_child):
    # Closed endpoint family: no user URLs, redirects, proxies or curl config.
    api = "https://api.github.com/repos/Ghost47Killer/localpve-ups/"
    raw = "https://raw.githubusercontent.com/Ghost47Killer/localpve-ups/"
    if path == "head":
        url = raw + "main/release-channel.json"
    elif re.fullmatch(r"runs:[0-9a-f]{40}", path):
        url = api + "actions/workflows/ui-theme.yml/runs?branch=main&event=push&head_sha=" + path[5:] + "&per_page=20"
    elif re.fullmatch(r"[0-9a-f]{40}/ui/theme\.(?:json|sha256)", path):
        url = raw + path
    else:
        fail("Unexpected UI update endpoint.")
    args = ["/usr/bin/curl", "-q", "-4", "--fail", "--silent", "--show-error",
            "--connect-timeout", "7", "--max-time", "15", "--max-filesize", str(limit),
            "--proto", "=https", "--tlsv1.2", "--noproxy", "*"]
    for host, address in sorted(addresses.items()):
        args.extend(["--resolve", f"{host}:443:{address}"])
    data = child(user, args + [url], timeout=18)
    if len(data) > limit:
        fail("UI download exceeds size limit.")
    return data


def ui_update_verified(fetch, phase):
    head = json.loads(fetch("head", 8192))
    sha = head.get("commit", "")
    if head.get("version") != "1.0.5" or not re.fullmatch(r"[0-9a-f]{40}", sha):
        fail("Invalid main revision.")
    phase("downloading", available=sha)
    runs = [r for r in json.loads(fetch("runs:" + sha, 512 * 1024)).get("workflow_runs", [])
            if r.get("head_sha") == sha and r.get("head_branch") == "main" and r.get("event") == "push"]
    if not runs:
        fail("No UI check for the exact revision.")
    r = max(runs, key=lambda x: x["id"])
    if (r.get("status") != "completed" or r.get("conclusion") != "success"
            or r.get("name") != "PVEUPS UI theme checks" or r.get("path") != ".github/workflows/ui-theme.yml"
            or r.get("repository", {}).get("full_name") != "Ghost47Killer/localpve-ups"
            or type(r.get("id")) is not int or not 0 < r["id"] < 2**63):
        fail("UI regression has not passed for the exact revision.")
    phase("verifying", run=r["id"])
    checksum = re.fullmatch(rb"([a-f0-9]{64})  ui/theme\.json\n", fetch(sha + "/ui/theme.sha256", 256))
    raw = fetch(sha + "/ui/theme.json", 4096)
    digest = hashlib.sha256(raw).hexdigest()
    if checksum is None or checksum[1].decode() != digest:
        fail("UI payload checksum mismatch.")
    ui_theme_css(raw)
    latest = json.loads(fetch("head", 8192))
    if latest != head:
        fail("Production pin changed while checking for UI updates. Retry.")
    return sha, digest, raw, r["id"]


def ui_update_sync_directory():
    fd = os.open(WCFG, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ui_update_restore(path=None):
    """Restore only bounded theme data from a private, fixed recovery journal."""
    path = path or WCFG / ".ui-theme-pending.json"
    journal = json.loads(ui_update_read(path, 32768, 0o600))
    if (not isinstance(journal, dict) or set(journal) != {"before", "installed", "digest"}
            or journal["before"] is not None and not isinstance(journal["before"], str)
            or not isinstance(journal["installed"], str) or not isinstance(journal["digest"], str)
            or not re.fullmatch(r"(?:[0-9a-f]{40})?", journal["installed"])
            or not re.fullmatch(r"(?:[0-9a-f]{64})?", journal["digest"])
            or bool(journal["installed"]) != bool(journal["digest"])):
        fail("Invalid UI recovery journal.")
    before = journal["before"]
    if before is not None:
        raw = before.encode("utf-8")
        if len(raw) > 4096:
            fail("Invalid UI recovery data.")
        ui_theme_css(raw)
        if journal["digest"] and hashlib.sha256(raw).hexdigest() != journal["digest"]:
            fail("UI recovery digest differs.")
    elif journal["installed"]:
        fail("Missing UI recovery data.")
    ui_update_record("rolling_back")
    target = WCFG / "ui-theme.json"
    if before is None:
        if os.path.lexists(target):
            ui_update_read(target, 4096, 0o644)
            target.unlink()
            ui_update_sync_directory()
        if os.path.lexists(target):
            fail("UI rollback could not restore built-in theme.")
    else:
        core().put(target, before, 0o644)
        if ui_update_read(target, 4096, 0o644) != before.encode("utf-8"):
            fail("UI rollback readback differs.")
    ui_update_record("rolled_back", installed=journal["installed"], digest=journal["digest"])
    pending = WCFG / ".ui-theme-pending.json"
    if os.path.lexists(pending):
        pending.unlink()
        ui_update_sync_directory()


def ui_update_apply(sha, digest, raw, run):
    """Called with the installer and broker locks held and egress removed."""
    target = WCFG / "ui-theme.json"
    pending = WCFG / ".ui-theme-pending.json"
    previous = WCFG / ".ui-theme-previous.json"
    if os.path.lexists(pending):
        fail("Previous UI update requires recovery.")
    ui_theme_css(raw)
    if hashlib.sha256(raw).hexdigest() != digest:
        fail("Theme changed before installation.")
    before = ui_update_read(target, 4096, 0o644) if os.path.lexists(target) else None
    if before == raw:
        ui_update_record("unchanged", available=sha, installed=sha, digest=digest, run=run)
        return
    if before is not None:
        ui_theme_css(before)
    status = ui_update_status()
    journal = json.dumps(dict(before=before.decode("utf-8") if before is not None else None,
                              installed=status["installed"], digest=status["digest"]), sort_keys=True) + "\n"
    ui_update_record("backing_up")
    # Keep one private recovery snapshot. The separate pending journal is a
    # durable fence for interrupted writes; neither contains credentials.
    core().put(previous, journal, 0o600)
    core().put(pending, journal, 0o600)
    try:
        ui_update_record("installing")
        core().put(target, raw.decode("utf-8"), 0o644)
        ui_update_record("validating")
        actual = ui_update_read(target, 4096, 0o644)
        if actual != raw:
            fail("Installed theme readback differs.")
        ui_theme_css(actual)
        ui_update_record("applied", available=sha, installed=sha, digest=digest, run=run)
        pending.unlink()
        ui_update_sync_directory()
    except BaseException:
        # If the final unlink succeeded but its directory fsync failed, the
        # retained snapshot still contains this transaction's old bytes.
        ui_update_restore(pending if os.path.lexists(pending) else previous)
        raise


def run_ui_update():
    c = core()
    c.root()
    c.vm_only()
    if not os.environ.get("INVOCATION_ID"):
        fail("Start only through the fixed UI update service.")
    with ui_update_lock(LIB, directory=True), ui_update_lock("/run/pveups-install.lock"):
        try:
            with ui_update_lock("/run/pveups-web-broker.lock"):
                ui_update_guard()
                user = ui_update_unit_ok()
                status = ui_update_status()
                if status["state"] != "queued" or not 0 <= time.time() - status["at"] < 90:
                    fail("Missing or expired dashboard authorization.")
                ui_update_record("checking")
                ui_update_open_egress(user)
            addresses = ui_update_addresses(user)
            ui_update_nft("add element inet pveups_guard ui_theme_https { " + ", ".join(sorted(set(addresses.values()))) + " }\n")
            sha, digest, raw, run = ui_update_verified(
                lambda path, limit: ui_update_download(user, addresses, path, limit), ui_update_record)
            # Egress is removed before committing the bounded data-only file.
            with ui_update_lock("/run/pveups-web-broker.lock"):
                ui_update_cleanup_rules()
                ui_update_guard()
                ui_update_apply(sha, digest, raw, run)
        except Exception:
            if ui_update_status()["state"] != "rolled_back":
                ui_update_record("failed")
            raise


def finish_ui_update():
    c = core()
    c.root()
    c.vm_only()
    if not os.environ.get("INVOCATION_ID"):
        fail("Cleanup only through the fixed UI update service.")
    try:
        ui_update_cleanup_rules()
    finally:
        # The fixed stop-post service also runs after worker interruption.
        # Serialize recovery with every application/installer writer.
        with ui_update_lock(LIB, wait=3, directory=True), ui_update_lock("/run/pveups-install.lock", wait=3), ui_update_lock("/run/pveups-web-broker.lock", wait=3):
            if os.path.lexists(WCFG / ".ui-theme-pending.json"):
                try:
                    ui_update_restore()
                except Exception:
                    ui_update_record("failed")
                    raise
            elif ui_update_status()["state"] in UI_FETCH_PENDING:
                ui_update_record("failed")
# END MODULE ui_theme_worker.py

# BEGIN MODULE github_update.py
"""Opt-in standard updates. No request supplies a URL, upload or executable path."""
GH_REPO = "Ghost47Killer/localpve-ups"
GH_FILES = ("src/pveups.py", "src/pveups-web.py", "updates/pveups-upgrade.py")
GH_UNIT = "pveups-github-update.service"
GH_STATE = ".github-update.json"
GH_PENDING = {"queued", "checking", "installing"}
GH_UNIT_TEXT = """[Unit]
Description=UPS Control verified standard update
After=network-online.target pveups-firewall.service
[Service]
Type=oneshot
User=root
Group=root
UMask=0077
PrivateTmp=yes
ProtectHome=yes
NoNewPrivileges=yes
TimeoutStartSec=0
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups-web.py github-update-worker
"""


def gh_guard():
    ui_update_guard(theme_only=False)
    c = core()
    if os.path.lexists(c.CFG / "update-signing-public.pem"):
        fail("Use the signed update procedure.")
    old = ui_update_read(c.CFG / ".revision", 128).decode().strip()
    if not re.fullmatch("[0-9a-f]{40}", old):
        fail("Verify the installed revision at the console.")
    return old


def gh_unit():
    if ui_update_read(Path("/etc/systemd/system") / GH_UNIT, 4096, 0o644) != GH_UNIT_TEXT.encode():
        fail("Verify the application updater at the console.")
    result = cmd(["/usr/bin/systemctl", "show", "-p", "FragmentPath,DropInPaths,NeedDaemonReload,User,Group", GH_UNIT])
    if dict(row.split("=", 1) for row in result.splitlines()) != dict(
            FragmentPath="/etc/systemd/system/" + GH_UNIT, DropInPaths="", NeedDaemonReload="no",
            User="root", Group="root"):
        fail("Effective application updater differs from the approved unit.")
    return ui_update_unit_ok()


def gh_record(state, **fields):
    core().put(WCFG / GH_STATE, json.dumps(dict(state=state, at=int(time.time()), **fields))+"\n", 0o600)


def gh_receipt():
    return json.loads(ui_update_read(WCFG / GH_STATE, 4096, 0o600))


def provision_github_update():
    c = core()
    c.administrator()
    gh_guard()
    provision_ui_update(theme_only=False)
    with ui_update_lock(LIB, directory=True), ui_update_lock("/run/pveups-web-broker.lock"):
        gh_guard()
        d = draft()
        if d.get("protection") is not False or d.get("authorization"):
            fail("Disarm before provisioning.")
        path = Path("/etc/systemd/system") / GH_UNIT
        if os.path.lexists(path):
            if ui_update_read(path, 4096, 0o644) != GH_UNIT_TEXT.encode():
                fail("Existing application updater differs.")
        else:
            c.put(path, GH_UNIT_TEXT, 0o644)
        cmd(["/usr/bin/systemctl", "daemon-reload"])
        gh_unit()
        if not os.path.lexists(WCFG / GH_STATE):
            gh_record("idle")
        print("GitHub application updates enabled. No update requested.")


def gh_status():
    try:
        if any(os.path.lexists(core().CFG / x) for x in
               (".signed-release.json", ".signed-provision.json", "update-signing-public.pem")):
            return {"state": "signed"}
        data = gh_receipt()
        state = data["state"]
        if state == "ready" and 0 <= time.time() - data["at"] < 600:
            return dict(state=state, commit=data["commit"], version=data["version"])
        if state == "applied" and data.get("outcome"):
            return dict(state=state, outcome=data["outcome"])
        if state in GH_PENDING | {"applied", "failed", "current"}:
            return dict(state=state)
        return dict(state="idle")
    except (OSError, ValueError, KeyError, TypeError):
        return dict(state="unavailable")


def gh_download(user, addresses, resource, limit):
    raw = "https://raw.githubusercontent.com/" + GH_REPO + "/"
    api = "https://api.github.com/repos/" + GH_REPO + "/"
    if resource == "pin":
        url = raw + "main/release-channel.json"
    elif re.fullmatch(r"actions/runs/[1-9][0-9]{0,18}", resource):
        url = api + resource
    elif re.fullmatch(r"security-runs/[0-9a-f]{40}", resource):
        url = (api + "actions/workflows/security.yml/runs?branch=main&event=push&head_sha="
               + resource.split("/")[1] + "&per_page=20")
    elif re.fullmatch(r"compare/[0-9a-f]{40}\.\.\.[0-9a-f]{40}", resource):
        url = api + resource + "?per_page=1&page=2"
    elif re.fullmatch("[0-9a-f]{40}", resource[:40]) and resource[40:41] == "/" and resource[41:] in (*GH_FILES, "SHA256SUMS"):
        url = raw + resource
    else:
        fail("Unknown application update endpoint.")
    args = ["/usr/bin/curl", "-q", "-4", "--fail", "--silent", "--show-error", "--proto", "=https",
            "--tlsv1.2", "--noproxy", "*", "--connect-timeout", "7", "--max-time", "15",
            "--max-filesize", str(limit)]
    for host in ("raw.githubusercontent.com", "api.github.com"):
        args.extend(["--resolve", host + ":443:" + addresses[host]])
    data = ui_update_child(user, args + [url], timeout=18)
    if not 0 < len(data) <= limit:
        fail("Invalid GitHub response size.")
    return data


def gh_json(raw):
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            fail("Ambiguous GitHub response.")
        return obj
    return json.loads(raw, object_pairs_hook=unique)


def gh_security_run(fetch, sha, target):
    """Require an exact successful main-push security receipt for future releases."""
    if (not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha)
            or not isinstance(target, str) or not re.fullmatch(r"1\.0\.(0|[1-9][0-9]?)", target)):
        fail("Invalid release identity for security verification.")
    # Existing production releases predate this workflow. Do not strand them.
    if int(target.split(".")[-1]) < 7:
        return None
    data = gh_json(fetch("security-runs/" + sha, 1024*1024))
    runs = data.get("workflow_runs") if isinstance(data, dict) else None
    if not isinstance(runs, list) or len(runs) > 20:
        fail("Invalid release security response.")
    matches = []
    for item in runs:
        if (isinstance(item, dict) and type(item.get("id")) is int
                and 0 < item["id"] < 2**63 and item.get("head_sha") == sha
                and item.get("event") == "push" and item.get("head_branch") == "main"
                and item.get("path") == ".github/workflows/security.yml"
                and item.get("name") == "PVEUPS security checks"
                and isinstance(item.get("repository"), dict)
                and item["repository"].get("full_name") == GH_REPO):
            matches.append(item)
    # Prefer the latest exact run; do not fall back to a stale success after a
    # newer failure, cancellation or incomplete rerun.
    if not matches:
        fail("Release security check not found for this exact commit.")
    latest = max(matches, key=lambda item: item["id"])
    if latest.get("status") != "completed" or latest.get("conclusion") != "success":
        fail("Release security check has not passed for this exact commit.")
    return latest["id"]


def gh_verify(fetch, installed, old, expected=None):
    pin = gh_json(fetch("pin", 8192))
    sha, run, target = pin["commit"], pin["run_id"], pin["version"]
    if (set(pin) != {"version", "commit", "run_id", "migrations"}
            or not re.fullmatch("[0-9a-f]{40}", sha) or type(run) is not int or not 0 < run < 2**63
            or not re.fullmatch(r"1\.0\.(0|[1-9][0-9]?)", target)):
        fail("Invalid production pin.")
    anchors = (["0.3." + str(i) for i in range(2, 6)] + ["0.4." + str(i) for i in range(11)]
               + ["0.5." + str(i) for i in range(5)] + ["1.0." + str(i) for i in range(int(target[4:])+1)])
    if len(anchors) > 100 or pin["migrations"] != anchors or installed not in anchors:
        fail("Missing migration step or downgrade.")
    if expected and (sha, target, run) != (expected["commit"], expected["version"], expected["run"]):
        fail("Approved release changed.")
    ci = gh_json(fetch("actions/runs/" + str(run), 1024*1024))
    if (ci["id"] != run or type(ci["id"]) is not int or ci["head_sha"] != sha
            or ci["repository"]["full_name"] != GH_REPO or ci["head_branch"] != "main"
            or ci["event"] != "push" or ci["status"] != "completed" or ci["conclusion"] != "success"
            or ci["path"] != ".github/workflows/lab-regression.yml" or ci["name"] != "PVEUPS regression checks"):
        fail("Release regression not verified.")
    security_run = gh_security_run(fetch, sha, target)
    if expected and expected.get("security_run") != security_run:
        fail("Approved security receipt changed. Check again.")
    if target == installed or sha == old:
        if target != installed or sha != old or expected:
            fail("Refusing conflicting or replayed release.")
        return None, {}
    compare = gh_json(fetch("compare/" + old + "..." + sha, 1024*1024))
    if compare["status"] != "ahead" or compare["merge_base_commit"]["sha"] != old:
        fail("Release is not a descendant of this installation.")
    inventory = fetch(sha+"/SHA256SUMS", 1024*1024)
    digest = hashlib.sha256(inventory).hexdigest()
    files = {}
    if expected:
        if expected["digest"] != digest:
            fail("Checksum inventory changed.")
        for name in GH_FILES:
            data = fetch(sha + "/" + name, 4*1024*1024)
            matches = [row for row in inventory.decode("ascii").splitlines() if row.split()[1:] == [name]]
            if matches != [hashlib.sha256(data).hexdigest()+"  "+name]:
                fail("Missing, conflicting or incorrect application checksum.")
            files[name] = data
    if gh_json(fetch("pin", 8192)) != pin:
        fail("Release changed during download.")
    release = dict(version=target, commit=sha, run=run, digest=digest, old=old)
    if security_run is not None:
        release["security_run"] = security_run
    return release, files


def gh_admit(d):
    armed = d.get("protection") is True and bool(d.get("authorization")) and bool(d.get("ups"))
    if (not armed and (d.get("protection") is not False or d.get("authorization"))) or d.get("manual_override"):
        fail("Check protection authorization and clear manual overrides before maintenance.")
    job = read_manual_job()
    if job and job["state"] not in ("completed", "expired"):
        fail("Resolve manual requests before maintenance.")
    if d["ups"]:
        if not active("pveups.service"):
            fail("Monitoring must be running.")
        status = json.loads(monitor_command("web-telemetry", timeout=10))
        if (status.get("generation") != d["generation"]
                or not 0 <= time.time() - status["at"] < max(25, d["poll"]*3+10)
                or not all(core().utility_reading(status["readings"].get(u["ip"])) for u in d["ups"])):
            fail("Fresh utility power required from every UPS.")


def request_github_update(d, f):
    apply = f.get("operation") == "install"
    fields = {"operation", "revision"}
    if apply:
        fields.update(("commit", "confirm", "current"))
    if (set(f) != fields or f["operation"] not in ("check", "install")
            or not d.get("revision") or f["revision"] != d["revision"]):
        fail("Refresh Settings and retry.")
    if apply and not check_password(f["current"], auth_record()):
        fail("Enter the current administrator password.")
    old = gh_guard()
    gh_unit()
    if apply:
        gh_admit(d)
    last = gh_receipt()
    if last["state"] in GH_PENDING:
        fail("Update busy. Inspect the service at the console if interrupted.")
    expected = None
    if apply:
        if (last["state"] != "ready" or not 0 <= time.time()-last["at"] < 600
                or last["commit"] != f["commit"] or last["old"] != old or f["confirm"] != "yes"):
            fail("Check GitHub again before installing.")
        expected = last
    # A release lookup is not a configuration change or a maintenance grant.
    # Keep the active monitor's revision and authorization entirely intact.
    if apply:
        d["revision"] = secrets.token_hex(16)
        write_config(d)
    gh_record("queued", armed=apply and d.get("protection") is True, expected=expected, revision=d["revision"], old=old,
              auth=hashlib.sha256(json.dumps(credential_identity(auth_record())).encode()).hexdigest())
    try:
        cmd(["/usr/bin/systemctl", "start", "--no-block", GH_UNIT])
    except Exception:
        gh_record("failed")
        raise
    return ("Update requested. Reconnect after maintenance. Previously enabled protection requires successful safety checks to resume." if apply else
            "Checking GitHub. Refresh Settings in a few seconds for the result.")


def gh_apply(files, release, approval):
    # Only called under the maintenance locks, after closing network access.
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for name in GH_FILES:
            path = root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(files[name])
        # Run candidate self-tests without root or network access.
        root.chmod(0o711)
        (root / "src").chmod(0o711)
        for name in GH_FILES[:2]:
            (root / name).chmod(0o644)
            ui_update_child(ui_update_identity(), ["/usr/bin/python3", "-I", str(root / name), "self-test"], timeout=120)
        approval()
        spec = importlib.util.spec_from_file_location("verified_upgrade", root / GH_FILES[2])
        upgrade = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(upgrade)
        finish = upgrade.upgrade(core().VERSION, release["version"],
                                 github=(release["commit"], approval, draft().get("protection") is True))
        for name in GH_FILES[:2]:
            if ui_update_read(LIB / Path(name).name, 4*1024*1024) != files[name]:
                fail("Installed application differs from the verified release.")
        return finish


def run_github_update():
    c = core()
    c.root()
    if not os.environ.get("INVOCATION_ID"):
        fail("Start only through the provisioned application service.")
    with contextlib.ExitStack() as locks:
        locks.enter_context(ui_update_lock(LIB, directory=True))
        for name in ("/run/pveups-install.lock", "/run/lock/pveups-web-broker.lock", "/run/pveups-web-broker.lock"):
            locks.enter_context(ui_update_lock(name))
        queued = gh_receipt()
        if queued["state"] != "queued":
            fail("No pending application request.")
        try:
            def approval():
                d = draft()
                auth = hashlib.sha256(json.dumps(credential_identity(auth_record())).encode()).hexdigest()
                if (d["revision"] != queued["revision"] or auth != queued["auth"]
                        or gh_guard() != queued["old"] or not 0 <= time.time()-queued["at"] < 300):
                    fail("Update authorization changed or expired.")
                if queued["expected"] is not None:
                    if (d.get("protection") is True) != queued.get("armed", False):
                        fail("Protection authorization changed.")
                    gh_admit(d)

            if not 0 <= time.time()-queued["at"] < 90:
                fail("Expired update request.")
            approval()
            user = gh_unit()
            gh_record("checking")
            try:
                ui_update_open_egress(user)
                addresses = ui_update_addresses(user)
                ui_update_nft("add element inet pveups_guard ui_theme_https { " +
                              ", ".join(sorted(set(addresses.values()))) + " }\n")
                release, files = gh_verify(lambda key, size: gh_download(user, addresses, key, size),
                                           c.VERSION, queued["old"], queued["expected"])
            finally:
                ui_update_cleanup_rules()
            approval()
            if release is None:
                gh_record("current")
            elif queued["expected"] is None:
                gh_record("ready", **release)
            else:
                gh_record("installing")
                finish = gh_apply(files, release, approval)
                gh_record("applied")
                if finish:
                    outcome = finish()
                    print(outcome)
                    try:
                        gh_record("applied", outcome=outcome)
                    except OSError:
                        print("Unable to persist final protection status.")
        except Exception:
            gh_record("failed")
            raise


def github_update_panel(csrf, s):
    data = s.get("github_update", {})
    state = data.get("state")
    if state in (None, "signed"):
        return ""
    out = '<section class="update-card" data-gh-state="' + esc(state) + '"><h3>GitHub application update</h3><p class="muted">Installed: v' + esc(core().VERSION) + ' · Production</p>'
    if state == "unavailable":
        out += '<p>Enable standard GitHub updates once from the trusted VM console with protection off.</p><pre>sudo python3 -I /usr/local/libexec/pveups-web.py provision-github-update</pre>'
    elif state in GH_PENDING:
        out += '<p role="status">Checking approved release or installing. If interrupted, inspect the console.</p>'
    else:
        ready = state == "ready"
        if ready:
            out += '<p class="good">Update available: v' + esc(data["version"]) + '</p>'
        else:
            out += '<p>' + {"current":"Latest Version",
                            "failed":"Update failed. Inspect the service journal before retrying.",
                            "applied":"Installation completed. Review receiver readiness."}.get(state, "Check the approved release on GitHub.") + '</p>'
        out += '<p class="muted">Standard updates trust GitHub and repository maintainers. No independent owner signature.</p>'
        if ready:
            inputs = hidden("revision", s["revision"]) + hidden("operation", "install")
            inputs += hidden("commit", data["commit"]) + hidden("confirm", "yes")
            out += '<p>Installation interrupts monitoring. Enabled protection will pause and resume only after all safety checks pass. Disabled protection stays off.</p>'
            out += form(csrf, "github_update", inputs + field("current", "Administrator password", "", "password"), "Update", "primary")
        if state == "applied" and data.get("outcome"):
            out += '<p role="status">' + esc(data["outcome"]) + '</p>'
        out += form(csrf, "github_update", hidden("revision", s["revision"]) + hidden("operation", "check"), "Check GitHub", "secondary").replace('<form ', '<form data-gh-check ', 1)
    out += '<p class="muted" data-gh-message role="status"></p>'
    return out + '</section>'
# END MODULE github_update.py

BROWSER_UPDATE_SERVICE = "pveups-browser-update.service"


def browser_update_info():
    # A browser cannot provision the trust anchor, installer or systemd unit.
    # The trusted console must install these root-owned files independently.
    paths = (LIB / "pveups-browser-update.py", LIB / "pveups-verify-release.py",
             Path("/etc/systemd/system") / BROWSER_UPDATE_SERVICE)
    try:
        for path in paths:
            st = path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022 or st.st_nlink != 1:
                return dict(state="unavailable")
        data = json.loads(cmd(["/usr/bin/python3", "-I", str(paths[0]), "status"], timeout=20))
        state = data.get("state")
        if state == "applied":
            return dict(state=state, outcome=str(data.get("outcome", ""))[:300])
        if state != "ready":
            return dict(state=state if state in ("queued", "inspect_console") else "unavailable")
        commit, sequence, version = data["commit"], data["sequence"], data["version"]
        if (not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit)
                or type(sequence) is not int or not 0 < sequence < 2**63
                or not isinstance(version, str) or not re.fullmatch(r"[1-9][0-9]{0,3}\.[0-9]{1,4}\.[0-9]{1,4}", version)
                or data.get("candidate") != commit + ":" + str(sequence)):
            return dict(state="unavailable")
        return dict(state="ready", commit=commit, sequence=sequence, version=version, candidate=data["candidate"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError, sp.SubprocessError):
        return dict(state="unavailable")


def request_browser_update(d, f):
    if not d.get("revision") or f.get("revision") != d["revision"] or f.get("confirm") != "yes":
        fail("Confirm the current update from the latest Settings page.")
    if not check_password(f.get("current", ""), auth_record()):
        fail("Current administrator password required for maintenance.")
    if bool(d.get("authorization")) != d.get("protection"):
        fail("Check protection authorization before installing updates.")
    if not firewall_ok():
        fail("Restore the managed firewall before maintenance.")
    candidate = browser_update_info()
    if candidate.get("state") != "ready" or candidate.get("candidate") != f.get("candidate"):
        fail("Signed update unavailable or changed. Restage from trusted console.")
    if d["ups"]:
        if not active("pveups.service"):
            fail("Start monitoring and establish utility power before updating.")
        try:
            telemetry = json.loads(monitor_command("web-telemetry", timeout=10))
            valid = (telemetry.get("generation") == d.get("generation")
                     and 0 <= time.time() - telemetry["at"] < max(25, d["poll"] * 3 + 10)
                     and all(core().utility_reading(telemetry["readings"].get(u["ip"])) for u in d["ups"]))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, sp.SubprocessError):
            valid = False
        if not valid:
            fail("Every configured UPS must have fresh utility-power readings before updating.")
    d["revision"] = secrets.token_hex(16)
    write_config(d)
    cmd(["/usr/bin/python3", "-I", str(LIB / "pveups-browser-update.py"), "authorize",
         candidate["candidate"], d["revision"]], timeout=30)
    cmd(["systemctl", "start", "--no-block", BROWSER_UPDATE_SERVICE])
    return "Verified update requested. Management will reconnect after maintenance. Inspect the console if unavailable. Check protection status after maintenance."


def notification_info(d):
    c = core()
    policy = c.read_notification_policy()
    protected = {n["ip"] for n in d["ups"] + d["nodes"]} | {settings()["bind"]}
    pairs = c.notification_pairs(policy, protected)
    if not pairs:
        return dict(state="disabled", endpoints=0)
    enabled = active("pveups-notify.socket")
    result = dict(state="ready" if enabled else "unavailable", endpoints=len(pairs))
    # The sender owns queue state. Root reads only a fixed regular file and
    # returns closed numeric counters, never arbitrary content or secrets.
    try:
        root = Path("/var/lib/pveups-notify")
        uid = pwd.getpwnam("pveups-notify").pw_uid
        parent = root.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != uid or parent.st_mode & 0o077:
            return result
        fd = os.open(root / "notifications.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1 or st.st_mode & 0o077:
                return result
            raw = stream.read(2*1024*1024 + 1)
        if len(raw) <= 2*1024*1024:
            result["queue"] = summarize_notification_queue(json.loads(raw))
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        pass
    return result


def request_notification_test(d, f, socket_factory=socket.socket):
    if not d.get("revision") or f.get("revision") != d["revision"] or f.get("confirm") != "yes":
        fail("Confirm the notification test from the latest Settings page.")
    if not check_password(f.get("current", ""), auth_record()):
        fail("Current administrator password required for a notification test.")
    if not firewall_ok() or notification_info(d)["state"] != "ready":
        fail("Notification service or its managed firewall policy is unavailable.")
    c = core()
    event = c.make_event("test_notification", "UPS Control", secrets.token_hex(16), time.time())
    # Rate-limit explicit test requests independently of automatic shutdowns.
    # The broker already serializes this action. Use a root-owned config-side
    # marker, not a monitor-owned file. A failed send consumes the cooldown.
    marker = WCFG / ".notification-test.json"
    try:
        with os.fdopen(os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077 or st.st_nlink != 1:
                fail("Unsafe notification test marker.")
            prior = json.loads(stream.read(4096))["at"]
            if type(prior) not in (int, float) or not 0 <= prior < 2**53:
                fail("Invalid notification test marker.")
            if time.time() - prior < 60:
                fail("Wait at least 60 seconds between notification tests.")
    except FileNotFoundError:
        pass
    except (OSError, KeyError, TypeError, json.JSONDecodeError):
        fail("Notification test marker unavailable; inspect from console.")
    c.put(marker, json.dumps({"at": time.time()}) + "\n", 0o600)
    try:
        with socket_factory(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK) as sock:
            sock.sendto(json.dumps(event, separators=(",", ":")).encode(), c.NOTIFICATION_SOCKET)
    except OSError:
        fail("Notification test could not reach the local sender.")
    return "Test submitted to local notification ingress. Delivery is not confirmed; refresh Settings and check the destination."


# BEGIN MODULE history_view.py
"""Closed history response validation and CSV formatting."""
import csv
import io

HISTORY_WINDOWS = (1, 6, 24, 168, 336, 720, 2160)


def checked_history(data, address):
    if not isinstance(data, dict) or data.get("address") != address:
        raise ValueError("Invalid history response.")
    start, end, width = (data.get(k) for k in ("start","end","bucket_seconds"))
    if (any(type(v) is not int for v in (start,end,width)) or not 0 <= start <= end < 2**53
            or not 1 <= width <= 10800 or end-start > 90*86400):
        raise ValueError("Invalid history range.")
    rows = data.get("rows")
    if not isinstance(rows, list) or len(rows) > 721:
        raise ValueError("Invalid history rows.")
    prior = -1
    clean = []
    for row in rows:
        if not isinstance(row,list) or len(row) != 6:
            raise ValueError("Invalid history row.")
        at, source, *values = row
        if (type(at) is not int or not start <= at <= end or at <= prior
                or source not in ("utility","battery","other","unknown")
                or any(v is not None and (type(v) is not int or not 0 <= v <= limit)
                       for v,limit in zip(values,(100,10080,200,1000)))
                or source == "unknown" and any(v is not None for v in values)):
            raise ValueError("Invalid history value.")
        clean.append(row)
        prior = at
    result=dict(address=address,start=start,end=end,bucket_seconds=width,rows=clean)
    diag=data.get("diagnostics")
    if diag is not None:
        fields={"total_rows","max_rows","oldest","newest","address_oldest","address_newest",
                "estimated_days","configured_days","dropped_session"}
        if (not isinstance(diag,dict) or set(diag)!=fields
                or type(diag["total_rows"]) is not int or not 0<=diag["total_rows"]<=6000000
                or diag["max_rows"]!=6000000
                or any(v is not None and (type(v) is not int or not 0<=v<2**53)
                       for v in (diag["oldest"],diag["newest"],diag["address_oldest"],diag["address_newest"],diag["dropped_session"]))
                or diag["configured_days"] is not None and (type(diag["configured_days"]) is not int or not 1<=diag["configured_days"]<=90)
                or diag["estimated_days"] is not None and (type(diag["estimated_days"]) not in (int,float) or not 0<=diag["estimated_days"]<=250000)):
            raise ValueError("Invalid history diagnostics.")
        result["diagnostics"]=diag
    if "output_voltage" in data:
        voltage = data["output_voltage"]
        if not isinstance(voltage,list) or len(voltage)!=len(clean):
            raise ValueError("Invalid output voltage history.")
        for row,point in zip(clean,voltage):
            if (not isinstance(point,list) or len(point)!=2 or type(point[0]) is not int
                    or point[0]!=row[0] or point[1] is not None and
                    (type(point[1]) is not int or not 0<=point[1]<=1000 or row[1]=="unknown")):
                raise ValueError("Invalid output voltage sample.")
        result["output_voltage"]=voltage
    if "power" in data:
        result["power"] = checked_power_history(data["power"],start,end)
    return result


def checked_power_history(power,start,end):
    if (not isinstance(power,dict) or set(power)!={"schema","covered_seconds","output_kwh","points"}
            or type(power["schema"]) is not int or power["schema"]!=1
            or not 0<end-start<=14*86400 or type(power["covered_seconds"]) is not int
            or not 0<=power["covered_seconds"]<=end-start
            or not isinstance(power["points"],list) or not 1<=len(power["points"])<=720):
        raise ValueError("Invalid electrical history.")
    def number(v, maximum):
        return type(v) in (int,float) and 0<=v<=maximum
    prior, covered, energy = start, 0, 0.0
    for row in power["points"]:
        if not isinstance(row,list) or len(row)!=10:
            raise ValueError("Invalid electrical history bucket.")
        lo,hi,seconds,average,kwh,minimum,maximum,valid,missing,continuous=row
        if (type(lo) is not int or type(hi) is not int or lo!=prior or not lo<hi<=end
                or type(seconds) is not int or not 0<=seconds<=hi-lo
                or type(continuous) is not bool or continuous!=(seconds==hi-lo)
                or any(type(n) is not int or not 0<=n<=241936 for n in (valid,missing))
                or (valid==0)!=(minimum is None and maximum is None)
                or valid and (type(minimum) is not int or type(maximum) is not int
                              or not 0<=minimum<=maximum<=10000000)
                or (seconds==0 and (average is not None or kwh is not None))
                or seconds and (not number(average,10000000) or not number(kwh,10000000*(hi-lo)/3600000)
                                or abs(kwh-average*seconds/3600000)>1e-6)):
            raise ValueError("Invalid electrical history value.")
        prior=hi
        covered+=seconds
        energy+=kwh or 0
    total=power["output_kwh"]
    if (prior!=end or covered!=power["covered_seconds"]
            or covered==0 and total is not None
            or covered and (not number(total,10000000*(end-start)/3600000) or abs(total-energy)>1e-5)):
        raise ValueError("Invalid electrical history totals.")
    return power


def history_power_csv(data):
    out=io.StringIO()
    writer=csv.writer(out)
    writer.writerow(("start_utc_epoch","end_utc_epoch","covered_seconds","average_output_watts",
                     "estimated_output_kwh","minimum_measured_watts","peak_measured_watts",
                     "valid_samples","missing_samples","continuous"))
    writer.writerows(data["power"]["points"])
    return out.getvalue()


def history_power_panel(data,query):
    power=data.get("power")
    if power is None:
        return '<section><h2>Output energy</h2><p class="muted">No measured wattage history in this window. Electrical summaries support ranges up to 14 days. Older readings without watts are not estimated.</p></section>'
    points=power["points"]
    span=data["end"]-data["start"]
    peak=max((r[6] for r in points if r[6] is not None),default=None)
    maximum=max(1,peak or 0,max((r[3] or 0 for r in points),default=0))
    total=power["output_kwh"]
    out='<section><h2>Measured output power and estimated energy</h2><div class="history-current"><strong>'+esc("—" if total is None else f"{total:.3f} kWh")+'</strong><small>UPS output only · '+esc(f"{100*power['covered_seconds']/span:.1f}% time coverage")+' · Peak measured: '+esc("—" if peak is None else str(peak)+" W")+'</small></div>'
    out+='<p class="muted">Energy integrates only adjacent valid measured samples from the same monitoring session, with gaps at most 180 seconds. No extrapolation or utility-bill estimate. Bars show covered-time average; faded bars indicate partial coverage; dots show observed peak watts.</p><a href="/pveups-history?'+esc(query)+'&amp;format=power">Export electrical CSV</a>'
    out+='<svg class="history-plot" viewBox="0 0 720 183" width="100%" role="img" aria-label="Measured output watts"><defs><clipPath id="history-clip-power"><rect x="56" y="12" width="648" height="148"/></clipPath></defs>'
    for ratio in (0,.25,.5,.75,1):
        yy=160-148*ratio
        out+=f'<path d="M56 {yy:.2f} H704" stroke="currentColor" opacity=".16"/><text x="49" y="{yy+4:.2f}" text-anchor="end" font-size="10" fill="currentColor">{ratio*maximum:g}</text>'
    out+='<g clip-path="url(#history-clip-power)"><g data-history-plot="">'
    for lo,hi,seconds,average,kwh,low,high,valid,missing,continuous in points:
        x=56+648*(lo-data["start"])/span
        width=648*(hi-lo)/span
        if average is not None:
            height=148*average/maximum
            out+=f'<rect x="{x:.2f}" y="{160-height:.2f}" width="{width:.2f}" height="{height:.2f}" fill="#36c5ad" opacity="{1 if continuous else .42}"/>'
        if high is not None:
            out+=f'<ellipse cx="{x+width/2:.2f}" cy="{160-148*high/maximum:.2f}" rx="2.5" ry="2.5" fill="currentColor"/>'
    return out+'</g></g><text data-history-edge="start" x="56" y="177" font-size="10" fill="currentColor">Start</text><text data-history-edge="end" x="704" y="177" text-anchor="end" font-size="10" fill="currentColor">End</text></svg></section>'


def history_csv(data):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(("timestamp_utc_epoch","source","charge_percent","runtime_minutes","load_percent","input_voltage"))
    writer.writerows(data["rows"])
    return out.getvalue()


def history_segments(data, metric):
    """Plot only observed readings; break at missing values and sampling gaps."""
    if metric not in (2,3,4,5):
        raise ValueError("Invalid history metric.")
    gap = max(120, 2*data["bucket_seconds"])
    segments, current = [], []
    for row in data["rows"]:
        at, value = row[0], row[metric]
        if row[1] == "unknown" or value is None or (current and at-current[-1][0] > gap):
            if current:
                segments.append(current)
                current = []
        if row[1] != "unknown" and value is not None:
            current.append((at,value))
    if current:
        segments.append(current)
    return segments


def history_svg(data, metric, maximum, label):
    """Numeric SVG only; caller provides a fixed trusted label and axis maximum."""
    start, end = data["start"], data["end"]
    def x(at):
        return 56 + 648*(at-start)/max(1,end-start)
    def y(value):
        return 12 + 148*(1-value/maximum)
    clip = "history-clip-" + str(metric)
    out = '<svg class="history-plot" viewBox="0 0 720 183" width="100%" role="img" aria-label="' + esc(label) + '">'
    out += '<defs><clipPath id="' + clip + '"><rect x="56" y="12" width="648" height="148"/></clipPath></defs>'
    for ratio in (0, .25, .5, .75, 1):
        yy = y(ratio*maximum)
        out += f'<path d="M56 {yy:.2f} H704" stroke="currentColor" opacity=".16"/><text x="49" y="{yy+4:.2f}" text-anchor="end" font-size="10" fill="currentColor">{ratio*maximum:g}</text>'
    out += '<g clip-path="url(#' + clip + ')"><g data-history-plot="">'
    for row in data["rows"]:
        if row[1] in ("battery","unknown"):
            color = "#d97706" if row[1]=="battery" else "#94a3b8"
            out += f'<path d="M{x(row[0]):.2f} 12 V160" stroke="{color}" opacity=".22" vector-effect="non-scaling-stroke"/>'
    for segment in history_segments(data,metric):
        if len(segment)==1:
            at,val=segment[0]
            out += f'<ellipse cx="{x(at):.2f}" cy="{y(val):.2f}" rx="2.5" ry="2.5" fill="#36c5ad"/>'
        else:
            points = " ".join(f"{x(at):.2f},{y(val):.2f}" for at,val in segment)
            out += '<polyline points="'+points+'" fill="none" stroke="#36c5ad" stroke-width="2" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>'
    out += '</g></g><text data-history-edge="start" x="56" y="177" font-size="10" fill="currentColor">Start</text><text data-history-edge="end" x="704" y="177" text-anchor="end" font-size="10" fill="currentColor">End</text></svg>'
    return out


def checked_history_events(data,address):
    if not isinstance(data,dict) or set(data)!={"address","start","end","events","truncated"} or data["address"]!=address:
        raise ValueError("Invalid history events.")
    start,end=data["start"],data["end"]
    rows=data["events"]
    if (type(start) is not int or type(end) is not int or not 0<=start<=end<2**53
            or end-start>90*86400 or type(data["truncated"]) is not bool
            or not isinstance(rows,list) or len(rows)>512):
        raise ValueError("Invalid history event range.")
    states=("utility","battery","other","unknown")
    prior=-1
    for row in rows:
        if not isinstance(row,list) or len(row)!=6:
            raise ValueError("Invalid history event.")
        at,source,charge,runtime,previous,previous_source=row
        if (type(at) is not int or not start<=at<=end or at<=prior or source not in states
                or any(v is not None and (type(v) is not int or not 0<=v<=maximum)
                       for v,maximum in ((charge,100),(runtime,10080)))
                or source=="unknown" and (charge is not None or runtime is not None)
                or (previous is None)!=(previous_source is None)
                or previous is not None and (type(previous) is not int or not start<=previous<at or previous_source not in states)):
            raise ValueError("Invalid history event value.")
        prior=at
    return data


def history_event_label(row):
    at,source,charge,runtime,previous,previous_source=row
    if previous is None:
        return "First retained observation in range"
    if at-previous>120:
        return "Observation after data gap (power state during gap unknown)"
    if source=="unknown":
        return "Reading unavailable"
    if previous_source=="unknown":
        return "Reading available again (intervening power state unknown)"
    if source=="battery":
        return "Observed battery power"
    if source=="utility":
        return "Observed utility power"
    return "Observed other UPS output source"
# END MODULE history_view.py


# BEGIN MODULE manual_jobs.py
"""Optional fixed-service manual shutdown queue."""
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
MANUAL_WORKER_SERVICE = "pveups-manual-worker.service"
MANUAL_WORKER_UNIT = """[Unit]
Description=UPS Control authorized manual shutdown worker
After=pveups-firewall.service
[Service]
Type=oneshot
User=root
Group=root
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups-web.py manual-worker
UMask=0077
TimeoutStartSec=480
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
LockPersonality=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
"""
MANUAL_JOB_TTL = 120


def manual_worker_path():
    return Path("/etc/systemd/system") / MANUAL_WORKER_SERVICE


def manual_worker_available():
    try:
        with os.fdopen(os.open(manual_worker_path(),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
            st=os.fstat(stream.fileno())
            return (stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022
                    and st.st_nlink==1 and stream.read(8192)==MANUAL_WORKER_UNIT.encode())
    except OSError:
        return False


def validate_manual_fields(d,f):
    if not isinstance(f,dict) or not {"ip","revision","review","confirm"} <= set(f) <= {"ip","revision","review","confirm","override"}:
        fail("Invalid manual shutdown request.")
    if f.get("review")!="yes" or f.get("confirm")!="yes" or not d.get("revision") or f.get("revision")!=d["revision"]:
        fail("Complete both confirmations on the current configuration.")
    if f.get("override","") not in ("","yes"):
        fail("Invalid readiness override.")
    target=f["ip"]
    if not isinstance(target,str) or len(target)>64:
        fail("Invalid shutdown target.")
    if target.startswith(("cluster:","cluster-native:")):
        native=target.startswith("cluster-native:")
        name=target[15:] if native else target[8:]
        members=[n for n in d["nodes"] if n.get("cluster")==name]
        if f.get("override") or name not in d.get("clusters",{}) or not members:
            fail("Invalid cluster shutdown target.")
        verified=[n for n in members if n.get("receiver")=="live" and n.get("hostkey")]
        if not verified or not native and len(verified)!=len(members):
            fail("Verify cluster receivers before requesting shutdown.")
    else:
        n=find(d["nodes"],addr(target))
        if not n.get("hostkey") or n.get("receiver")!="live":
            fail("Verify and pin the receiver before requesting asynchronous shutdown.")
        if f.get("override")=="yes" and (n.get("receiver_protocol",1)==2 or (override_offer(d) or {}).get("ip")!=target):
            fail("Readiness override expired or unavailable.")
    return dict(f)


def manual_job_path():
    return WCFG / ".manual-job.json"


def read_manual_job():
    try:
        with os.fdopen(os.open(manual_job_path(),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
            st=os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077 or st.st_nlink!=1:
                fail("Unsafe manual shutdown job; inspect from console.")
            raw=stream.read(8193)
    except FileNotFoundError:
        return None
    if len(raw)>8192:
        fail("Invalid manual shutdown job.")
    data=json.loads(raw)
    if (not isinstance(data,dict) or set(data)!={"schema","id","state","at","fields","finished"}
            or data["schema"]!=1 or not isinstance(data["id"],str) or not re.fullmatch(r"[0-9a-f]{32}",data["id"])
            or data["state"] not in ("queued","running","completed","uncertain","expired")
            or type(data["at"]) not in (int,float) or not 0<=data["at"]<2**53
            or not isinstance(data["fields"],dict) or set(data["fields"])-{"ip","revision","review","confirm","override"}
            or not all(isinstance(v,str) and len(v)<=128 for v in data["fields"].values())
            or data["finished"] is not None and (type(data["finished"]) not in (int,float) or not data["at"]<=data["finished"]<2**53)):
        fail("Invalid manual shutdown job; inspect from console.")
    return data


def persist_manual_job(data):
    core().put(manual_job_path(),json.dumps(data,sort_keys=True)+"\n",0o600)


def manual_job_status():
    try:
        job=read_manual_job()
        if not job:
            return dict(state="idle")
        state=job["state"]
        if state=="queued" and not 0<=time.time()-job["at"]<=MANUAL_JOB_TTL:
            state="expired"
        return dict(id=job["id"],state=state,target=job["fields"].get("ip",""),at=job["at"])
    except (OSError,ValueError,TypeError,KeyError):
        return dict(state="inspect_console")


def queue_manual_job(d,f):
    if not firewall_ok():
        fail("Restore the managed firewall first.")
    fields=validate_manual_fields(d,f)
    prior=read_manual_job()
    if prior and prior["state"] in ("running","uncertain"):
        fail("Previous manual operation needs console inspection; do not replay.")
    if prior and prior["state"]=="queued" and 0<=time.time()-prior["at"]<=MANUAL_JOB_TTL:
        fail("A manual shutdown is already queued.")
    job=dict(schema=1,id=secrets.token_hex(16),state="queued",at=time.time(),fields=fields,finished=None)
    persist_manual_job(job)
    try:
        cmd(["systemctl","start","--no-block",MANUAL_WORKER_SERVICE])
    except (OSError,sp.SubprocessError):
        return "Manual shutdown authorization recorded; worker start unconfirmed. Inspect progress, do not resubmit."
    return "Manual shutdown queued: "+job["id"]+". Monitor Dashboard progress; closing this browser does not cancel it."


def consume_manual_job(clock=time.time):
    job=read_manual_job()
    if not job or job["state"]!="queued":
        return
    try:
        if not 0<=clock()-job["at"]<=MANUAL_JOB_TTL or setup_required(auth_record()) or not firewall_ok():
            fail("Manual authorization unavailable.")
        d=draft()
        fields=validate_manual_fields(d,job["fields"])
    except (OSError,ValueError,KeyError,TypeError,RuntimeError):
        job.update(state="expired",finished=max(job["at"],clock()))
        persist_manual_job(job)
        return
    job["state"]="running"
    persist_manual_job(job)
    try:
        manual_shutdown(d,fields)
    except BaseException:
        job.update(state="uncertain",finished=max(job["at"],clock()))
        persist_manual_job(job)
        raise
    # Completed means the worker returned, not successful physical poweroff.
    job.update(state="completed",finished=max(job["at"],clock()))
    persist_manual_job(job)


def run_manual_worker():
    c=core()
    c.root()
    c.vm_only()
    if not manual_worker_available() or not os.environ.get("INVOCATION_ID"):
        fail("Start only through the trusted fixed systemd unit.")
    with open("/run/pveups-web-broker.lock","a+") as lock:
        end=time.monotonic()+15
        while True:
            try:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic()>=end:
                    fail("Manual worker could not acquire management lock.")
                time.sleep(.1)
        if c.receiver_maintenance_active() is True:
            fail("Receiver maintenance active; manual worker blocked.")
        c.finish_removal()
        job=read_manual_job()
        if not job or job["state"]!="queued":
            return
        lock.seek(0)
        lock.truncate(0)
        lock.write(job["fields"].get("ip",""))
        lock.flush()
        try:
            consume_manual_job()
        finally:
            lock.seek(0)
            lock.truncate(0)
# END MODULE manual_jobs.py


def perform(action, f, *, before_arm=None):
    # Only this closed dispatch is callable by the separate web account.
    if action != "password" and setup_required(auth_record()):
        fail("Change the initial password before using management functions.")
    c = core()
    d = draft()
    if c.receiver_maintenance_active() is True and action not in ("status", "telemetry", "history", "history_events", "incident_detail"):
        fail("Receiver maintenance active; configuration and power actions blocked.")
    if (d.get("protection") or d.get("authorization")) and (
            action in {"remove_ups", "save_assignments", "save_cluster", "remove_cluster",
                       "save_node", "pin", "remove_node", "policy"}
            or action == "save_ups" and f.get("probe") != "yes"):
        fail("Disable automatic protection with the administrator password before editing inventory or policy.")
    if action == "recover_receivers":
        if f:
            fail("Unexpected recovery parameters.")
        return persist_recovered(d)
    if action == "github_update_status":
        if f:
            fail("Unexpected update status fields.")
        return dict(github_update=gh_status(), revision=d["revision"], protection=d.get("protection") is True)
    if action == "status":
        out = sanitized(d)
        out["receiver_maintenance"] = c.receiver_maintenance_active() is True
        out["github_update"] = gh_status()
        out["browser_update"] = browser_update_info()
        out["ui_theme_update"] = ui_update_status()
        try:
            revision = ui_update_read(c.CFG / ".revision", 128).decode().strip()
            out["application_revision"] = revision if re.fullmatch(r"[0-9a-f]{40}", revision) else ""
        except (OSError, ValueError):
            out["application_revision"] = ""
        out["notifications"] = notification_info(d)
        out["manual_job"] = manual_job_status() if manual_worker_available() else {"state":"disabled"}
        st = settings()
        out.update(
            monitor=active("pveups.service"),
            firewall=firewall_ok(),
            settings={k: st[k] for k in ("bind", "clients", "interface", "ssh_enabled", "ssh_clients") if k in st},
        )
        try:
            out["incident"] = monitor_command("incident-status-internal", timeout=10)
        except (sp.SubprocessError, OSError, DiagnosticError):
            out["incident"] = "Unavailable"
        try:
            out["telemetry"] = json.loads(monitor_command("web-telemetry", timeout=10))
        except (sp.SubprocessError, OSError, ValueError):
            out["telemetry"] = {}
        return out
    if action == "incident_summary":
        if f:
            fail("Unexpected incident summary fields.")
        raw = monitor_command("incident-status-internal", timeout=10)
        return {"incident":raw,"nodes":[{"ip":n["ip"],"name":n["name"]} for n in d["nodes"]]}
    if action == "incident_detail":
        if set(f) != {"id"} or not isinstance(f["id"], str) or not re.fullmatch(r"[0-9a-f]{32}", f["id"]):
            fail("Invalid incident identifier.")
        result = monitor_command("web-incident-detail", f["id"], timeout=5)
        if len(result.encode("utf-8")) > 65536:
            fail("Incident detail exceeds display limit.")
        data = json.loads(result)
        if not isinstance(data, dict) or data.get("incident_id") != f["id"]:
            fail("Invalid incident detail.")
        return data
    if action in ("history","history_events"):
        extra = []
        if action == "history" and "end" in f:
            anchor = f["end"]
            if not re.fullmatch(r"[0-9]{1,12}", anchor) or not 0 <= time.time()-int(anchor) <= 300:
                fail("Expired history window. Refresh comparison.")
            extra.append(anchor)
        if set(f) != ({"ip", "hours", "end"} if extra else {"ip", "hours"}) or not d.get("history_days", 0):
            fail("History is disabled or request is invalid.")
        address = addr(f["ip"])
        if address not in {u["ip"] for u in d["ups"]} or int(f["hours"]) not in HISTORY_WINDOWS:
            fail("Select a configured UPS and supported history window.")
        command = "web-history-events" if action == "history_events" else "web-history"
        check = checked_history_events if action == "history_events" else checked_history
        return check(json.loads(monitor_command(command, address, str(int(f["hours"])), *extra, timeout=5)), address)
    if action == "github_update":
        return request_github_update(d, f)
    if action == "browser_update":
        return request_browser_update(d, f)
    if action == "ui_theme_update":
        return request_ui_update(d, f)
    if action == "notification_test":
        return request_notification_test(d, f)
    if action in ("save_management", "save_ssh"):
        return fresh_save_network(action, d, f)
    if action == "manual_shutdown":
        try:
            if manual_worker_available():
                return queue_manual_job(d, f)
            if manual_worker_path().exists() or manual_worker_path().is_symlink():
                fail("Manual worker unit is unsafe; inspect from console.")
            prior = read_manual_job()
            if prior and prior["state"] in ("queued","running","uncertain"):
                fail("Existing manual worker authorization requires console inspection.")
            return manual_shutdown(d, f)
        except (OSError, sp.SubprocessError):
            fail("Delivery unconfirmed. Check the physical console and history before another request.")
    if action == "enable_protection":
        if d.get("protection") or d.get("authorization"):
            fail("Protection already authorized. Refresh status.")
        authorize_protection_enable(d, f)
        validate_draft(d)
        # A stored unverified receiver may have recovered since upgrade.
        # Only fresh restricted SSH verification below can admit it, never
        # an advisory health report or a browser-supplied status.
        issues = missing(dict(sanitized(d), firewall=True), defer_receiver=True)
        if issues:
            fail(" ".join(issues)[:330])
        targets = c.protection_targets(d)
        if not c.incident_capacity_available(d["nodes"]):
            fail("Incident storage headroom is insufficient or unknown. Preserve evidence and free space before enabling protection.")
        statuses = json.loads(monitor_command("verify-all", timeout=45))
        if not targets or statuses != ["live"] * len(targets):
            fail("Receiver verification failed. Refresh nodes in Proxmox management.")
        if any(c.cluster_mode(d, n.get("cluster", "")) == "coordinated" for n in targets):
            checks = json.loads(monitor_command("verify-clusters", timeout=45))
            if not checks or not all(checks.values()):
                fail("Coordinated cluster preflight failed. Verify full membership, quorum, receiver upgrade, no HA and controller placement.")
        # Fresh SNMP success is mandatory before automatic protection is authorized.
        monitor_command("web-test-all-ups", timeout=45)
        if draft() != d:
            fail("Configuration changed during protection verification. Refresh and review.")
        if before_arm is not None:
            before_arm()
            if draft() != d:
                fail("Configuration changed during final safety checks.")
        verified = {n["ip"] for n in (d["nodes"] if before_arm is not None else targets)}
        for n in d["nodes"]:
            if n["ip"] in verified:
                n["receiver"] = "live"
        d.update(protection=True, authorization=secrets.token_hex(16))
        save_config(d, arming=True)
        try:
            if not active("pveups.service"):
                fail("Monitor startup failed. Check the service journal.")
        except Exception:
            disarm(d)
            d["revision"] = secrets.token_hex(16)
            write_config(d)
            reconcile(d)
            raise
        return "Automatic graceful shutdown enabled."
    if action == "disable_protection":
        if not d.get("revision") or f.get("revision") != d["revision"]:
            fail("Configuration changed. Refresh before disabling protection.")
        if not check_password(f.get("current", ""), auth_record()):
            fail("Current administrator password required to disable protection.")
        save_config(d)
        return "Automatic protection disabled. Monitoring preference preserved."
    if action == "topology_simulation":
        required = {prefix+str(i) for i in range(3) for prefix in ("duration","charge","runtime")}
        required.update("feed"+str(i)+"_"+u["ip"] for i in range(3) for u in d["ups"])
        optional = {"fault"+str(i) for i in range(3)}
        if not required.issubset(f) or set(f) - required - optional:
            fail("Simulation fields do not match the current UPS inventory.")
        phases = []
        for index in range(3):
            k = str(index)
            phases.append(dict(duration=c.number(f["duration"+k],5,3600), charge=c.number(f["charge"+k],0,100),
                runtime=c.number(f["runtime"+k],0,10080), feeds={u["ip"]:f["feed"+k+"_"+u["ip"]] for u in d["ups"]},
                outcomes={n["ip"]:f.get("fault"+k,"accepted") for n in d["nodes"]}))
        return testing_save([c.simulate_topology(d, phases)])
    if action == "testing_run":
        return testing_action(c, d, f)
    if action == "testing_history":
        return (
            "\n\n".join(
                x["at"]
                + "\n"
                + "\n".join(
                    y["scenario"] + " — " + y["status"] + "\n" + "\n".join(y["events"])
                    for y in x["tests"]
                )
                for x in testing_history()
            )[-18000:]
            or "No test history yet."
        )
    if action == "telemetry":
        return local_telemetry(d)
    if action == "test_ups_all":
        try:
            result = local_all_ups(d)
        except DiagnosticError as exc:
            return testing_save([dict(scenario="UPS connections", status="FAILED", events=[str(exc)])])
        return testing_save([dict(scenario="UPS connections", status="PASS", events=[result])])
    if action in ("start_ups", "stop"):
        if d.get("protection"):
            if action == "start_ups" and d.get("monitor_enabled"):
                return "Monitoring already enabled. Automatic protection retained."
            fail("Disable automatic protection with the administrator password before changing monitoring.")
        d["monitor_enabled"] = action == "start_ups"
        save_config(d)
        return (
            "Monitoring enabled. Protection remains off."
            if d["monitor_enabled"]
            else "Monitoring and protection disabled."
        )
    if action == "save_ups":
        u = ups_from_form(d, f)
        if f.get("probe") == "yes":
            return local_probe(d, u)
        d["ups"] = replace(d["ups"], u)
        save_config(d)
        return "UPS saved. Monitoring preference preserved. Automatic protection is off."
    if action == "remove_ups":
        a = addr(f["ip"])
        find(d["ups"], a)
        if f.get("confirm") != "yes":
            fail("Confirm removal.")
        attached = [n["name"] for n in d["nodes"] if a in n.get("ups_ips", [])]
        if attached:
            fail("Reassign this UPS before removing it. Attached nodes: " + ", ".join(attached)[:230])
        d["ups"] = [u for u in d["ups"] if u["ip"] != a]
        save_config(d)
        return "UPS removed. Automatic protection is off. Review and enable it again."
    if action == "verify_cluster":
        name = f.get("name", "")
        if name not in d.get("clusters", {}) or c.cluster_mode(d, name) != "coordinated":
            fail("Select a coordinated cluster.")
        return monitor_command("verify-cluster", name, timeout=45)
    if action == "save_assignments":
        return save_node_assignments(d, f)
    if action == "save_cluster":
        name = f.get("name", "").strip()
        groups = d.setdefault("clusters", {})
        if f.get("create") == "yes":
            if not c.valid_cluster_name(name):
                fail("Enter a valid cluster ID/name.")
            if name in groups:
                fail("That cluster ID/name already exists. Edit the existing group.")
        elif name not in groups:
            fail("Create a cluster first.")
        groups[name] = dict(mode=f.get("mode", ""),
            deadline=c.number(f.get("deadline", 180), c.COORDINATED_MIN_DEADLINE if f.get("mode") == "coordinated" else 30, 240), reserve=c.number(f.get("reserve", 60), 30, 300),
            fallback=f.get("fallback", "hold"), outside=f.get("outside") == "yes",
            stage=c.number(f.get("stage", c.cluster_settings(d, name).get("stage", 1)), 1, 8))
        save_config(d)
        return "Cluster saved. Automatic protection is off."
    if action == "remove_cluster":
        name = f.get("name", "")
        if f.get("confirm") != "yes" or name not in d.get("clusters", {}):
            fail("Confirm removal of an existing cluster.")
        if any(n.get("cluster") == name for n in d["nodes"]):
            fail("Move members to standalone or another cluster before removing.")
        del d["clusters"][name]
        save_config(d)
        return "Empty cluster removed."
    if action == "save_node":
        a = addr(f["ip"])
        old = next((n for n in d["nodes"] if n["ip"] == a), {})
        n = {
            "ip": a,
            "name": label(f["name"]),
            "local": f.get("local") == "yes",
            "hostkey": old.get("hostkey", ""),
            "enrollment_id": old.get("enrollment_id", secrets.token_hex(16)),
        }
        n["cluster"] = ensure_cluster(d, f.get("cluster", old.get("cluster", "")))
        n["late_guests"] = f.get("late_guests") == "yes" if "policy_mode" in f else old.get("late_guests", False)
        n["policy_mode"] = f.get("policy_mode", old.get("policy_mode", "global"))
        n["ups_policy"] = f.get("ups_policy", old.get("ups_policy", "any"))
        n["stage"] = c.number(f.get("stage", old.get("stage", 1)), 1, 8)
        if "ups_assignment" in f:
            scope = "all" if f.get("all_ups") == "yes" else f["ups_assignment"]
            available = {u["ip"] for u in d["ups"]}
            selected = [addr(k.removeprefix("assigned_ups_")) for k, v in f.items()
                        if k.startswith("assigned_ups_") and v == "yes"]
            if scope not in ("all", "selected") or not set(selected) <= available:
                fail("Invalid UPS assignment. Refresh the node configuration.")
            if scope == "selected" and not selected:
                fail("Select at least one UPS, or explicitly choose All UPS devices.")
            n["ups_ips"] = sorted(selected) if scope == "selected" else []
        else:
            n["ups_ips"] = [addr(a.strip()) for a in f["ups_ips"].split(",") if a.strip()] if "ups_ips" in f else old.get("ups_ips", [])
        if n["policy_mode"] == "custom":
            n["charge"] = c.number(f.get("charge", old.get("charge", d["charge"])), 1, 100)
            n["runtime"] = c.number(f.get("runtime", old.get("runtime", d["runtime"])), 1, 120)
        d["nodes"] = replace(d["nodes"], n)
        if old.get("receiver_protocol") is not None:
            n["receiver_protocol"] = old["receiver_protocol"]
        if old.get("receiver"):
            n["receiver"] = old["receiver"]
        save_config(d)
        if not old:
            # Older versions could leave an orphaned pair after removing a record.
            path = c.keypath(a)
            if path.parent.is_symlink():
                fail("Unsafe key directory.")
            path.unlink(missing_ok=True)
            path.with_name(a + ".pub").unlink(missing_ok=True)
        if not old or not n.get("hostkey"):
            try:
                return {"script": enroll(n), "ip": a}
            except (RuntimeError, ValueError, OSError, sp.SubprocessError):
                return {"enrollment_error": True, "ip": a}
        return "Node saved. Existing enrollment retained. Automatic protection is off; review and enable it again."
    if action == "enroll":
        n = find(d["nodes"], addr(f["ip"]))
        if (d.get("protection") or d.get("authorization")) and not c.keypath(n["ip"]).exists():
            fail("Disable automatic protection with the administrator password before generating a key.")
        payload = enroll(n)
        return {"script": payload, "ip": n["ip"]}
    if action == "pin":
        n = find(d["nodes"], addr(f["ip"]))
        k = c.keyline(f["hostkey"])
        if not n.get("hostkey") or n["hostkey"] != k:
            fingerprint = "SHA256:" + base64.b64encode(
                hashlib.sha256(base64.b64decode(k.split()[1])).digest()
            ).decode().rstrip("=")
            if f.get("confirm") != "yes" or f.get("fingerprint", "").strip() != fingerprint:
                fail("Verify the exact SHA256 fingerprint on the trusted Proxmox console.")
        if not c.keypath(n["ip"]).is_file():
            fail("Generate enrollment first.")
        n["hostkey"] = k
        n.pop("receiver", None)
        save_config(d)
        report = verify_receiver(d, n)
        testing_save(
            [dict(scenario="Verify " + n["ip"], status=n.get("receiver", "unverified"), events=[report])]
        )
        return report
    if action == "remove_node":
        a = addr(f["ip"])
        find(d["nodes"], a)
        if f.get("confirm") != "yes":
            fail("Confirm removal from this controller.")
        if f.get("enrollment_id", "") != find(d["nodes"], a).get("enrollment_id", ""):
            fail("Inventory changed. Review the node again.")
        c.put(c.CFG / ".removal", a, 0o600)
        try:
            busy = c.finish_removal()
        except (OSError, RuntimeError, sp.SubprocessError):
            fail(
                "Removal pending. Dispatch blocked. Check the firewall and controller storage, then refresh to resume. Verify any previous shutdown independently."
            )
        return "Node removed. Automatic protection disabled. Run cleanup locally on Proxmox. " + (
            "A shutdown was already in flight. Verify power state independently." if busy else ""
        )
    if action == "policy":
        d.update(validate_policy(dict(d, **f)))
        save_config(d)
        return "Policy saved. Review and enable protection when ready."
    if action == "test_ups":
        a = addr(f["ip"])
        find(d["ups"], a)
        return monitor_command("web-test-ups", a, timeout=75)
    if action == "refresh_nodes":
        if f:
            fail("Unexpected receiver refresh fields.")
        statuses = refresh_receiver_statuses(d)
        if not statuses:
            return "No Proxmox nodes configured."
        return "Receiver verification: %d ready, %d legacy, %d need attention.%s" % (
            sum(v == "live" for v in statuses.values()), sum(v == "legacy" for v in statuses.values()),
            sum(v == "unverified" for v in statuses.values()),
            " Protection unchanged; see live receiver health." if d.get("protection") else "")
    if action == "test_node":
        a = addr(f["ip"])
        n = find(d["nodes"], a)
        report = verify_receiver(d, n)
        testing_save(
            [dict(scenario="Verify " + n["ip"], status=n.get("receiver", "unverified"), events=[report])]
        )
        return report
    if action == "logs":
        category = f.get("category", "monitor")
        units = {
            "monitor": ["pveups.service"],
            "shutdown": ["pveups.service"],
            "web": ["pveups-web.service", "pveups-web-broker.socket", "pveups-web-broker@*.service"],
            "firewall": ["pveups-firewall.service"],
            "all": ["pveups.service", "pveups-web.service", "pveups-web-broker.socket", "pveups-web-broker@*.service", "pveups-firewall.service"],
        }
        if category not in units:
            fail("Unknown log category.")
        args = ["journalctl", "--no-pager", "-o", "short-iso", "-n", "400" if category == "shutdown" else "80"]
        for unit in units[category]:
            args.extend(["-u", unit])
        output = cmd(args, timeout=10)
        if category == "shutdown":
            output = "\n".join(line for line in output.splitlines() if any(word in line.lower() for word in ("shutdown", "protection", "poweroff", "removed proxmox")))
        return output[-18000:]
    if action == "backup":
        return backup()
    if action == "backups":
        b, files = backup_files()
        return "\n".join(str(x) for x in files) or "No backups yet."
    if action == "password":
        if not check_password(f.get("current", ""), auth_record()):
            fail("Current password is incorrect.")
        if f.get("new") != f.get("repeat"):
            fail("New passwords do not match.")
        set_password(f["new"])
        return "Password updated. Sign in again."
    fail("Unknown action.")


def broker():
    c = core()
    c.root()
    c.vm_only()
    with socket.socket(fileno=os.dup(0)) as conn:
        # Keep child output and stdin separate from the JSON protocol socket.
        os.dup2(2, 1)
        with open(os.devnull, "rb") as null:
            os.dup2(null.fileno(), 0)
        conn.settimeout(15)
        _, uid, _ = struct.unpack(
            "3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        )
        if uid != pwd.getpwnam(WEB).pw_uid:
            return
        try:
            with conn.makefile("rb") as reader:
                data = reader.readline(LIMIT + 1)
            if len(data) > LIMIT or not data.endswith(b"\n"):
                fail("Invalid request.")
            req = json.loads(data)
            if (
                set(req) != {"action", "fields"}
                or not isinstance(req["action"], str)
                or not isinstance(req["fields"], dict)
            ):
                fail("Invalid request.")
            if any(
                not isinstance(k, str) or not isinstance(v, str) or len(v) > (16384 if req["action"] == "save_assignments" and k == "assignments" else 4096)
                for k, v in req["fields"].items()
            ):
                fail("Invalid field.")
            manual = False
            with open("/run/pveups-web-broker.lock", "a+") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    lock.seek(0)
                    marker = lock.read()
                    # A manual shutdown holds the mutation lock. Only the existing
                    # read-only, password-gated telemetry action may bypass it.
                    if req["action"] in ("telemetry","status") and not req["fields"] and marker:
                        is_manual = marker.startswith(("cluster:", "cluster-native:"))
                        if not is_manual:
                            try:
                                is_manual = addr(marker) == marker
                            except ValueError:
                                pass
                        if is_manual:
                            result = perform(req["action"], {})
                            conn.sendall(json.dumps({"ok": True, "result": result}).encode() + b"\n")
                            return
                    if req["action"] != "remove_node":
                        fail("Another operation is running; retry when it finishes.")
                    manual = marker.startswith(("cluster:", "cluster-native:")) or marker == addr(req["fields"]["ip"])
                    fcntl.flock(lock, fcntl.LOCK_EX)
                if c.receiver_maintenance_active() is True:
                    if req["action"] not in ("status", "telemetry", "history", "history_events", "incident_detail"):
                        fail("Receiver maintenance active; configuration and power actions blocked.")
                else:
                    c.finish_removal()
                if manual_worker_available() and req["action"] not in ("status","telemetry","manual_shutdown"):
                    pending = manual_job_status()["state"]
                    if pending in ("queued","running"):
                        fail("A manual shutdown operation is pending; review progress before changing settings.")
                lock.truncate(0)
                if req["action"] == "manual_shutdown":
                    target = req["fields"]["ip"]
                    lock.write(target if target.startswith(("cluster:", "cluster-native:")) else addr(target))
                    lock.flush()
                try:
                    result = perform(req["action"], req["fields"])
                    if manual:
                        result += " A manual shutdown was in progress. Check Testing history and verify power independently."
                finally:
                    lock.truncate(0)
            reply = {"ok": True, "result": result}
        except DiagnosticError as e:
            reply = {"ok": False, "error": str(e)}
        except ValueError as e:
            # JSON parse errors may quote user data. Return only explicit validation messages.
            reply = {
                "ok": False,
                "error": str(e) if type(e) is ValueError and len(str(e)) < 350 else "Invalid request.",
            }
        except (KeyError, TypeError):
            reply = {"ok": False, "error": "Missing or invalid field."}
        except (RuntimeError, sp.SubprocessError, OSError):
            # Do not relay command output or exception arguments containing credentials.
            reply = {
                "ok": False,
                "error": "Operation failed. Verify connectivity, prerequisites and console service status.",
            }
        conn.sendall(json.dumps(reply).encode() + b"\n")


def local_probe_rpc(fields):
    # A telemetry poll from another tab may briefly own the broker lock.
    # Retry only the explicit pre-dispatch busy response, never an ambiguous failure.
    for i in range(5):
        try:
            return rpc("save_ups", dict(fields, probe="yes"))
        except ValueError as e:
            if str(e) != "Another operation is running; retry when it finishes." or i == 4:
                raise
            time.sleep(0.4)


def ui_rpc(action, fields):
    # Retry only an explicit pre-dispatch broker-lock rejection, never a
    # timeout, transport failure, or result that may follow a mutation.
    for i in range(5):
        try:
            return rpc(action, fields)
        except ValueError as e:
            if str(e) != "Another operation is running; retry when it finishes." or i == 4:
                raise
            time.sleep(0.25)


def rpc(action, fields=None, timeout=380):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(SOCKET)
        data = json.dumps({"action": action, "fields": fields or {}}).encode() + b"\n"
        if len(data) > LIMIT:
            fail("Request too large.")
        s.sendall(data)
        with s.makefile("rb") as f:
            raw = f.readline(262145)
    try:
        if not raw.endswith(b"\n") or len(raw) > 262144:
            raise ValueError()
        reply = json.loads(raw)
        if not isinstance(reply, dict) or type(reply.get("ok")) is not bool:
            raise ValueError()
        if reply["ok"] and "result" not in reply:
            raise ValueError()
        if not reply["ok"] and not isinstance(reply.get("error"), str):
            raise ValueError()
    except (ValueError, UnicodeError):
        fail(
            "Invalid response from local maintenance service. Refresh status before retrying; inspect broker journal from VM console."
        )
    if not reply["ok"]:
        fail(reply["error"])
    return reply["result"]


SOCKET_UNIT = """[Unit]
Description=PVEUPS local web maintenance socket
[Socket]
ListenStream=/run/pveups-web-broker.sock
SocketMode=0660
SocketUser=root
SocketGroup=pveups-web
Accept=yes
MaxConnections=8
RemoveOnStop=yes
[Install]
WantedBy=sockets.target
"""
BROKER_UNIT = """[Unit]
Description=PVEUPS restricted local maintenance
[Service]
Type=exec
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups-web.py broker
StandardInput=socket
StandardOutput=socket
StandardError=journal
UMask=0077
RuntimeMaxSec=390
PrivateTmp=yes
ProtectHome=yes
"""
WEB_UNIT = """[Unit]
Description=PVEUPS HTTPS management
StartLimitIntervalSec=60
StartLimitBurst=5
BindsTo=pveups-firewall.service
Requires=pveups-web-broker.socket
After=network-online.target pveups-firewall.service pveups-web-broker.socket
Wants=network-online.target
[Service]
Type=simple
User=pveups-web
Group=pveups-web
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups-web.py serve
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET
[Install]
WantedBy=multi-user.target
"""


def ssh_session(connection):
    # The launcher passes SSH_CONNECTION as data before sudo filters the environment.
    try:
        client, source, server, port = connection.split()
        if not all(re.fullmatch(r"[0-9]{1,5}", p) and 1 <= int(p) <= 65535 for p in (source, port)):
            return None
        peer = ipaddress.ip_address(client)
        local = ipaddress.ip_address(server)
        if peer.version != local.version or peer.is_unspecified or peer.is_multicast:
            return None
        return peer, str(local), int(port)
    except ValueError:
        return None


def includes_client(networks, client):
    return any(client in ipaddress.IPv4Network(net) for net in networks.split(","))


def confirm_install(prompt):
    while True:
        reply = input(prompt + " [y/N]: ").strip().lower()
        if reply in ("y", "n", ""):
            return reply == "y"
        print("Enter y or n.")


def free_network_slot(allowed):
    networks = allowed.split(",")
    print("Limit reached. Enter an existing network exactly to replace it.")
    while True:
        value = input("Network to replace: ").strip()
        if value in networks:
            networks.remove(value)
            return ",".join(networks)
        print("Choose one of:", allowed)


def web_networks(peer):
    allowed = ""
    print("HTTPS only. Enter up to 16 restricted IPv4 addresses or networks.")
    if peer:
        print(f"SSH peer: {peer} (possibly a jump host).")
    while True:
        suggest = peer if peer and allowed and not includes_client(allowed, peer) else None
        prompt = "Enter allowed IP address or CIDR" + (f" [{suggest}]" if suggest else "")
        value = input(prompt + ": ").strip()
        if not value and suggest:
            value = str(suggest)
        try:
            if "," in value:
                raise ValueError("Enter one network at a time.")
            entry = normalize_clients(value)
            if allowed and any(ipaddress.IPv4Network(entry).subnet_of(ipaddress.IPv4Network(net))
                               for net in allowed.split(",")):
                raise ValueError("Already covered by the allowed networks.")
            allowed = normalize_clients(f"{allowed},{entry}" if allowed else entry)
        except ValueError as exc:
            print("Invalid browser network:", exc)
            continue
        print("Allowed networks:", allowed)
        more = confirm_install("Add another IP address or CIDR?")
        if more and len(allowed.split(",")) < 16:
            continue
        if more:
            allowed = free_network_slot(allowed)
            continue
        if not peer or includes_client(allowed, peer):
            return allowed
        print("\nWARNING — WEB ACCESS CONFIGURATION")
        print("Your SSH client is outside the allowed networks.")
        print(f"SSH client IP: {peer}\nAllowed networks:")
        for net in allowed.split(","):
            print(" -", net)
        print("You may not be able to access the UPS Control website from this computer.")
        if confirm_install("Continue anyway?"):
            return allowed
        if len(allowed.split(",")) == 16:
            allowed = free_network_slot(allowed)


def select_management(connection="", interactive=False):
    choices = []
    for nic in json.loads(cmd(["ip", "-j", "-4", "addr", "show", "up"])):
        for a in nic.get("addr_info", []):
            if a.get("scope") == "global":
                choices.append((nic["ifname"], a["local"], a["prefixlen"]))
    if not choices:
        fail("No active management IPv4 address. Configure the VM network first.")
    print("\n===== WEB MANAGEMENT NETWORK =====")
    for i, (nic, a, prefix) in enumerate(choices, 1):
        print(f"  {i}. {nic}: {a}/{prefix}")
    default = "1" if len(choices) == 1 else ""
    while True:
        v = (
            input("Select MANAGEMENT interface" + (" [1]" if default else "") + ": ")
            .replace("\x1b[200~", "")
            .replace("\x1b[201~", "")
            .strip()
            or default
        )
        if v.isdigit() and 1 <= int(v) <= len(choices):
            break
        print("Select a listed interface.")
    nic, a, prefix = choices[int(v) - 1]
    network = str(ipaddress.IPv4Network(f"{a}/{prefix}", strict=False))
    if network == "0.0.0.0/0":
        network = a + "/32"
    session = ssh_session(connection)
    label = "SSH client IPv4 or CIDR (comma-separated)" if interactive else "Authorized browser IPv4 or CIDR"
    while True:
        v = input(f"{label} [{network}]: ").strip() or network
        try:
            allowed = normalize_clients(v)
            break
        except ValueError as exc:
            print("Invalid browser network: " + str(exc))
    if session:
        peer, server, port = session
        if server != a or port != 22 or not includes_client(allowed, peer):
            fail("Current SSH session would be excluded. Retry from the VM console.")
    result = {"interface": nic, "bind": a, "clients": allowed, "ssh_enabled": True}
    if interactive:
        result["ssh_clients"] = allowed
        result["clients"] = web_networks(session[0] if session else None)
    print("HTTPS 8443:", result["clients"], "SSH 22:", allowed)
    print("SSH can be disabled later in Settings > Network.")
    return result


def install(source):
    c = core()
    c.root()
    c.vm_only()
    c.administrator()
    if WCFG.exists() or WCFG.is_symlink():
        fail("Web configuration already exists. Fresh install only; inspect existing deployment.")
    for p in [
        LIB / "pveups-web.py",
        Path("/etc/systemd/system/pveups-web.service"),
        Path("/etc/systemd/system/pveups-web-broker.socket"),
        Path("/etc/systemd/system/pveups-web-broker@.service"),
    ]:
        if p.exists() or p.is_symlink():
            fail("Existing unmanaged web files.")
    try:
        pwd.getpwnam(WEB)
        fail("Existing unmanaged web account.")
    except KeyError:
        pass
    s = select_management(sys.argv[2] if len(sys.argv) > 2 else "", sys.stdin.isatty())
    cmd(["systemctl", "enable", "--now", "ssh.service"])
    print("\n===== PREPARING HTTPS MANAGEMENT =====")
    cmd(
        [
            "useradd",
            "--system",
            "--user-group",
            "--no-create-home",
            "--home-dir",
            "/nonexistent",
            "--shell",
            "/usr/sbin/nologin",
            WEB,
        ]
    )
    c.mkdir_mode(WCFG, 0o750)
    gid = grp.getgrnam(WEB).gr_gid
    os.chown(WCFG, 0, gid)
    c.put(WCFG / "settings.json", json.dumps(s) + "\n", 0o640, gid)
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp) / "key.pem"
        cert = Path(tmp) / "cert.pem"
        cmd(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:3072",
                "-sha256",
                "-nodes",
                "-days",
                "365",
                "-subj",
                "/CN=PVEUPS",
                "-addext",
                "subjectAltName=IP:" + s["bind"],
                "-keyout",
                str(key),
                "-out",
                str(cert),
            ]
        )
        c.put(WCFG / "tls.key", key.read_text(), 0o640, gid)
        c.put(WCFG / "tls.crt", cert.read_text(), 0o640, gid)
    password = secrets.token_urlsafe(24)
    set_password(password)
    c.put(LIB / "pveups-web.py", Path(source).read_text(), 0o755)
    for name, content in [
        ("pveups-web.service", WEB_UNIT),
        ("pveups-web-broker.socket", SOCKET_UNIT),
        ("pveups-web-broker@.service", BROKER_UNIT),
    ]:
        c.put(Path("/etc/systemd/system") / name, content)
    write_config(default_config())
    cmd(["systemctl", "daemon-reload"])
    print("Applying dedicated VM firewall; normal internet access will be blocked.")
    cmd(["systemctl", "enable", "--now", "pveups-firewall.service"])
    cmd(["systemctl", "enable", "--now", "pveups-web-broker.socket", "pveups-web.service"])
    time.sleep(2)
    if (
        not firewall_ok()
        or not all(active(x) for x in ["ssh.service", "pveups-web.service", "pveups-web-broker.socket"])
        or s["bind"] + ":8443" not in cmd(["ss", "-H", "-lnt"]).split()
    ):
        fail("Service or firewall verification failed. Inspect the VM console.")
    print("\n===== PVEUPS WEB MANAGEMENT READY =====")
    print(f"URL: https://{s['bind']}:{PORT}")
    print("Username: admin")
    print("Initial password: " + password)
    print(
        "TLS "
        + cmd(["openssl", "x509", "-in", str(WCFG / "tls.crt"), "-noout", "-fingerprint", "-sha256"])
    )
    print("Verify the certificate fingerprint before entering credentials. Self-signed certificate.")
    print("Save the generated password securely. Change it in Settings if desired.")
    print("Monitoring begins with the first UPS. Protection is off.")


def reset_password():
    c = core()
    c.root()
    c.vm_only()
    c.administrator()
    if not (WCFG / "auth.json").is_file():
        fail("Web management is not installed.")
    password = secrets.token_urlsafe(24)
    set_password(password)
    cmd(["systemctl", "restart", "pveups-web.service"])
    print("Username: admin\nNew password: " + password)


CSS = r"""
:root{color-scheme:dark;--bg:#0e1624;--panel:#172436;--fg:#e5edf6;--mut:#91a5bb;--line:#304158;--accent:#58c5ad;--soft:#173d37;--hover:#203147;--warning:#e6bd6b;--danger:#f29ba1;--blue:#8ebcff;--field:#111d2e;--primary:#187d72;font:14px/1.42 system-ui,sans-serif;background:var(--bg);color:var(--fg)}

:root[data-theme=light]{color-scheme:light;--bg:#eef2f6;--panel:#fff;--fg:#24354a;--mut:#5d6e82;--line:#d6dfe9;--accent:#187d72;--soft:#e6f3ef;--hover:#f4f7fa;--warning:#855814;--danger:#a52234;--blue:#235fa5;--field:#fff;--primary:#187d72}

*{box-sizing:border-box}
body{margin:0}
header{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:12px;padding:9px 18px;background:var(--panel);border-bottom:1px solid var(--line);flex-wrap:wrap}
header strong{font-size:17px;white-space:nowrap;color:var(--fg)}
header small{font-weight:400}
nav{display:flex;gap:3px;flex:1;overflow-x:auto}
nav a,.subnav a{white-space:nowrap;color:var(--mut);padding:7px 10px;border-radius:5px;text-decoration:none}
nav a[aria-current=page],.subnav a[aria-current=page]{background:var(--soft);color:var(--accent);font-weight:650}
a{color:var(--blue);text-decoration:none}
a:hover{text-decoration:underline}
main{max-width:1360px;margin:auto;padding:16px 20px 26px}
footer{border-top:1px solid var(--line);padding:9px 20px;color:var(--mut);font-size:11px;display:flex;justify-content:space-between;gap:8px}
section{scroll-margin-top:66px;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:13px;margin:0 0 10px}
h1,h2,h3{margin:0 0 8px;font-weight:680}
h1{font-size:21px}
h2{font-size:15px}
h3{font-size:13px}
p{margin:5px 0;line-height:1.45}
.muted,small{color:var(--mut)}
small,.small{font-size:11px}
.good{color:var(--accent)}
.warn{color:var(--warning)}
.error,.critical{color:var(--danger)}
section.error{border-color:var(--danger)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px}
.summary-grid{grid-template-columns:repeat(4,minmax(0,1fr));margin-bottom:10px}
.dashboard-primary{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(0,1fr);gap:12px;align-items:start;margin-bottom:12px}
.dashboard-primary>div{min-width:0}
.dashboard-primary .ups-grid{grid-template-columns:repeat(auto-fit,minmax(min(270px,100%),1fr))}
.dashboard-primary #dashboard-nodes{margin:0}
.dashboard-primary .stats{grid-template-columns:repeat(2,minmax(0,1fr))}
.dashboard-secondary{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;align-items:start}
.dashboard-secondary>section{min-width:0}
.dashboard-secondary #power-topology{grid-column:1/-1}
.operation-card{border:1px solid var(--line);border-radius:7px;padding:10px;margin:8px 0}
.operation-counts{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0;font-size:12px}
.operation-counts span{padding:4px 8px;background:var(--field);border:1px solid var(--line);border-radius:5px}
.operation-card .settingsrow{align-items:flex-start;overflow-wrap:anywhere}
.operation-card .settingsrow>div{min-width:0;flex:1}
.operation-card .settingsrow strong{flex-shrink:0;max-width:45%;text-align:right}
.dependency-node-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr));gap:8px}
.dependency-node{padding:10px;border:1px solid var(--line);border-radius:6px;min-width:0;overflow-wrap:anywhere}
.dependency-feeds{display:flex;flex-wrap:wrap;gap:5px;margin:6px 0}
.dependency-feed{padding:3px 6px;border-radius:4px;border:1px solid var(--line);font-size:11px;background:var(--field);overflow-wrap:anywhere}
.dependency-feed.good{border-color:var(--accent)}
.dependency-feed.warn{border-color:var(--warning)}
.dependency-feed.critical{border-color:var(--danger)}
.dependency-flow{font-size:11px;color:var(--mut);margin:6px 0}
.stage-preview{list-style:none;padding:0;margin:10px 0}
.stage-preview li{display:flex;gap:12px;padding:9px 0;border-bottom:1px solid var(--line);align-items:flex-start}
.stage-number{display:grid;place-items:center;flex:0 0 30px;height:30px;background:var(--soft);color:var(--accent);border:1px solid var(--line);border-radius:6px;font-weight:650}
.stage-nodes{display:flex;flex-wrap:wrap;gap:5px;margin-top:5px}
.stage-nodes span{padding:3px 6px;border:1px solid var(--line);border-radius:5px;overflow-wrap:anywhere}

.history-card-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(310px,100%),1fr));gap:12px}
.history-ranges{display:flex;gap:6px;flex-wrap:wrap;margin:10px 0}
.history-ranges a{display:inline-flex;align-items:center;padding:6px 10px;border:1px solid var(--line);border-radius:6px;background:var(--field);font-size:12px}
.history-ranges a[aria-current=page]{color:var(--accent);border-color:var(--accent);background:var(--soft);font-weight:650}
.history-chart-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.history-chart-grid section{min-width:0;margin:0}
.history-zoom-controls{display:flex;gap:12px;align-items:end;flex-wrap:wrap;margin:12px 0}
.history-zoom-controls[hidden]{display:none}
.history-zoom-controls label{margin:0}
.history-zoom-controls .history-pan{flex:1;min-width:150px}
.history-zoom-controls input[type=range]{width:100%;margin:0;accent-color:var(--accent)}
.history-zoom-controls select,.history-zoom-controls button{margin:0}
.history-viewport{font-variant-numeric:tabular-nums}
@media(max-width:1050px){.dashboard-primary{grid-template-columns:minmax(0,1fr)}.dashboard-primary .stats{grid-template-columns:repeat(4,minmax(0,1fr))}}
@media(max-width:720px){.dashboard-secondary,.history-chart-grid{grid-template-columns:minmax(0,1fr)}.dashboard-primary .stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
.tile{padding:10px 13px;background:var(--panel);border:1px solid var(--line);border-radius:7px;min-width:0}
.metric{font-size:21px;font-weight:660;margin:3px 0}
.row,.actions,.toolbar,.panelhead{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.toolbar,.panelhead{justify-content:space-between}
.toolbar{margin-bottom:12px}
.toolbar h1,.panelhead h2{margin:0}
.panelhead{margin-bottom:8px}
.actions{margin:0}
.right{margin-left:auto;display:flex;gap:8px;align-items:center}
.badge{color:var(--warning);background:var(--hover);border:1px solid var(--line);border-radius:5px;font-size:11px;padding:3px 7px;white-space:nowrap}
.state{font-size:12px;font-weight:650;white-space:nowrap}
.state:before{content:"";display:inline-block;width:7px;height:7px;border-radius:50%;background:currentColor;margin-right:5px}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:11px;margin:9px 0;color:var(--mut)}
.legend .state{font-size:11px}
.ups-grid{grid-template-columns:repeat(auto-fit,minmax(min(350px,100%),1fr));align-items:start}
.ups-card{border-left:3px solid var(--mut)}
.ups-card.good{border-left-color:var(--accent)}
.ups-card.warn{border-left-color:var(--warning)}
.ups-card.critical{border-left-color:var(--danger)}
.ups-card h3,.ups-card .metric,.ups-card .read-value{color:var(--fg)}
.ups-card .panelhead{align-items:flex-start}
.battery-line{display:flex;align-items:baseline;justify-content:space-between;margin-top:10px}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;border-block:1px solid var(--line);padding:9px 0;margin:8px 0}
.stats strong{font-size:16px;color:var(--fg);display:block}
.ups-card progress{width:100%;height:8px;display:block;accent-color:var(--accent)}
progress::-webkit-progress-bar{background:var(--line);border-radius:8px}
progress::-webkit-progress-value{background:var(--accent);border-radius:8px}
progress::-moz-progress-bar{background:var(--accent);border-radius:8px}
.subnav{display:flex;gap:5px;overflow:auto;border-bottom:1px solid var(--line);margin:0 0 12px;padding-bottom:5px}
.tablewrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;text-align:left;font-size:13px}
th{color:var(--mut);font-size:11px;background:var(--hover);font-weight:600}
td,th{padding:8px;border-bottom:1px solid var(--line);white-space:nowrap}
td:last-child,th:last-child{text-align:right}
tr:last-child td{border-bottom:0}
.empty{padding:18px;text-align:center;color:var(--mut)}
label{display:block;margin:5px 0;color:var(--mut);font-size:12px}
input,select,textarea{display:block;width:100%;padding:7px 9px;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:5px;margin:4px 0;font:inherit}
input[type=checkbox]{width:auto;display:inline;vertical-align:middle;margin-right:5px}
input[type=hidden]{display:none}
button{background:var(--primary);color:#fff;border:1px solid transparent;border-radius:5px;padding:6px 10px;font:600 12px system-ui,sans-serif;cursor:pointer}
button.secondary,.theme-toggle,.dialog-close{background:var(--panel);border-color:var(--line);color:var(--fg)}
button.danger{background:var(--panel);color:var(--danger);border-color:var(--danger)}
button.ups-trash{background:#b42332;border-color:#b42332;color:#fff;display:inline-flex;align-items:center;justify-content:center;min-width:36px;min-height:34px}
button.ups-trash:hover{background:#981d2b}
button.ups-trash svg{width:16px;height:16px;display:block}
#ups-refresh-status{font-size:12px;color:var(--mut)}
#ups td:last-child .actions{justify-content:flex-end}
#ups th:last-child{text-align:right}
button:disabled{opacity:.45;cursor:not-allowed}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid var(--blue);outline-offset:2px}
form.inline{display:inline-block;margin:2px 3px 2px 0}
form:not(.inline)>button{margin-top:5px}
details{border-top:1px solid var(--line);padding:8px 0}
summary{cursor:pointer;color:var(--fg);font-weight:600}
pre,textarea.script{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--field);padding:10px;border:1px solid var(--line);border-radius:5px;max-height:380px;overflow:auto;color:var(--fg);font-size:12px;margin:7px 0}
textarea.script{height:300px;font:12px monospace;white-space:pre}
code{color:var(--blue)}
.login{max-width:390px;margin:9vh auto}
.login button{width:100%}
.settingsrow{display:flex;justify-content:space-between;align-items:center;gap:10px;border-bottom:1px solid var(--line);padding:8px 0}
.settingsrow:last-child{border:0}
dialog{background:var(--panel);color:var(--fg);border:1px solid var(--line);border-radius:9px;padding:16px;width:min(620px,calc(100% - 28px));max-height:90vh;overflow:auto;box-shadow:0 16px 50px #0005}
dialog::backdrop{background:#0b12209c}
dialog .grid{grid-template-columns:repeat(auto-fit,minmax(190px,1fr))}
.dialog-fallback{margin-top:8px}
.js-ready .dialog-fallback:not([open]){display:none}
.js-ready .dialog-fallback[open]{border:0;padding:0;margin:0}
.js-ready .dialog-fallback[open]>summary{display:none}
.result{margin-bottom:10px}
.result pre{max-height:240px}
.topology{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:12px 0 8px}
.topology small{display:block;margin-bottom:4px}
.topology .tile{background:var(--field)}
[data-page],[data-subpage]{scroll-margin-top:var(--sticky-offset,75px)}
@media(min-width:960px){
.ups-card:only-child{display:grid;grid-template-columns:1fr 1.1fr 2fr;grid-template-rows:auto auto;column-gap:24px;align-items:center;padding:20px}
.ups-card:only-child .panelhead:first-child{grid-area:1/1/3/2;display:block;margin:0}
.ups-card:only-child .panelhead:first-child h3{font-size:19px;margin-bottom:2px}
.ups-card:only-child .panelhead:first-child .state{display:block;margin-top:8px}
.ups-card:only-child .battery-line{grid-area:1/2;align-self:end;margin-top:0}
.ups-card:only-child progress{grid-area:2/2;align-self:start;margin-top:6px;height:10px}
.ups-card:only-child .stats{grid-area:1/3/3/4;margin:0;border:0;border-left:1px solid var(--line);padding:10px 0 10px 20px}
.ups-card:only-child .stats strong{font-size:20px}
.ups-card:only-child .panelhead:last-child{grid-column:1/-1;border-top:1px solid var(--line);align-items:center;padding-top:10px;margin:14px 0 -8px}
}
.topology .tile{flex:1;min-width:135px}
.topology .arrow{color:var(--mut);font-size:22px}
.nowrap{white-space:nowrap}
[hidden]{display:none!important}
@media(max-width:780px){header{padding:8px 12px;gap:6px}
nav{order:3;flex-basis:100%;flex-wrap:wrap;justify-content:space-between}
nav a{padding:8px 5px;font-size:12px}
[data-page],[data-subpage],section{scroll-margin-top:var(--sticky-offset,155px)}
#dashboard .toolbar .actions{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));width:100%}
#dashboard .toolbar .actions form{margin:0}
#dashboard .toolbar .actions button{width:100%;height:100%;min-height:38px}
.topology{flex-direction:column;align-items:stretch;gap:4px}
.topology .arrow{transform:rotate(90deg);align-self:center;line-height:1}
.topology .tile{width:100%;flex:auto}
@media(max-width:420px){nav{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));text-align:center}nav a{padding:8px 2px}}
main{padding:12px}
.summary-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
.right{gap:4px}
.stats{grid-template-columns:repeat(2,minmax(0,1fr))}
.toolbar{align-items:flex-start}
}
@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto}
}


.settings-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;align-items:stretch}

.settings-grid>div{display:flex;flex-direction:column;min-width:0}

.settings-grid>div>section{flex:1;margin:0;min-width:0}

.settings-grid .settingsrow{padding:7px 0;align-items:baseline}

.settings-grid .settingsrow strong{text-align:right;overflow-wrap:anywhere;min-width:0}

.settings-grid h2{margin-bottom:8px}

.settings-grid .actions{margin-top:10px}

.settings-grid .grid{grid-template-columns:minmax(0,1fr)}

.settings-grid input[type=number]{max-width:150px}

.settings-grid .muted{font-size:12px}

.settings-grid .settingsrow span{min-width:0}

.settings-grid .settings-caption{margin-bottom:8px}
.settings-jump{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 12px}
.settings-jump button{font-size:12px}
.settings-grid>div>section:focus{outline:2px solid var(--accent);outline-offset:2px}
.settings-grid .settings-note{font-size:12px;color:var(--mut);margin:8px 0}
.settings-grid .maintenance-block{border-top:1px solid var(--line);padding-top:10px;margin-top:10px}

@media(max-width:760px){.settings-grid{grid-template-columns:minmax(0,1fr)}
}


.event-log{margin:0;max-height:440px;min-height:100px;overflow:auto;white-space:pre-wrap;font-size:12px;line-height:1.5}

.event-controls{display:flex;gap:8px;align-items:end;flex-wrap:wrap;margin-bottom:8px}
.event-summary{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px;margin:0 0 12px}
.event-count{background:var(--field);border:1px solid var(--line);border-radius:8px;color:var(--text);text-align:left;min-width:0;padding:9px}
.event-count small,.event-count strong{display:block}.event-count strong{font-size:22px;font-variant-numeric:tabular-nums}
.event-count[data-event-level=error] strong{color:var(--red)}.event-count[data-event-level=warning] strong{color:var(--yellow)}
.event-count[aria-pressed=true]{outline:2px solid var(--accent);outline-offset:-2px}
.event-list{display:grid;gap:5px;max-height:560px;overflow:auto}
.event-row{display:grid;grid-template-columns:100px minmax(0,1fr);gap:8px;background:var(--field);padding:9px;border:1px solid var(--line);border-radius:7px;min-width:0}
.event-row h3{font-size:13px;font-weight:600;margin:0;overflow-wrap:anywhere;white-space:pre-wrap}
.event-row small{display:block;font-size:11px;color:var(--mut);overflow-wrap:anywhere}
.event-row details,.event-raw{margin-top:5px}.event-row pre,.event-raw pre,.incident-node pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:250px;overflow:auto}
.incident-card{padding:12px;border:1px solid var(--line);border-radius:8px;margin:8px 0;background:var(--field)}
.incident-card h3{font-size:14px;margin:0}.incident-card time{font-size:12px;color:var(--mut)}
.incident-node-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,180px),1fr));gap:8px;margin:9px 0}
.incident-node{border:1px solid var(--line);border-radius:7px;padding:8px;min-width:0;overflow-wrap:anywhere}
.incident-node small{display:block;font-size:11px}.incident-node .state{margin:5px 0;display:inline-block}
.incident-reasons ul{margin:4px 0 8px;padding-left:18px}
@media(max-width:650px){.event-summary{grid-template-columns:repeat(2,minmax(0,1fr))}.event-row{grid-template-columns:minmax(0,1fr)}}

.event-controls label{margin:0;min-width:140px;flex:1}

.event-controls select,.event-controls input{margin-bottom:0}

.event-log-status{font-size:11px;color:var(--mut);margin:6px 0}

[data-result-route]{margin-bottom:10px}


#ups td:nth-child(2),#ups td:nth-child(3){max-width:230px;white-space:normal;overflow-wrap:anywhere}
.ups-card .panelhead>div{min-width:0;overflow-wrap:anywhere}


:root{--syntax-command:#8ebcff;--syntax-string:#9dd9a3;--syntax-number:#e6bd6b;--syntax-comment:#a2b0c0}

:root[data-theme=light]{--syntax-command:#235fa5;--syntax-string:#246d39;--syntax-number:#88530e;--syntax-comment:#536577}

#ui-dialog:has(.enrollment-code){width:min(850px,calc(100% - 28px))}

.enrollment-step{margin-bottom:12px}
.enrollment-step h3{margin-bottom:5px}
.enrollment-code{height:230px;max-height:35vh;white-space:pre;overflow:auto;tab-size:4}

.syntax-command{color:var(--syntax-command);font-weight:600}
.syntax-string{color:var(--syntax-string)}
.syntax-number{color:var(--syntax-number)}
.syntax-comment{color:var(--syntax-comment)}

.script-legend{display:flex;gap:12px;flex-wrap:wrap;font-size:11px}
#nodes td:last-child .actions{justify-content:flex-end}
.ups-assignment{border:1px solid var(--line);border-radius:6px;padding:10px;margin:10px 0;min-width:0}
.ups-assignment legend{font-weight:600;padding:0 5px}
.ups-assignment label{overflow-wrap:anywhere;display:flex;align-items:center;gap:8px;margin:5px 0}
.ups-assignment input[type=checkbox]{width:auto;flex:none}
.summary-link{display:block;color:inherit;text-decoration:none;cursor:pointer}
.summary-link:hover,.summary-link:focus-visible{border-color:var(--blue)}
#assignment-table select{min-width:120px}
.inline-ups{min-width:150px}.inline-ups summary{cursor:pointer}.inline-ups .ups-assignment{min-width:190px}
.cluster-card{margin:10px 0;padding:12px;border:1px solid var(--line);border-radius:8px}
.allowlist-row{display:flex;align-items:end;gap:8px;margin:5px 0}
.allowlist-row label{flex:1;min-width:0;margin:0}
.allowlist-row button{flex-shrink:0;margin-bottom:4px}
#shutdown-dialog [hidden],#allowlist-editor[hidden],label[data-allowlist-raw][hidden]{display:none!important}
#shutdown-dialog form{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));grid-template-areas:"step step" "cancel action";gap:10px;align-items:stretch}
#shutdown-step{grid-area:step;min-height:3.2em;margin:0}
#shutdown-dialog form>button{margin:0;min-height:44px;width:100%;white-space:normal}
#shutdown-cancel{grid-area:cancel}
#shutdown-next,#shutdown-dialog form>button[type=submit]{grid-area:action}
#dashboard-nodes{margin:12px 0}
#dashboard-nodes .node-list{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:6px}
#dashboard-nodes .node-mini{display:flex;align-items:center;justify-content:space-between;gap:8px;border:1px solid var(--line);border-radius:6px;padding:8px 10px;min-width:0}
#dashboard-nodes .node-mini>div{min-width:0}
#dashboard-nodes .node-mini small{display:block}
#dashboard-nodes .node-mini button{flex-shrink:0}
.dashboard-group{margin:8px 0;padding:8px;border:1px solid var(--line);border-radius:8px}.dashboard-group h3{margin:0 0 6px}.node-mini-actions{display:flex;flex-wrap:wrap;justify-content:flex-end;gap:5px}.topology-grid{grid-template-columns:repeat(auto-fit,minmax(min(100%,150px),1fr));gap:6px}.topology-grid .tile{display:grid;gap:5px}
#dashboard-nodes .panelhead{margin-bottom:8px}


.script-copy-toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:10px 0 8px}

.script-copy-toolbar button[data-copy-enrollment]{background:#187d72;color:#fff;border-color:#187d72;font-weight:600}




/* Test center only: existing theme variables, no global navigation changes. */
#testing .test-title{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;margin-bottom:16px}

#testing .test-title h1{font-size:25px;margin:0 0 4px}

#testing .test-title p{margin:0;color:var(--mut)}

#testing .test-policy{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}

#testing .test-policy .tile{padding:14px 16px;border-radius:10px;background:var(--panel)}

#testing .test-policy .metric{font-size:24px;line-height:1.25;overflow-wrap:anywhere}

#testing .test-policy .metric.test-mode{font-size:20px;color:var(--warning)}

#testing .test-layout{display:grid;grid-template-columns:minmax(0,1.85fr) minmax(0,1fr);gap:14px;align-items:start}

#testing .test-workflow{display:grid;gap:12px;min-width:0}

#testing .test-card{padding:18px;border-radius:10px;margin:0;min-width:0}

#testing .test-step{display:flex;align-items:flex-start;gap:12px;margin-bottom:12px}

#testing .test-step h2{font-size:17px;margin:0 0 4px}

#testing .test-step p{margin:0;color:var(--mut)}

#testing .test-step-num{flex:0 0 30px;height:30px;border-radius:50%;display:grid;place-items:center;background:var(--soft);color:var(--accent);font-weight:750;font-size:15px}

#testing .test-fields{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr) minmax(0,1fr);gap:12px}

#testing .test-fields label{min-width:0;margin:0}

#testing .test-fields input,#testing .test-fields select{min-height:36px}

#testing .test-fields input:disabled{opacity:.6;cursor:not-allowed}

#testing .test-actions{display:flex;flex-wrap:wrap;gap:9px;align-items:center;margin-top:12px}

#testing .test-actions form{margin:0}

#testing .test-actions button,#testing .test-card form>button,#testing .test-history button{min-height:36px;padding:8px 13px;font-size:13px}

#testing .test-actions form>button{margin:0}

#testing .test-notice{padding:10px 12px;border:1px solid var(--line);border-left:3px solid var(--warning);border-radius:6px;margin:10px 0;background:var(--hover);color:var(--warning)}

#testing .test-notice.good{border-left-color:var(--accent);color:var(--accent)}

#testing .test-confirm label{display:flex;align-items:flex-start;gap:7px;margin:12px 0;color:var(--fg)}

#testing .test-confirm input[type=checkbox]{flex:none;margin:3px 0 0}

#testing .test-locked{background:var(--hover)}

#testing .test-locked .test-step{margin:0}

#testing .test-locked .test-step-num{background:var(--panel);color:var(--mut);border:1px solid var(--line)}

#testing .test-guide h2{font-size:17px}

#testing .test-guide h3{font-size:13px;margin-top:18px}

#testing .test-guide pre{font-size:12px;line-height:1.55;margin:6px 0;max-height:none}

#testing .test-guide .test-log-example{border-left:3px solid var(--mut)}

#testing .test-guide .test-guide-note{border-top:1px solid var(--line);padding-top:12px;margin-top:16px}

#testing .test-history{display:flex;justify-content:space-between;align-items:center;gap:14px;margin:14px 0 0;padding:15px 18px}

#testing .test-history h2{font-size:16px;margin:0 0 3px}

#testing .test-history p{margin:0;color:var(--mut)}

#testing .test-history form{margin:0;flex-shrink:0}

#testing .test-history form>button{margin:0}

@media(max-width:950px){#testing .test-layout{grid-template-columns:minmax(0,1fr)}
}

@media(max-width:620px){#testing .test-policy{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
#testing .test-fields{grid-template-columns:minmax(0,1fr)}
#testing .test-card{padding:13px}
#testing .test-title{flex-wrap:wrap}
#testing .test-title h1{font-size:21px}
#testing .test-history{align-items:flex-start;flex-direction:column}
#testing .test-policy .metric{font-size:21px}
}


[hidden]{display:none!important} .test-layout>*{min-width:0} .test-card pre{white-space:pre-wrap} .tile,section,form,label{overflow-wrap:anywhere;min-width:0} .test-card form.inline{margin:.4rem} input[type=checkbox]{width:auto}

/* UI-01: authenticated workspace. Login and existing action semantics unchanged. */
body.workspace{--sidebar-width:224px;--topbar-height:66px}
.workspace>header{min-height:var(--topbar-height);padding:10px 24px;gap:14px;background:var(--panel)}
.workspace .brand{display:flex;gap:10px;align-items:center;white-space:nowrap}
.workspace .brand img{width:34px;height:34px}
.workspace .brand small{display:block;font-size:11px;color:var(--mut)}
.workspace .sidebar-toggle{display:none}
.workspace>main{max-width:none;padding:24px 28px 40px}
.workspace h1{font-size:26px;letter-spacing:-.5px}
.workspace h2{font-size:17px}
.workspace h3{font-size:14px}
.workspace section,.workspace .tile{border-radius:10px}
.workspace section{padding:16px;margin-bottom:12px}
.workspace .grid{gap:12px}
.workspace .summary-grid{gap:14px;margin-bottom:12px}
.workspace .summary-grid .tile{padding:16px 18px;margin:0}
.workspace .summary-grid .metric{font-size:29px;line-height:1.2;margin-top:10px}
.workspace .summary-grid .protection-status{font-size:clamp(16px,2vw,26px)}
.workspace .dashboard-health{display:flex;gap:20px;flex-wrap:wrap;align-items:center;margin:0 0 14px;color:var(--mut)}
.workspace .dashboard-health .metric{display:inline;font-size:13px;font-weight:650}
.workspace .protection-notice{margin:0 0 16px;padding:12px 16px;border-left:4px solid var(--warning);background:var(--panel)}
.workspace .dashboard-primary{grid-template-columns:minmax(0,1.15fr) minmax(0,1fr);gap:16px}
.workspace .dashboard-primary .ups-grid{grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr))}
.workspace .dashboard-primary .ups-card:only-child{display:block;padding:20px}
.workspace .dashboard-primary .ups-card .stats{grid-template-columns:repeat(2,minmax(0,1fr));border-block:1px solid var(--line);padding:12px 0;margin:12px 0}
.workspace .dashboard-primary .ups-card .stats strong{font-size:22px}
.workspace .dashboard-primary .ups-card progress{width:100%;height:9px}
.workspace .dashboard-primary .ups-card .battery-line{margin-top:12px}
.workspace .dashboard-primary #dashboard-nodes .node-list{grid-template-columns:minmax(0,1fr)}
.workspace .dashboard-group{padding:12px;background:var(--field)}
.workspace #dashboard-nodes .node-mini{padding:10px 0;border:0;border-top:1px solid var(--line);border-radius:0}
.workspace .dashboard-secondary{grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;align-items:stretch}
.workspace .dashboard-secondary #power-topology{grid-column:1/-1}
.workspace .dependency-node{background:var(--field);border-radius:8px;padding:12px}
.workspace .dependency-flow{color:var(--mut);font-weight:600}
.workspace #software-update{margin:8px 0 14px}
.workspace #software-update>summary{font-weight:650;cursor:pointer}
.workspace .update-launch{font-weight:650}
@media(min-width:1001px){
 .workspace>header{height:var(--topbar-height);flex-wrap:nowrap}
 .workspace>header .brand{width:calc(var(--sidebar-width) - 24px);flex:none}
 .workspace>header nav{position:fixed;top:var(--topbar-height);left:0;bottom:0;width:var(--sidebar-width);display:flex;flex-direction:column;align-items:stretch;gap:5px;padding:18px 12px;background:var(--panel);border-right:1px solid var(--line);overflow-y:auto;overflow-x:hidden}
 .workspace>header nav a{display:flex;gap:11px;align-items:center;padding:12px;font-size:13px;border-radius:7px}
 .workspace>header nav a[aria-current=page]{box-shadow:inset 3px 0 var(--accent)}
 .workspace>header nav a::before{content:attr(data-icon);font-size:18px;line-height:1;width:22px;text-align:center;flex:none}
 .workspace>main,.workspace>footer{margin-left:var(--sidebar-width)}
 .workspace>header .sidebar-toggle{display:inline-flex;align-items:center}
 body.workspace.sidebar-collapsed{--sidebar-width:68px}
 .workspace.sidebar-collapsed .brand{width:44px}
 .workspace.sidebar-collapsed .brand span,.workspace.sidebar-collapsed nav a span{display:none}
 .workspace.sidebar-collapsed>header nav{padding:12px 8px}
 .workspace.sidebar-collapsed>header nav a{justify-content:center;padding:12px 4px}
}
@media(max-width:1250px){.workspace .dashboard-primary{grid-template-columns:minmax(0,1fr)}}
@media(max-width:1000px){.workspace>header nav{order:3;flex-basis:100%}.workspace>main{padding:16px}.workspace .dashboard-secondary{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:720px){.workspace>header{padding:8px 12px;gap:6px}.workspace>main{padding:12px}.workspace .summary-grid{gap:8px}.workspace .summary-grid .tile{padding:12px}.workspace .summary-grid .metric{font-size:23px}.workspace .dashboard-secondary{grid-template-columns:minmax(0,1fr)}.workspace section{padding:12px}.workspace .dashboard-health{gap:10px}}


/* UI-02: observable telemetry and configured topology, display only. */
.workspace .power-alert{padding:12px 16px;border:1px solid var(--line);border-left:4px solid currentColor;background:var(--panel);border-radius:9px;margin:0 0 14px}
.workspace .power-alert strong{display:block;font-size:15px}
.workspace .power-alert small{display:block;margin-top:4px}
.workspace .ups-card .panelhead:first-child{display:flex;align-items:flex-start;flex-wrap:wrap;margin:0 0 10px;gap:8px}
.workspace .ups-card .panelhead:first-child h3{font-size:18px}
.workspace .ups-card .battery-line{margin:12px 0 5px}
.workspace .ups-card .battery-line .metric{font-size:23px;font-variant-numeric:tabular-nums}
.workspace .ups-card .stats{margin:14px 0;gap:12px}
.workspace .ups-card .stats>div{min-width:0;background:var(--field);padding:10px;border-radius:7px}
.workspace .ups-card .stats small{display:block}
.workspace .ups-card .stats strong{font-size:21px;font-variant-numeric:tabular-nums}
.workspace .ups-card .stats .load-bar{margin-top:8px;height:6px}
.workspace .ups-card.warn progress{accent-color:var(--warning)}
.workspace .ups-card.critical progress{accent-color:var(--danger)}
.workspace .ups-card.warn progress::-webkit-progress-value{background:var(--warning)}
.workspace .ups-card.warn progress::-moz-progress-bar{background:var(--warning)}
.workspace .ups-card.critical progress::-webkit-progress-value{background:var(--danger)}
.workspace .ups-card.critical progress::-moz-progress-bar{background:var(--danger)}
.workspace .power-map-scroll{overflow:auto;max-height:520px;border:1px solid var(--line);border-radius:8px;background:var(--field);margin:12px 0}
.workspace .power-map{display:block;width:100%;min-width:640px;height:auto;font:13px system-ui,sans-serif}
.workspace .power-map text{fill:var(--fg)}
.workspace .power-map .map-caption{fill:var(--mut);font-size:12px}
.workspace .power-map .map-node{fill:var(--panel);stroke:var(--line);stroke-width:1.5}
.workspace .power-map .map-source{fill:var(--panel);stroke:currentColor;stroke-width:1.5}
.workspace .power-map .map-link{fill:none;stroke:currentColor;stroke-width:2;opacity:.8}
.workspace .power-map .map-link.muted{stroke-dasharray:5 5}
.workspace .map-key{display:flex;gap:16px;flex-wrap:wrap;font-size:12px;margin:8px 0}
.workspace .topology-details{margin-top:12px}
.workspace .topology .tile{min-width:120px;flex:1}
.workspace .topology .tile strong{display:block;margin-top:5px}
.workspace .operation-counts span{font-weight:600}
.workspace .operation-card .settingsrow strong{font-variant-numeric:tabular-nums}
.history-chart-grid section .history-current{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;margin:8px 0 10px}
.history-current strong{font-size:23px;font-variant-numeric:tabular-nums}
@media(max-width:720px){.workspace .ups-card .stats>div{padding:8px}.workspace .ups-card .stats strong{font-size:18px}.workspace .power-map-scroll{max-height:360px}}


/* UI-03 production workspace */
.workspace .dashboard-primary .ups-grid{grid-template-columns:minmax(0,1fr)}
.workspace .dashboard-primary .ups-card,.workspace .dashboard-primary .ups-card:only-child{display:block;padding:12px 14px}
.workspace .dashboard-primary .ups-card .panelhead:first-child{margin:0;align-items:center}
.workspace .dashboard-primary .ups-card .panelhead:last-child{margin:8px 0 0;padding:8px 0 0;border-top:1px solid var(--line)}
.workspace .dashboard-primary .ups-card .ups-metrics{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.25fr);gap:14px;align-items:center;margin:10px 0}
.workspace .dashboard-primary .ups-card .battery-line{display:block;margin:0 0 6px}
.workspace .dashboard-primary .ups-card .battery-line .metric{display:block;font-size:28px}
.workspace .dashboard-primary .ups-card .battery-meter{min-width:0}
.workspace .dashboard-primary .ups-card .stats{margin:0;padding:0 0 0 12px;border:0;border-left:1px solid var(--line);gap:6px 10px}
.workspace .dashboard-primary .ups-card .stats>div{background:none;padding:0;border-radius:0}
.workspace .dashboard-primary .ups-card .stats strong{font-size:17px}
.workspace .dashboard-primary .ups-card .stats .load-bar{margin:4px 0 0;height:4px}
.workspace .dashboard-primary #dashboard-nodes{padding:0;border:0;background:transparent}
.workspace .dashboard-primary #dashboard-nodes>.panelhead{margin-bottom:12px}
.workspace .dashboard-group{padding:10px 12px;margin:0 0 10px;border:1px solid var(--line);border-radius:8px;background:var(--panel)}
.workspace .section-links{display:flex;align-items:center;gap:7px;font-size:12px;white-space:nowrap}
.workspace .section-links button{padding:3px 5px;color:var(--accent);background:transparent;border:0}
.workspace .section-links .separator{color:var(--mut)}
.workspace .power-map .map-link.failed-read{color:var(--danger);stroke-dasharray:6 4;stroke-width:3}
.workspace .map-key .failed-read{color:var(--danger)}
.workspace .dashboard-secondary{grid-template-columns:repeat(2,minmax(0,1fr))}
.workspace .dashboard-secondary .timing-detail{grid-column:1/-1}
.workspace .dashboard-secondary .timing-detail summary{font-size:14px}
.workspace .settings-grid section h2{margin-top:0}
.workspace .settings-grid section .settingsrow{padding:7px 0}
.workspace .settings-grid section details{margin-top:8px}
.workspace .summary-grid .tile{padding:12px 14px}
.workspace .summary-grid .metric{margin-top:5px}
.workspace .power-alert.good{padding:8px 12px}
.workspace .power-alert.good small{display:none}
.workspace .dashboard-health{margin-bottom:8px}
.workspace .protection-notice{margin-bottom:10px;padding:8px 12px}
@media(min-width:1251px){.workspace .dashboard-primary{grid-template-columns:minmax(0,60fr) minmax(0,40fr)}}
@media(max-width:720px){.workspace .dashboard-secondary{grid-template-columns:minmax(0,1fr)}.workspace .dashboard-primary .ups-card .ups-metrics{gap:8px}.workspace .dashboard-primary .ups-card .stats{padding-left:8px}.workspace .dashboard-primary .ups-card .stats strong{font-size:15px}.workspace>header .right{gap:5px}.workspace>header .right button{padding:5px 6px}}
@media(max-width:360px){.workspace .dashboard-primary .ups-card .ups-metrics{grid-template-columns:minmax(0,1fr)}.workspace .dashboard-primary .ups-card .stats{border:0;padding:8px 0 0}}


/* UI-04: reviewed visual layout. Operational controls remain unchanged. */
:root{--bg:#0d1521;--panel:#172435;--field:#101c2b;--fg:#e6edf5;--mut:#94a8be;--line:#2b3c51;--accent:#59c8aa;--primary:#187c70;--sidebar-panel:#111c2b;--soft:#18333a}
:root[data-theme=light]{--bg:#edf2f6;--panel:#fff;--field:#f4f7fa;--fg:#22354b;--mut:#5b7188;--line:#d5dfe9;--accent:#137b63;--primary:#187c70;--sidebar-panel:#f9fbfd;--soft:#e6f3ef}
body.workspace{--sidebar-width:210px;--topbar-height:59px}
.workspace>header{background:var(--bg)}
.workspace>header nav{background:var(--sidebar-panel)}
.workspace>header nav a{border-radius:8px}
.workspace>header nav a[aria-current=page]{background:var(--soft)}
.workspace>main{padding-top:24px}
.workspace .toolbar{margin-bottom:14px}
.workspace .summary-grid .tile{padding:14px 16px}
.workspace .summary-grid .metric{font-variant-numeric:tabular-nums;letter-spacing:-.5px}
.workspace .dashboard-primary{gap:16px}
.workspace .dashboard-primary>div>.panelhead,.workspace .dashboard-primary #dashboard-nodes>.panelhead{min-height:32px;margin:0 0 9px;align-items:center}
.workspace .dashboard-primary .section-links{gap:8px}
.workspace .dashboard-primary .section-links button{padding:6px 10px;border:1px solid var(--line);border-radius:6px;background:var(--field)}
.workspace .dashboard-primary .ups-card,.workspace .dashboard-primary .ups-card:only-child{padding:14px 16px;border-radius:10px;container-type:inline-size;min-width:0}
.workspace .dashboard-primary .ups-card .panelhead:first-child,.workspace .dashboard-primary .ups-card:only-child .panelhead:first-child{display:flex;grid-area:auto;align-items:flex-start;margin:0 0 8px;gap:8px}
.workspace .dashboard-primary .ups-card .panelhead:first-child h3,.workspace .dashboard-primary .ups-card:only-child .panelhead:first-child h3{font-size:15px;line-height:1.4;margin:0 0 2px}
.workspace .dashboard-primary .ups-card .panelhead h3 small{font-weight:400}
.workspace .dashboard-primary .ups-card:only-child .panelhead:first-child .state{margin:0;display:inline-block}
.workspace .dashboard-primary .ups-card .ups-metrics{display:grid;grid-template-columns:minmax(0,1.05fr) minmax(0,2fr);gap:14px;align-items:center;border-block:1px solid var(--line);padding:12px 0;margin:10px 0 0}
.workspace .dashboard-primary .ups-card .battery-meter{min-width:0;grid-area:auto}
.workspace .dashboard-primary .ups-card .battery-line,.workspace .dashboard-primary .ups-card:only-child .battery-line{grid-area:auto;display:block;margin:0 0 6px}
.workspace .dashboard-primary .ups-card .battery-line .metric{font-size:27px;line-height:1.2;letter-spacing:-.6px}
.workspace .dashboard-primary .ups-card progress,.workspace .dashboard-primary .ups-card:only-child progress{grid-area:auto;width:100%;height:6px;margin:0;appearance:none;-webkit-appearance:none;border:0;border-radius:8px;background:var(--line);overflow:hidden}
.workspace .dashboard-primary .ups-card .stats,.workspace .dashboard-primary .ups-card:only-child .stats{grid-area:auto;display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px 12px;align-items:start;margin:0;padding:6px 0 6px 14px;border:0;border-left:1px solid var(--line);min-width:0}
.workspace .dashboard-primary .ups-card .stats>div{background:none;padding:0;min-width:0}
.workspace .dashboard-primary .ups-card .stats strong,.workspace .dashboard-primary .ups-card:only-child .stats strong{font-size:17px;line-height:1.3;white-space:nowrap}
.workspace .dashboard-primary .ups-card .stats .load-bar{height:5px;margin:5px 0 0}
.workspace .dashboard-primary .ups-card .panelhead:last-child,.workspace .dashboard-primary .ups-card:only-child .panelhead:last-child{grid-area:auto;border:0;margin:0;padding:10px 0 0;align-items:center}
@container(max-width:580px){.workspace .dashboard-primary .ups-card .stats,.workspace .dashboard-primary .ups-card:only-child .stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
@container(max-width:310px){.workspace .dashboard-primary .ups-card .ups-metrics{grid-template-columns:minmax(0,1fr)}.workspace .dashboard-primary .ups-card .stats,.workspace .dashboard-primary .ups-card:only-child .stats{border-left:0;border-top:1px solid var(--line);padding:8px 0 0}}
.workspace #dashboard-nodes .dashboard-group{margin:0 0 10px;padding:10px 14px;border-radius:10px}
.workspace #dashboard-nodes .dashboard-group>.panelhead{margin:0 0 5px;align-items:center;gap:6px;flex-wrap:wrap}
.workspace #dashboard-nodes .dashboard-group h3{margin:0;font-size:14px}
.workspace #dashboard-nodes .node-list{gap:0}
.workspace #dashboard-nodes .node-mini{padding:8px 0;gap:8px;min-height:0;line-height:1.3}
.workspace #dashboard-nodes .node-mini strong{font-size:13px}
.workspace #dashboard-nodes .node-mini small{font-size:11px}
.workspace #dashboard-nodes .node-mini>div:first-child{padding-left:23px;position:relative}
.workspace #dashboard-nodes .node-mini>div:first-child::before{content:"▤";position:absolute;left:2px;top:50%;transform:translateY(-50%);color:var(--mut);font-size:16px}
.workspace #dashboard-nodes .node-mini-actions button{padding:6px 9px}
.workspace #dashboard-nodes .cluster-actions{display:flex;justify-content:flex-end;margin-top:7px}
.workspace #dashboard-nodes .cluster-actions button{padding:6px 10px}
.workspace #power-topology .power-map-scroll{max-height:none;overflow-x:auto;overflow-y:hidden;background:transparent;border:0;margin:8px 0}
.workspace #power-topology .power-map{width:100%;min-width:480px;max-width:1100px;height:auto;max-height:320px;margin:0 auto;display:block}
.workspace #power-topology .power-map-scroll.large-map{max-height:520px;overflow:auto}
.workspace #power-topology .large-map .power-map{max-height:none;max-width:900px}
.workspace .power-map .map-group{fill:var(--field);stroke:var(--line);stroke-width:1}
.workspace .power-map .map-node,.workspace .power-map .map-source{fill:var(--field)}
.workspace .power-map .map-link{opacity:1}
.workspace .map-key{gap:12px;font-size:11px;margin:6px 0}
.workspace .dashboard-secondary{grid-template-columns:repeat(3,minmax(0,1fr));align-items:stretch}
.workspace .dashboard-secondary>section{margin:0;min-width:0}
.workspace .dashboard-secondary .timing-detail{grid-column:auto}
.workspace .dashboard-secondary .timing-detail details{border:0;padding:0}
.workspace .dashboard-secondary .timing-detail summary{font-size:16px}
.workspace .dashboard-secondary .timing-detail details[open] summary{margin-bottom:8px}
.workspace #dashboard>.dashboard-secondary{margin-bottom:14px}
.workspace .power-alert.good small{display:block;margin:0;font-size:11px}
.workspace .power-alert.good{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.workspace .power-alert strong{font-size:14px}
.workspace .settings-grid{align-items:start}
.workspace .settings-grid>div>section{border-radius:10px}
.workspace .settings-grid .settingsrow{padding:9px 0}
.workspace .settings-grid h2{font-size:16px}
body:not(.workspace){min-height:100dvh;display:flex;flex-direction:column}
body:not(.workspace)>main{flex:1;width:100%;display:grid;place-items:center;padding:24px}
body:not(.workspace)>header{background:var(--bg)}
body:not(.workspace) .login{width:min(100%,410px);max-width:410px;margin:0;padding:28px;border-radius:14px;box-shadow:0 18px 60px #0002}
body:not(.workspace) .login .login-brand{display:flex;align-items:center;gap:10px;margin-bottom:22px;font-size:15px;font-weight:650}
body:not(.workspace) .login .login-brand img{width:34px;height:34px}
body:not(.workspace) .login h1{font-size:24px;margin:0 0 6px}
body:not(.workspace) .login form{margin-top:18px}
body:not(.workspace) .login label{margin:10px 0;font-size:13px}
body:not(.workspace) .login input{padding:11px 12px;border-radius:7px}
body:not(.workspace) .login input:autofill{box-shadow:0 0 0 1000px var(--field) inset;-webkit-text-fill-color:var(--fg);color:var(--fg)}
body:not(.workspace) .login input:-webkit-autofill{box-shadow:0 0 0 1000px var(--field) inset;-webkit-text-fill-color:var(--fg)}
body:not(.workspace) .login button{min-height:42px;border-radius:7px;font-size:14px}
body:not(.workspace) .login p:last-child{margin:14px 0 0}
@media(max-width:1000px){.workspace .dashboard-secondary{grid-template-columns:repeat(2,minmax(0,1fr))}.workspace .dashboard-secondary .timing-detail{grid-column:1/-1}}
@media(max-width:720px){.workspace .dashboard-secondary{grid-template-columns:minmax(0,1fr)}.workspace .dashboard-primary .ups-card,.workspace .dashboard-primary .ups-card:only-child{padding:12px}.workspace #power-topology .power-map{max-height:none}.workspace #power-topology .power-map-scroll{overflow-x:auto}.workspace .power-alert.good{align-items:flex-start}.workspace .summary-grid .tile{padding:12px}}


/* UI-05: compact update dialog, optional setup and version details. */
#ui-dialog #software-update>summary{display:none}
#software-update .update-card{padding:14px;margin:0 0 10px;background:var(--field);border:1px solid var(--line);border-radius:9px}
#software-update .update-card-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
#software-update .update-card h3{margin:0 0 3px;font-size:15px}
#software-update .update-card p{margin:9px 0;font-size:13px}
#software-update .update-card form.inline{margin:0}
#software-update .update-card button{min-height:34px;white-space:nowrap}
#software-update .update-card progress{width:100%;height:7px;accent-color:var(--accent)}
#software-update .update-info{margin:9px 0 0;padding:7px 0 0;font-size:12px}
#software-update .update-info summary{font-weight:400;color:var(--mut)}
#software-update .update-auth{margin-top:8px}
#software-update .update-card:last-child{margin-bottom:0}


/* UI-06: accessible responsive operations dashboard. */
:root{font-size:16px}
.workspace>header nav a{font-size:15px;font-weight:550;gap:12px;padding:13px 12px}
.workspace>header nav a::before{display:none}
.workspace>header nav a .nav-icon{width:22px;height:22px;flex:none}
.workspace>header nav a[aria-current=page]{color:var(--accent);font-weight:700}
.workspace>header .brand img{width:36px;height:36px}
.workspace>header .brand{font-size:17px}
.workspace h1{font-size:clamp(24px,2vw,32px)}
.workspace h2{font-size:18px}
.workspace button,.workspace .section-links{font-size:13px}
.workspace .summary-grid small,.workspace small{font-size:13px}
.workspace .summary-grid .tile{padding:12px 16px}
.workspace .status-action{display:inline-flex;align-items:center;gap:8px;padding:9px 12px;border:1px solid currentColor;border-radius:7px;background:var(--field);font-weight:650;text-decoration:none;white-space:nowrap}
.workspace .status-action svg{width:18px;height:18px}
.workspace .status-action.good,.workspace .node-status.good{color:var(--accent)}
.workspace .status-action.warn,.workspace .node-status.warn{color:var(--warning)}
.workspace .status-action.critical,.workspace .node-status.critical{color:var(--danger)}
.workspace .status-action strong{font-size:12px}
.workspace .device-identity{display:flex;gap:10px;align-items:center;min-width:0}
.workspace .device-identity>div{min-width:0}
.workspace .manufacturer-mark{display:flex;align-items:center;justify-content:center;min-width:48px;height:36px;border-radius:6px;background:var(--field);border:1px solid var(--line);font-size:11px;font-weight:800;letter-spacing:.3px;padding:5px}
.workspace .manufacturer-mark.eaton{color:#2582c4}
.workspace .manufacturer-mark.apc{color:#ec5967}
.workspace .manufacturer-mark.generic{color:var(--mut)}
.workspace #dashboard-nodes .node-mini>div:first-child{padding-left:0;position:static}
.workspace #dashboard-nodes .node-mini>div:first-child::before{display:none}
.workspace #dashboard-nodes .node-mini{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.workspace #dashboard-nodes .node-mini .node-identity{display:flex;gap:9px;align-items:center;flex:1;min-width:110px}
.workspace #dashboard-nodes .node-mini .node-identity svg{width:24px;height:24px;flex:none}
.workspace #dashboard-nodes .node-mini strong{font-size:15px}
.workspace #dashboard-nodes .node-mini small{font-size:12px}
.workspace .node-status{display:inline-flex;align-items:center;gap:5px;font-size:13px;font-weight:650;white-space:nowrap}
.workspace .node-status::before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor}
.workspace .node-mini-actions{display:flex;align-items:center;gap:6px}
.workspace .power-icon{display:inline-flex;align-items:center;justify-content:center;width:34px;height:34px;padding:5px!important}
.workspace .power-icon svg{width:19px;height:19px}
.workspace .dashboard-primary .ups-card .stats,.workspace .dashboard-primary .ups-card:only-child .stats{grid-template-columns:repeat(5,minmax(0,1fr))}
.workspace .dashboard-primary .ups-card .stats strong,.workspace .dashboard-primary .ups-card:only-child .stats strong{font-size:18px}
@container(max-width:720px){.workspace .dashboard-primary .ups-card .stats,.workspace .dashboard-primary .ups-card:only-child .stats{grid-template-columns:repeat(3,minmax(0,1fr))}}
@container(max-width:420px){.workspace .dashboard-primary .ups-card .stats,.workspace .dashboard-primary .ups-card:only-child .stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
.workspace .ups-card progress[hidden]{display:none!important}
.workspace .dependency-list{display:grid;gap:8px;margin:12px 0}
.workspace .dependency-row{display:grid;grid-template-columns:minmax(100px,1fr) minmax(130px,1.4fr) minmax(130px,1.5fr);gap:10px;align-items:center;border-bottom:1px solid var(--line);padding:9px 0}
.workspace .dependency-row .dependency-feeds{margin:0}
.workspace .dependency-row small{display:block}
.workspace .dependency-row:last-child{border:0}
.workspace #power-topology .power-map-scroll{margin:4px 0}
.workspace #power-topology .power-map{max-width:1000px;max-height:300px}
.workspace #power-topology .large-map .power-map{max-height:none}
.workspace .coverage-list{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0}
.workspace .coverage-list>span{display:inline-flex;align-items:center;gap:6px;padding:5px 9px;border:1px solid var(--line);border-radius:6px}
@media(max-width:1100px){.workspace .dashboard-primary{grid-template-columns:minmax(0,1fr)}}
@media(max-width:720px){.workspace>header nav a{font-size:12px;gap:5px;padding:8px 5px}.workspace>header nav a .nav-icon{width:18px;height:18px}.workspace .status-action{padding:8px}.workspace .dependency-row{grid-template-columns:1fr;gap:4px}.workspace .dashboard-primary .ups-card .stats strong,.workspace .dashboard-primary .ups-card:only-child .stats strong{font-size:16px}.workspace #power-topology .power-map{max-height:none}}


/* UI-09: operations dashboard alignment and independent node indicators. */
.workspace #dashboard .toolbar .actions{display:flex;gap:8px;flex-wrap:wrap}
.workspace #dashboard .status-action{min-width:115px;justify-content:center;padding:7px 10px;box-shadow:inset 0 0 10px color-mix(in srgb,currentColor 12%,transparent)}
.workspace #dashboard .status-action strong[hidden]{display:none!important}
.workspace .dashboard-primary{align-items:stretch}
.workspace .dashboard-primary>div{display:flex;flex-direction:column}
.workspace .dashboard-primary #local-live-telemetry,.workspace .dashboard-primary #dashboard-nodes{flex:1}
.workspace .dashboard-primary #dashboard-nodes{display:flex;flex-direction:column}
.workspace .dashboard-primary #dashboard-nodes .dashboard-group:last-child{flex:1;margin-bottom:0}
.workspace .dashboard-primary #local-live-telemetry>.ups-card:only-child{height:100%;box-sizing:border-box}
.workspace .dashboard-sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
.workspace .node-mini-actions button:not(.power-icon),.workspace #ups td .actions button:not(.danger){min-width:64px;padding-inline:9px}
.workspace .power-map [data-map-node].good{color:var(--accent)}
.workspace .power-map [data-map-node].warn{color:var(--warning)}
.workspace .power-map [data-map-node].muted{color:var(--mut)}
.workspace .power-map [data-map-node].critical{color:var(--danger)}
.workspace .power-map [data-map-node] .map-node{stroke:currentColor;stroke-width:1.8;fill:color-mix(in srgb,var(--field) 88%,currentColor)}
.workspace .power-map [data-map-node].good .map-node{filter:drop-shadow(0 0 2px currentColor)}
/* History comparison keeps rows wide and the metric scales shared. */
.workspace .history-compare-controls{display:flex;gap:8px;align-items:end;flex-wrap:wrap;margin:10px 0}
.workspace .history-compare-controls label{min-width:110px;max-width:200px;flex:1}
.workspace .history-compare-grid{display:grid;gap:8px}
.workspace .history-compare-card{display:grid;grid-template-columns:minmax(140px,1fr) minmax(0,6fr);gap:10px;border:1px solid var(--line);border-radius:8px;padding:9px;background:var(--panel);min-width:0}
.workspace .history-compare-card[hidden]{display:none}
.workspace .history-compare-identity{min-width:0;overflow-wrap:anywhere}
.workspace .history-compare-identity h3{margin:0 0 4px;font-size:15px}
.workspace .history-compare-identity small{display:block;font-size:11px}
.workspace .history-compare-identity .history-open{display:inline-block;margin-top:5px;font-size:12px}
.workspace .history-compare-metrics{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:5px}
.workspace .history-compare-metrics .ups-management-metric{padding:5px}
.workspace .history-compare-metrics [data-compare-stats]{font-size:10px;line-height:1.3}
@media(max-width:1200px){.workspace .history-compare-metrics{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media(max-width:650px){.workspace .history-compare-card{grid-template-columns:minmax(0,1fr)}.workspace .history-compare-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}
/* UPS management: live values, bounded recorded graphs and configured dependencies. */
.workspace .ups-management-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,660px),1fr));gap:14px}
.workspace .ups-management-card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px;min-width:0}
.workspace .ups-management-head{padding-bottom:9px;border-bottom:1px solid var(--line)}
.workspace .ups-management-head h2{margin:0 0 4px}
.workspace .ups-management-body{display:grid;grid-template-columns:minmax(0,2fr) minmax(150px,1fr);gap:12px;align-items:start;margin:12px 0}
.workspace .ups-management-body h3,.workspace .ups-connected h3{font-size:13px;margin:0}
.workspace .ups-management-metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}
.workspace .ups-management-metric,.workspace .ups-detail-stat{background:var(--field);border:1px solid var(--line);border-radius:7px;padding:8px;min-width:0}
.workspace .ups-management-metric>small,.workspace .ups-detail-stat>span{display:block;color:var(--mut);font-size:12px}
.workspace .ups-management-metric>strong,.workspace .ups-detail-stat>strong{display:block;font-size:clamp(16px,1.6vw,22px);font-variant-numeric:tabular-nums}
.workspace .ups-mini-chart{height:50px;display:flex;flex-direction:column;justify-content:center;min-width:0;gap:2px}
.workspace .ups-mini-chart svg{display:block;width:100%;height:34px;color:var(--accent);overflow:visible}
.workspace .ups-mini-chart small{font-size:10px;line-height:1.15}
.workspace .ups-connected{background:var(--field);border:1px solid var(--line);border-radius:7px;padding:9px;min-width:0}
.workspace .ups-connected-group{border-top:1px solid var(--line);padding:8px 0;overflow-wrap:anywhere}
.workspace .ups-connected-group>small{display:block;color:var(--mut)}
.workspace .ups-connected-node{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:4px;padding-top:6px;font-size:12px}
.workspace .ups-connected-node .node-status{font-size:11px}
.workspace .ups-management-footer{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;border-top:1px solid var(--line);padding-top:9px}
.workspace .ups-management-footer .actions button:not(.ups-trash){min-width:64px;padding-inline:9px}
.workspace .ups-detail-panel .panelhead small{display:block}
.workspace .ups-detail-stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin:12px 0}
.workspace .ups-detail-stat progress{width:100%;height:7px}
.workspace .ups-detail-stat progress[hidden]{display:none}
.workspace .ups-detail-groups{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.workspace .ups-detail-groups section{min-width:0;padding:9px;margin:0 0 10px}
.workspace .ups-detail-groups h3{font-size:14px;margin:0 0 8px}
.workspace .ups-detail-groups strong{overflow-wrap:anywhere}
@media(max-width:650px){.workspace .ups-management-body,.workspace .ups-detail-groups{grid-template-columns:minmax(0,1fr)}.workspace .ups-management-metrics,.workspace .ups-detail-stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
/* UI-07: responsive infrastructure management, original form contracts. */
.workspace #protection .toolbar{align-items:center}
.workspace #protection .protection-page-title{margin:0}
.workspace #protection .readiness-card{padding:13px 16px;display:flex;gap:12px;align-items:flex-start}
.workspace #protection .readiness-card>.nav-icon{width:24px;height:24px;flex:none;margin-top:2px;color:var(--warning)}
.workspace #protection .readiness-card.ready>.nav-icon{color:var(--accent)}
.workspace #protection .readiness-card h2{margin:0 0 4px;font-size:16px}
.workspace #protection .readiness-card p{margin:4px 0}
.workspace #protection .readiness-card details{margin:5px 0;padding:5px 0;border:0}
.workspace #nodes .inventory-layout{display:grid;grid-template-columns:minmax(0,1.65fr) minmax(0,1fr);gap:16px;align-items:start}
.workspace #nodes .inventory-layout>*{min-width:0}
.workspace #nodes .inventory-toolbar{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.workspace #nodes .inventory-toolbar h2,.workspace #nodes .cluster-heading h2{margin:0}
.workspace #nodes #assignment-table{display:grid;gap:10px;margin:12px 0}
.workspace #nodes .inventory-node{border:1px solid var(--line);background:var(--field);border-radius:10px;padding:14px;min-width:0}
.workspace #nodes .inventory-node-header{display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap}
.workspace #nodes .inventory-node-name{display:flex;gap:10px;align-items:center;min-width:0;flex:1}
.workspace #nodes .inventory-node-name>svg{width:30px;height:30px;flex:none}
.workspace #nodes .inventory-node-name strong{font-size:16px;overflow-wrap:anywhere}
.workspace #nodes .inventory-node-name small{display:block;color:var(--mut)}
.workspace #nodes .inventory-node-header .actions{display:flex;gap:6px;flex-wrap:wrap}
.workspace #nodes .inventory-node-fields{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.3fr);gap:12px;margin-top:12px;padding-top:12px;border-top:1px solid var(--line);align-items:start}
.workspace #nodes .inventory-node-fields>*{min-width:0}
.workspace #nodes .inventory-node-fields label{margin:0}
.workspace #nodes #assignment-table select{width:100%;min-width:0}
.workspace #nodes .inventory-node-fields .inline-ups{min-width:0;margin:0;padding:9px 10px;border:1px solid var(--line);border-radius:6px;overflow-wrap:anywhere}
.workspace #nodes .inline-ups .ups-assignment{min-width:0;margin:8px 0 0}
.workspace #nodes .inventory-node-meta{display:flex;gap:8px 16px;flex-wrap:wrap;color:var(--mut);margin-top:10px;font-size:13px}
.workspace #nodes .inventory-node-enrollment{margin-top:12px;padding-top:10px;border-top:1px solid var(--line);display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap}
.workspace #nodes .inventory-node-enrollment p{margin:0;flex:1;min-width:150px;font-size:13px}
.workspace #nodes #assignment-form{display:flex;gap:12px;align-items:center;flex-wrap:wrap;padding-top:10px;border-top:1px solid var(--line)}
.workspace #nodes #assignment-form p{flex:1;min-width:160px;margin:0;font-size:13px}
.workspace #nodes .cluster-heading{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.workspace #nodes #cluster-management .cluster-card{padding:12px;margin:12px 0 0;background:var(--field)}
.workspace #nodes .cluster-card .panelhead{gap:8px;flex-wrap:wrap;margin:0 0 10px}
.workspace #nodes .cluster-card h3{font-size:16px;margin:0;overflow-wrap:anywhere}
.workspace #nodes .cluster-member{display:flex;align-items:center;gap:8px;padding:7px 0;border-top:1px solid var(--line);min-width:0}
.workspace #nodes .cluster-member>svg{width:18px;height:18px;flex:none}
.workspace #nodes .cluster-member>div{flex:1;min-width:0;overflow-wrap:anywhere}
.workspace #nodes .cluster-member small{display:block;font-size:12px}
.workspace #nodes .cluster-card details{margin:10px 0 0}
.workspace #nodes .node-maintenance{margin-top:16px}
.workspace #nodes .node-maintenance>summary{font-weight:650;font-size:15px}
.workspace #nodes .node-maintenance>section{margin-top:10px}
.workspace #nodes #actual-shutdown>p{margin:6px 0}
.workspace #nodes #actual-shutdown>label{max-width:600px}
.workspace #nodes #actual-shutdown #shutdown-open{margin-top:8px}
@media(max-width:1180px){.workspace #nodes .inventory-layout{grid-template-columns:minmax(0,1fr)}}
@media(max-width:640px){.workspace #nodes .inventory-node-fields{grid-template-columns:minmax(0,1fr)}.workspace #nodes .inventory-node{padding:11px}.workspace #nodes .inventory-node-header .actions{width:100%;justify-content:flex-end}.workspace #nodes .inventory-node-enrollment{align-items:flex-start}.workspace #nodes .inventory-toolbar .actions{flex-wrap:wrap}.workspace #nodes .cluster-heading{align-items:flex-start}}


/* UI-08: responsive history navigation and charts. */
.history-workspace{min-width:0}
.history-workspace .toolbar{align-items:center;flex-wrap:wrap;gap:12px}
.history-workspace .toolbar h1{margin:0}
.history-workspace .history-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.history-workspace .history-actions a,.history-device-card .history-open{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);background:var(--field);border-radius:7px;padding:9px 12px;font-size:13px;text-decoration:none}
.history-workspace .history-actions a:hover,.history-device-card .history-open:hover{border-color:var(--accent);color:var(--accent)}
.history-workspace .history-controls{margin-bottom:14px;padding:14px 16px}
.history-workspace .history-select{display:flex;align-items:end;gap:10px;flex-wrap:wrap;margin:0}
.history-workspace .history-select label{flex:1;min-width:0;max-width:420px;margin:0}
.history-workspace .history-select button{min-height:36px}
.history-workspace .history-ranges{margin:12px 0;gap:7px}
.history-workspace .history-ranges a{padding:9px 13px;font-size:13px}
.history-workspace .history-range-summary{display:flex;align-items:center;gap:10px;flex-wrap:wrap;color:var(--mut);font-size:13px;margin:8px 0 0}
.history-workspace .history-chart-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;margin-bottom:16px}
.history-workspace .history-chart-grid section{padding:16px;overflow:hidden}
.history-workspace .history-chart-grid h2{margin:0;font-size:17px}
.history-workspace .history-current strong{font-size:28px}
.history-workspace .history-plot{display:block;max-width:100%;height:auto;min-height:150px}
.history-workspace .history-diagnostics{margin-top:16px}
.history-workspace .history-diagnostics summary{cursor:pointer;font-weight:650}
.history-workspace .history-diagnostics p{margin:8px 0;color:var(--mut)}
.history-workspace .history-legend{display:flex;gap:16px;flex-wrap:wrap;margin:10px 0 0;font-size:13px}
.history-workspace .history-legend span{display:inline-flex;align-items:center;gap:6px}
.history-workspace .history-legend i{width:14px;height:4px;border-radius:3px;background:var(--accent)}
.history-workspace .history-legend .battery i{background:#d97706}
.history-workspace .history-legend .unknown i{background:#94a3b8}
.history-workspace .history-empty{padding:24px;min-height:100px}
.history-workspace .history-empty h2{margin-top:0}
.history-workspace .tablewrap{max-width:100%;overflow-x:auto}
#history .history-card-grid{grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr))}
#history .history-device-card{padding:16px;min-width:0}
#history .history-device-heading{display:flex;align-items:center;gap:12px;margin-bottom:12px}
#history .history-device-heading svg{width:32px;height:32px;flex:none;color:var(--accent)}
#history .history-device-heading h3{margin:0;font-size:18px}
#history .history-device-heading small{display:block;overflow-wrap:anywhere}
#history .history-device-card .history-open{color:var(--accent);font-weight:650}
@media(max-width:1050px){.history-workspace .history-chart-grid{grid-template-columns:minmax(0,1fr)}}
@media(max-width:640px){.history-workspace .history-controls,.history-workspace .history-chart-grid section{padding:12px}.history-workspace .history-select label{flex-basis:100%}.history-workspace .history-plot{min-height:0}.history-workspace .history-actions a{padding:8px}.history-workspace .history-ranges a{padding:7px 9px}}


/* Consolidated settings categories. Keep no-JS fallback accessible. */
.workspace .settings-grid{grid-template-columns:minmax(0,1fr);max-width:1100px}
.workspace .settings-grid>[hidden]{display:none!important}
.workspace .settings-jump button{min-height:36px;font-size:14px}
.workspace .settings-jump button[aria-pressed=true]{color:var(--accent);border-color:var(--accent)}


/* Protection review and readable policy fields. */
.workspace #policy .policy-readiness{align-items:center;flex-wrap:wrap}
.workspace #policy .policy-readiness>div{flex:1;min-width:160px}
.workspace #policy .policy-readiness.good>.nav-icon{color:var(--accent)}
.workspace #policy .policy-readiness p{font-weight:650}
.policy-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin:12px 0}
.policy-group{border:1px solid var(--line);border-radius:9px;padding:14px;min-width:0}
.policy-group h3{margin-top:0}
.policy-group label{display:grid;grid-template-columns:minmax(0,1fr) minmax(80px,110px);gap:12px;align-items:center;border-top:1px solid var(--line);padding:10px 0;margin:0}
.policy-group input{width:100%}
.readiness-list .settingsrow{gap:12px;flex-wrap:wrap}
.event-technical{display:flex;align-items:center;gap:8px;margin:8px 0}
.event-technical input{width:auto}
@media(max-width:800px){.policy-grid{grid-template-columns:minmax(0,1fr)}}

"""


def esc(v):
    return html.escape(str(v), quote=True)


def hidden(k, v):
    return '<input type="hidden" name="' + esc(k) + '" value="' + esc(v) + '">'


def field(k, title, value="", kind="text", required=True, placeholder=""):
    autocomplete = (
        ' autocomplete="off"'
        if k == "user"
        else (
            ' autocomplete="new-password"'
            if k in ("authpass", "privpass", "community", "new", "repeat")
            else (
                ' autocomplete="current-password"'
                if k in ("password", "current")
                else ' autocomplete="username"' if k == "username" else ""
            )
        )
    )
    return (
        "<label>"
        + esc(title)
        + '<input name="'
        + esc(k)
        + '" type="'
        + esc(kind)
        + '" value="'
        + esc(value)
        + '" placeholder="'
        + esc(placeholder)
        + '" '
        + ("required" if required else "")
        + autocomplete
        + "></label>"
    )


def select(k, title, values, chosen):
    return (
        "<label>"
        + esc(title)
        + '<select name="'
        + esc(k)
        + '">'
        + "".join(
            '<option value="'
            + esc(v)
            + '" '
            + ("selected" if v == chosen else "")
            + ">"
            + esc(t)
            + "</option>"
            for v, t in values
        )
        + "</select></label>"
    )


def check(k, title, value=False):
    return (
        '<label><input type="checkbox" name="'
        + esc(k)
        + '" value="yes" '
        + ("checked" if value else "")
        + "> "
        + esc(title)
        + "</label>"
    )


def form(csrf, action, inside, button, style="", inline=False):
    return (
        '<form method="post" action="/action" '
        + ('class="inline"' if inline else "")
        + ">"
        + hidden("csrf", csrf)
        + hidden("action", action)
        + inside
        + '<button class="'
        + esc(style)
        + '" type="submit">'
        + esc(button)
        + "</button></form>"
    )


FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<rect width="32" height="32" rx="8" fill="#132435"/>'
    '<path d="M16 3l11 4v9c0 7-11 13-11 13S5 23 5 16V7z" fill="#187d72" stroke="#69dcc4" stroke-width="1.5"/>'
    '<path d="M17 7 10 17h6l-1 8 8-12h-7z" fill="#fff"/>'
    '</svg>'
)


# UI theme schema 1: declarative presentation data only, no raw CSS, HTML or JS.
UI_THEME_RANGES = {"sidebar_width": (190, 280), "panel_gap": (8, 22),
                   "panel_padding": (12, 24), "tile_radius": (4, 16),
                   "content_padding": (16, 36), "heading_size": (22, 30),
                   "metric_size": (24, 34), "ups_column_percent": (45, 60)}
UI_THEME_PALETTES = {"default": "", "blue": ":root{--primary:#2055a0;--blue:#8ebcff}:root[data-theme=light]{--primary:#2055a0;--blue:#235fa5}",
                     "violet": ":root{--primary:#64409b;--blue:#c9b5ff}:root[data-theme=light]{--primary:#64409b;--blue:#563184}"}


def ui_theme_css(raw):
    if not isinstance(raw, bytes) or len(raw) > 4096:
        raise ValueError("Invalid UI theme size.")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate UI theme field.")
            result[key] = value
        return result
    d = json.loads(raw, object_pairs_hook=unique)
    if (not isinstance(d, dict) or set(d) != set(UI_THEME_RANGES) | {"schema", "palette"}
            or type(d["schema"]) is not int or d["schema"] != 1
            or not isinstance(d["palette"], str) or d["palette"] not in UI_THEME_PALETTES):
        raise ValueError("Unsupported UI theme schema.")
    for key, (minimum, maximum) in UI_THEME_RANGES.items():
        if type(d[key]) is not int or not minimum <= d[key] <= maximum:
            raise ValueError("UI theme setting outside bounds: " + key)
    # Fixed selectors and fixed property names; only bounded integers and
    # reviewed palettes are interpolated. Never alter critical status colors,
    # visibility, forms, authentication, button semantics or warning text.
    return (UI_THEME_PALETTES[d["palette"]]
            + f'body.workspace{{--sidebar-width:{d["sidebar_width"]}px}}'
            + f'.workspace>main{{padding-inline:{d["content_padding"]}px}}'
            + f'.workspace .grid,.workspace .dashboard-secondary{{gap:{d["panel_gap"]}px}}'
            + f'.workspace section{{padding:{d["panel_padding"]}px}}'
            + f'.workspace section,.workspace .tile{{border-radius:{d["tile_radius"]}px}}'
            + f'.workspace h1{{font-size:{d["heading_size"]}px}}'
            + f'.workspace .summary-grid .metric:not(.protection-status){{font-size:{d["metric_size"]}px}}'
            + f'@media(min-width:1251px){{.workspace .dashboard-primary{{grid-template-columns:minmax(0,{d["ups_column_percent"]}fr) minmax(0,{100-d["ups_column_percent"]}fr)}}}}'
            + '@media(max-width:720px){.workspace>main{padding-inline:12px}.workspace section{padding:12px}}'
            + 'body.workspace.sidebar-collapsed{--sidebar-width:68px}')


def installed_ui_theme_css(path=None):
    path = WCFG / "ui-theme.json" if path is None else path
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o644:
                return ""
            return ui_theme_css(stream.read(4097))
    except (OSError, ValueError, TypeError, UnicodeError):
        # Invalid local cosmetic data cannot prevent the management page from
        # rendering. The built-in reviewed presentation remains available.
        return ""


UI_ICONS = {"dashboard":"<rect x=\"3\" y=\"3\" width=\"7\" height=\"7\" rx=\"1\"/><rect x=\"14\" y=\"3\" width=\"7\" height=\"7\" rx=\"1\"/><rect x=\"3\" y=\"14\" width=\"7\" height=\"7\" rx=\"1\"/><rect x=\"14\" y=\"14\" width=\"7\" height=\"7\" rx=\"1\"/>","ups":"<rect x=\"2\" y=\"6\" width=\"18\" height=\"12\" rx=\"2\"/><path d=\"M22 10v4M11 8l-3 5h4l-1 3 5-6h-4z\"/>","nodes":"<rect x=\"3\" y=\"3\" width=\"18\" height=\"7\" rx=\"2\"/><rect x=\"3\" y=\"14\" width=\"18\" height=\"7\" rx=\"2\"/><path d=\"M7 6.5h.01M7 17.5h.01M11 6.5h6M11 17.5h6\"/>","protection":"<path d=\"M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11zM8 12l3 3 5-6\"/>","events":"<path d=\"M3 12h4l3-7 4 14 3-7h4\"/>","history":"<circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M12 7v5l4 2\"/>","settings":"<path d=\"M10 2h4l1 3 3 1 3 3-1 3 1 3-3 3-3 1-1 3h-4l-1-3-3-1-3-3 1-3-1-3 3-3 3-1z\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/>","power":"<path d=\"M12 2v10M6.4 5.6a9 9 0 1 0 11.2 0\"/>"}


def ui_icon(name):
    return '<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + UI_ICONS[name] + '</svg>'


PROXMOX_MARK = '<svg viewBox="0 0 32 32" aria-hidden="true"><path d="M3 3h8l18 26h-8z" fill="#e57000"/><path d="M21 3h8L11 29H3z" fill="currentColor"/></svg>'


def wrap(body, title="UPS Control", csrf=None):
    nav = ""
    if csrf:
        nav = (
            '<nav aria-label="Primary navigation">'
            + "".join(
                '<a href="#' + ("policy" if k == "protection" else k) + '" data-nav="' + k + '" aria-label="' + label + '" title="' + label + '">' + ui_icon(k) + '<span>' + label + "</span></a>"
                for k, label in [
                    ("dashboard", "Dashboard"),
                    ("ups", "UPS"),
                    ("nodes", "Proxmox"),
                    ("protection", "Protection"),
                    ("events", "Events"),
                    ("history", "History"),
                    ("settings", "Settings"),
                ]
            )
            + "</nav>"
        )
    right = (
        '<div class="right">' + ('<button type="button" class="primary update-launch" data-dialog="software-update">↻ Update</button>' if csrf and 'id="software-update"' in body else '') + '<button type="button" id="theme-toggle" class="theme-toggle" aria-label="Switch theme">☀ Light</button>'
        + (form(csrf, "logout", "", "Sign out", "secondary", True) if csrf else "")
        + "</div>"
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'
        + esc(title)
        + '</title><link rel="icon" type="image/svg+xml" href="/favicon.svg"><style>'
        + CSS
        + (installed_ui_theme_css() if csrf else "")
        + '</style><script src="/appearance.js"></script></head><body' + (' class="workspace"' if csrf else '') + '><header>'
        + ('<strong class="brand"><img src="/favicon.svg" alt=""><span>UPS Control <small>v1.0.11 · Workspace</small></span></strong><button type="button" class="secondary sidebar-toggle" id="sidebar-toggle" aria-label="Collapse sidebar" aria-expanded="true">☰</button>' if csrf else '<strong>◈ UPS Control <small>v1.0.11</small></strong>')
        + nav
        + right
        + "</header><main>"
        + body
        + "</main><footer><span>HTTPS · Dedicated appliance</span><span>Graceful shutdown controller</span></footer></body></html>"
    )


def login_page(error=""):
    msg = '<p class="warn">' + esc(error) + "</p>" if error else ""
    return wrap(
        '<section class="login"><div class="login-brand"><img src="/favicon.svg" alt="">UPS Control</div><h1>Sign in</h1><p class="muted">Manage your power infrastructure.</p>'
        + msg
        + '<form method="post" action="/login">'
        + field("username", "Username", "admin")
        + field("password", "Password", "", "password")
        + "<button>Sign in</button></form><p><small>Verify the TLS fingerprint shown on the VM console before signing in.</small></p></section>"
    )


def initial_password_page(csrf, error=""):
    msg = '<p class="warn">' + esc(error) + "</p>" if error else ""
    return wrap(
        '<section class="login"><h1>Set your administrator password</h1>'
        '<p>Change the initial password before accessing UPS Control. Use at least 12 characters.</p>'
        + msg
        + form(csrf, "password",
               field("new", "New password (12+ characters)", "", "password")
               + field("repeat", "Confirm new password", "", "password"),
               "Save password")
        + form(csrf, "logout", "", "Sign out", "secondary", True)
        + "</section>"
    )


def ups_form(csrf, u=None, version="3"):
    u = u or {}
    if u.get("driver")=="nut":
        return '<p class="muted">NUT monitoring-only candidate. Dedicated editing is not yet available.</p>'
    v = u.get("version", version)
    editing = bool(u)
    fields = (
        '<div class="grid">'
        + field("name", "Device name", u.get("name", ""))
        + field("ip", "UPS IPv4", u.get("ip", ""))
        + field("brand", "Brand", u.get("brand", ""), "text", False, "e.g. Eaton")
        + field(
            "location", "Location", u.get("location", ""), "text", False, "e.g. Server room / Rack A"
        )
        + "</div>"
    )
    if editing:
        fields += (
            "<small>Use the same IP to update this UPS. A different IP creates a new record.</small>"
        )
    level = u.get("level", "authPriv")
    fields += (
        '<div class="grid">'
        + select("version", "SNMP version", [("3", "v3"), ("2c", "v2c")], v)
        + select("driver","Telemetry driver",[("rfc1628","Standard UPS-MIB (default)"),("apc-powernet","APC PowerNet (candidate)"),("cyberpower","CyberPower CPS-MIB (candidate)")],u.get("driver","rfc1628"))
        + field("port", "SNMP port", u.get("port", 161), "number")
        + "</div>"
    )
    fields += '<div class="grid">' + select(
        "level", "Security level", [(k, k) for k in ["authPriv", "authNoPriv", "noAuthNoPriv"]], level
    )

    def secret(k, title):
        return field(k, title, "", "password", not editing, "Leave blank to retain" if editing else "")

    fields += (
        secret("user", "Security name")
        + select(
            "auth",
            "Authentication",
            [("SHA-256", "SHA-256"), ("SHA", "SHA"), ("MD5", "MD5 (Legacy)")],
            u.get("auth", "SHA-256"),
        )
        + secret("authpass", "Authentication passphrase")
    )
    fields += (
        select(
            "privacy",
            "Privacy encryption",
            [("AES", "AES-128"), ("DES", "DES (Legacy)")],
            u.get("privacy", "AES"),
        )
        + secret("privpass", "Privacy passphrase")
        + secret("community", "Read-only community")
        + "</div>"
    )
    fields += '<h3>UPS-specific protection thresholds</h3><p class="muted">Leave blank to inherit global policy. Explicit custom node charge/runtime limits take precedence. Zero elapsed seconds disables that UPS time trigger.</p><div class="grid">'
    for key,label in (("charge","Battery charge (%)"),("runtime","Remaining runtime (minutes)"),("max_battery_seconds","Maximum on battery (seconds)")):
        fields += field("ups_threshold_"+key,label,u.get("thresholds",{}).get(key,""),"number",False)
    fields += '</div>'
    fields += '<p class="muted">Vendor drivers require model/firmware acceptance on isolated equipment. Test the selected profile; there is no automatic fallback or automatic driver change.</p>'
    fields += '<p class="warn">Use read-only access. MD5 and DES are weak legacy algorithms. Only authPriv encrypts readings. Use isolated networks for v2c or unauthenticated SNMP.</p>'
    out = form(csrf, "save_ups", fields, "Save UPS")
    out = out.replace(
        "<button",
        '<button type="submit" name="probe" value="yes" formaction="/probe" data-local-probe="1" class="secondary">Test connection</button> <button',
        1,
    )
    out = out.replace(
        "<form ",
        f'<form data-profile="{esc(v) if editing else ""}" data-level="{esc(level)}" data-address="{esc(u.get("ip",""))}" ',
        1,
    )
    return out.replace("</form>", '<pre class="local-probe-result" hidden></pre></form>', 1)


def ups_assignment_fields(n, s, compact=False):
    selected = set(n.get("ups_ips", []))
    all_mode = not selected
    out = '<fieldset class="ups-assignment" data-ups-picker><legend>Attached UPS devices</legend>'
    out += hidden("ups_assignment", "selected")
    out += check("all_ups", "All registered UPS devices (includes future devices)", all_mode)
    for u in s.get("ups", []):
        title = " · ".join(x for x in (u["name"], u.get("brand", ""), u["ip"]) if x)
        out += check("assigned_ups_" + u["ip"], title, all_mode or u["ip"] in selected)
    if not s.get("ups"):
        out += '<p class="muted">No UPS devices configured. Add a UPS first.</p>'
    if not compact:
        out += '<p class="muted">The node dependency setting determines whether any or all attached UPS feeds must trigger; coordinated clusters shut down as a group.</p>'
    return out + '</fieldset>'


def ups_assignment_label(n, s):
    selected = n.get("ups_ips", [])
    if not selected:
        return "All UPS devices (" + n.get("ups_policy", "any").upper() + ")"
    names = {u["ip"]: u["name"] for u in s.get("ups", [])}
    return ", ".join(names.get(ip, ip) + " (" + ip + ")" for ip in selected)


def node_form(csrf, n=None, s=None):
    n = n or {}
    s = s or {}
    p = s.get("policy", POLICY)
    return form(
        csrf,
        "save_node",
        '<div class="grid">'
        + field("name", "Node name", n.get("name", ""))
        + field("ip", "Proxmox IPv4", n.get("ip", ""))
        + field("cluster", "Cluster ID / Name", n.get("cluster", ""), required=False, placeholder="Blank = standalone").replace('<input name="cluster"', '<input list="cluster-suggestions" maxlength="40" name="cluster"', 1)
        + '<p class="muted">Enter any valid ID/name or choose a suggestion. New groups start in independent mode.</p>'
        + select("policy_mode", "Automatic policy", [("global", "Global thresholds"), ("custom", "Node thresholds"), ("disabled", "Monitor only")], n.get("policy_mode", "global"))
        + select("ups_policy", "UPS dependency", [("any", "OR — any feed triggers"), ("all", "AND — all feeds trigger (redundant)")], n.get("ups_policy", "any"))
        + field("stage", "Shutdown stage (1–8; independent nodes)", n.get("stage", 1), "number")
        + field("charge", "Node battery threshold (%)", n.get("charge", p["charge"]), "number")
        + field("runtime", "Node runtime threshold (minutes)", n.get("runtime", p["runtime"]), "number")
        + "</div>" + ups_assignment_fields(n, s)
        + '<p class="muted">Custom thresholds apply only in Node thresholds mode; poll, confirmation and loss timeout are global. Saving node settings resets automatic protection to off.</p>'
        + check("late_guests", "Guest shutdown last (storage/dependency host)", n.get("late_guests", False))
        + check("local", "This physical host runs the active UPS Control VM", n.get("local", False)),
        "Save node" if n else "Save & generate script",
    )


def ui_legend():
    return '<div class="legend" aria-label="Status legend"><span class="state good">Utility / passed</span><span class="state warn">On battery / warning</span><span class="state critical">Critical / failed</span><span class="state muted">Offline / unknown</span><span class="state" style="color:var(--blue)">Testing / processing</span></div>'


def ui_button(label, ident, primary=False):
    return (
        '<button type="button" class="'
        + ("" if primary else "secondary")
        + '" data-dialog="'
        + esc(ident)
        + '">'
        + esc(label)
        + "</button>"
    )


def ui_details(ident, title, inside):
    return (
        '<details class="dialog-fallback" id="'
        + esc(ident)
        + '"><summary>'
        + esc(title)
        + "</summary>"
        + inside
        + "</details>"
    )


def ui_subnav(items):
    return (
        '<div class="subnav">'
        + "".join('<a href="#' + k + '" data-subnav="' + k + '">' + esc(v) + "</a>" for k, v in items)
        + "</div>"
    )


def ui_policy(csrf, s, monitor=False):
    p = s["policy"]
    fields = [
        ("poll", "Poll interval (seconds)"),
        ("charge", "Battery threshold (%)"),
        ("runtime", "Runtime threshold (minutes)"),
        ("confirm", "Consecutive critical readings"),
        ("loss_timeout", "Communication-loss timeout (0 = disabled)"),
        ("recovery_seconds", "Stable utility recovery (seconds; 0 = legacy two polls)"),
        ("max_battery_seconds", "Maximum time on battery (seconds; 0 = disabled)"),
        ("health_interval", "Scheduled receiver check interval (seconds; 0 = disabled)"),
        ("history_days", "UPS history retention (days; 0 = disabled)"),
    ]
    inside = '<div class="grid">' if monitor else '<div class="policy-grid">'
    for k, label in fields:
        visible = (k in ("poll", "history_days")) if monitor else (k not in ("poll", "history_days"))
        value = p.get(k, 3600 if k == "health_interval" else 0)
        if not monitor and k == "charge":
            inside += '<div class="policy-group"><h3>Shutdown thresholds</h3>'
        if not monitor and k == "loss_timeout":
            inside += '</div><div class="policy-group"><h3>Connectivity &amp; recovery</h3>'
        inside += field(k, label, value, "number") if visible else hidden(k, value)
    inside += "</div>" + ("" if monitor else "</div>")
    return form(csrf, "policy", inside, "Save settings" if monitor else "Save policy")


def ui_action_route(action, requested=""):
    allowed = {
        "test_ups_all": ("ups",),
        "test_ups": ("ups",),
        "test_node": ("nodes",),
        "refresh_nodes": ("nodes",),
        "policy": ("policy", "settings"),
    }
    if action in allowed:
        return requested if requested in allowed[action] else allowed[action][0]
    for route, actions in [
        ("nodes", ("manual_shutdown",)),
        ("dashboard", ("testing_run", "testing_history", "topology_simulation")),
        ("events", ("logs",)),
        ("ups", ("save_ups", "remove_ups")),
        ("nodes", ("save_node", "save_assignments", "remove_node", "enroll", "download_cleanup", "pin", "save_cluster", "remove_cluster", "verify_cluster")),
        ("policy", ("enable_protection", "disable_protection")),
        ("settings", ("save_management", "save_ssh", "backup", "backups", "password", "browser_update", "github_update", "ui_theme_update", "notification_test")),
    ]:
        if action in actions:
            return route
    return "dashboard"


def ui_place_feedback(out, feedback, route):
    if not feedback:
        return out
    valid = ("dashboard", "ups", "nodes", "policy", "events", "settings")
    route = route if route in valid else "dashboard"
    key = "data-subpage" if route in ("nodes", "policy") else "data-page"
    anchor = "<div " + key + '="' + route + '" id="' + route + '">'
    if out.count(anchor) != 1:
        raise ValueError("Invalid UI result destination.")
    return out.replace(
        anchor, anchor + '<div data-result-route="' + route + '">' + feedback + "</div>", 1
    )


# fmt: off
CLEANUP = zlib.decompress(base64.b64decode(b'eAEBGiXl2iMhL2Jpbi9iYXNoCnNldCAtZXUKZXhwb3J0IFBBVEg9L3Vzci9zYmluOi91c3IvYmluOi9zYmluOi9iaW4KZXhlYyAvdXNyL2Jpbi9weXRob24zIC1JIC0gPDwnUFlfQ0xFQU5VUCcKIiIiT2ZmbGluZSBQcm94bW94IGNsZWFudXAuIE9ubHkgcmVtb3ZlIGV4YWN0LCBsb2NhbGx5IHZlcmlmaWVkIGFydGlmYWN0cy4iIiIKCmltcG9ydCBiYXNlNjQsIGhhc2hsaWIsIGlwYWRkcmVzcywgb3MsIHJlLCBzdGF0LCBzdWJwcm9jZXNzCmZyb20gcGF0aGxpYiBpbXBvcnQgUGF0aAoKUk9PVCA9IFBhdGgoIi8iKQpSRUNFSVZFUlMgPSB7CiAgICAiYjI1YjY4ZGJlZWZhMWEyYmFiM2JkZWYzOWYzMmRjNjdmNDFkNzYxYzJlZGQyODhmNzE3YmU3ZWY5ZTdkYjE5OCIsCiAgICAiOWQwYjEwOTgwMTRjNWQ5Y2UxOWI4ZDFjNzliNDlhZTEyN2Q2YzhlNjM1OTIzMGM0MjJlMWYzNWFiZTNiMzY1YyIsCiAgICAiODA2NmY4NTU5YWQwYTJkNDUyNmM3OWFlNjlkOTQxYzFhYjVmODBhMzRiMzU2ZTc2ODZlNDU0YzBmYmNjZTI2MiIsCiAgICAiYjIxMjk2NzRhMTJiMTU1Y2U0Y2Q2Yzg5YmQ2MGYzYmRkZDY4NmFmZTQ0OGNkNzEwMGFhNDFhNTI1NmUxMDJjNCIsCiAgICAiOWQwYjEwOTgwMTRjNWQ5Y2UxOWI4ZDFjNzliNDlhZTEyN2Q2YzhlNjM1OTIzMGM0MjJlMWYzNWFiZTNiMzY1YyIsCn0KTEFCID0gIjNjYmUzNzUyNDViYTA5ZmVmYTVmN2NhYTlhMjA4Y2I3MzJkZjIxNTVkMTMwM2FmYjY1YjE1NjVhZDMxZjU4ZDgiCk1BVENIID0gImEwZjhiNDgxNjU1MjMxM2ZmODZhYjE1ODlmNDU1NTVhOGI4MjkzZjhlNDlkZDQwNzMzOTQ2NmQyOTIyNTE3NTIiCgoKZGVmIGluc3BlY3QocGF0aCwgZGlyZWN0b3J5PUZhbHNlKToKICAgIHAgPSBST09UCiAgICBmb3IgcGFydCBpbiBQYXRoKHBhdGgpLnBhcnRzWzE6XToKICAgICAgICBwIC89IHBhcnQKICAgICAgICBzdCA9IHAubHN0YXQoKQogICAgICAgIGlmIHN0LnN0X3VpZCBvciBzdC5zdF9tb2RlICYgMG8wMjIgb3Igc3RhdC5TX0lTTE5LKHN0LnN0X21vZGUpOgogICAgICAgICAgICByYWlzZSBWYWx1ZUVycm9yCiAgICAgICAgaWYgcCAhPSBST09UIC8gcGF0aFsxOl0gb3IgZGlyZWN0b3J5OgogICAgICAgICAgICBpZiBub3Qgc3RhdC5TX0lTRElSKHN0LnN0X21vZGUpOgogICAgICAgICAgICAgICAgcmFpc2UgVmFsdWVFcnJvcgogICAgICAgICAgICBjb250aW51ZQogICAgICAgIGlmIG5vdCBzdGF0LlNfSVNSRUcoc3Quc3RfbW9kZSkgb3Igc3Quc3RfbmxpbmsgIT0gMSBvciBzdC5zdF9zaXplID4gNjU1MzY6CiAgICAgICAgICAgIHJhaXNlIFZhbHVlRXJyb3IKICAgICAgICB3aXRoIG9zLmZkb3Blbihvcy5vcGVuKHAsIG9zLk9fUkRPTkxZIHwgb3MuT19OT0ZPTExPVyksICJyYiIpIGFzIGY6CiAgICAgICAgICAgIGlmIG5vdCBvcy5wYXRoLnNhbWVzdGF0KHN0LCBvcy5mc3RhdChmLmZpbGVubygpKSk6CiAgICAgICAgICAgICAgICByYWlzZSBWYWx1ZUVycm9yCiAgICAgICAgICAgIHJldHVybiBmLnJlYWQoNjU1MzcpCiAgICByZXR1cm4gTm9uZQoKCmRlZiB2YWxpZF9rZXkoZGF0YSwgdXNlcik6CiAgICBtID0gcmUuZnVsbG1hdGNoKAogICAgICAgIHJiJ2Zyb209IihbMC05Ll0rKSIscmVzdHJpY3QsY29tbWFuZD0iJwogICAgICAgICsgdXNlci5lbmNvZGUoKQogICAgICAgICsgcmInLXJlY2VpdmVyIiBzc2gtZWQyNTUxOSAoW0EtWmEtejAtOSsvXSspXG4nLAogICAgICAgIGRhdGEsCiAgICApCiAgICBpZiBub3QgbToKICAgICAgICByZXR1cm4gRmFsc2UKICAgIGlwYWRkcmVzcy5JUHY0QWRkcmVzcyhtWzFdLmRlY29kZSgpKQogICAgYmxvYiA9IGJhc2U2NC5iNjRkZWNvZGUobVsyXSwgdmFsaWRhdGU9VHJ1ZSkKICAgIHJldHVybiBsZW4oYmxvYikgPT0gNTEgYW5kIGJsb2Iuc3RhcnRzd2l0aChiIlwwXDBcMFx4MGJzc2gtZWQyNTUxOVwwXDBcMCAiKQoKCmRlZiBhY2NvdW50cyh1c2VyLCBob21lLCBzaGVsbCk6CiAgICBkZWYgcm93cyhuYW1lKToKICAgICAgICByZXR1cm4gW2xpbmUuc3BsaXQoIjoiKSBmb3IgbGluZSBpbiBpbnNwZWN0KCIvZXRjLyIgKyBuYW1lKS5kZWNvZGUoKS5zcGxpdGxpbmVzKCldCgogICAgdXNlcnMsIGdyb3VwcyA9IHJvd3MoInBhc3N3ZCIpLCByb3dzKCJncm91cCIpCiAgICB1ID0gW3IgZm9yIHIgaW4gdXNlcnMgaWYgclswXSA9PSB1c2VyXQogICAgZyA9IFtyIGZvciByIGluIGdyb3VwcyBpZiByWzBdID09IHVzZXJdCiAgICBpZiBnOgogICAgICAgIGdpZCA9IGdbMF1bMl0KICAgICAgICBpZiAoCiAgICAgICAgICAgIGxlbihnKSAhPSAxCiAgICAgICAgICAgIG9yIGdbMF1bMV0gIT0gIngiCiAgICAgICAgICAgIG9yIGdbMF1bM10KICAgICAgICAgICAgb3Igbm90IDAgPCBpbnQoZ2lkKSA8IDEwMDAKICAgICAgICAgICAgb3IgYW55KHJbMF0gIT0gdXNlciBhbmQgclsyXSA9PSBnaWQgZm9yIHIgaW4gZ3JvdXBzKQogICAgICAgICAgICBvciBhbnkoclswXSAhPSB1c2VyIGFuZCByWzNdID09IGdpZCBmb3IgciBpbiB1c2VycykKICAgICAgICApOgogICAgICAgICAgICByYWlzZSBWYWx1ZUVycm9yCiAgICBpZiB1OgogICAgICAgIHJvdyA9IHVbMF0KICAgICAgICBoYXNoZXMgPSBbclsxXSBmb3IgciBpbiByb3dzKCJzaGFkb3ciKSBpZiByWzBdID09IHVzZXJdCiAgICAgICAgaWYgKAogICAgICAgICAgICBsZW4odSkgIT0gMQogICAgICAgICAgICBvciBub3QgZwogICAgICAgICAgICBvciByb3dbM10gIT0gZ2lkCiAgICAgICAgICAgIG9yIHJvd1s0Ol0gIT0gWyIiLCBob21lLCBzaGVsbF0KICAgICAgICAgICAgb3Igcm93WzFdICE9ICJ4IgogICAgICAgICAgICBvciBub3QgMCA8IGludChyb3dbMl0pIDwgMTAwMAogICAgICAgICAgICBvciBzdW0oclsyXSA9PSByb3dbMl0gZm9yIHIgaW4gdXNlcnMpICE9IDEKICAgICAgICAgICAgb3IgYW55KHVzZXIgaW4gclszXS5zcGxpdCgiLCIpIGZvciByIGluIGdyb3VwcykKICAgICAgICAgICAgb3IgbGVuKGhhc2hlcykgIT0gMQogICAgICAgICAgICBvciBub3QgcmUuZnVsbG1hdGNoKCIhKyIsIGhhc2hlc1swXSkKICAgICAgICApOgogICAgICAgICAgICByYWlzZSBWYWx1ZUVycm9yCiAgICByZXR1cm4gYm9vbCh1KSwgYm9vbChnKQoKCmRlZiBpbnZlbnRvcnkoKToKICAgIHBsYW4sIG1pc3NpbmcsIGNvbmZsaWN0cyA9IHt9LCBbXSwgW10KICAgIGZvciB1c2VyLCBob21lLCBzaGVsbCBpbiAoCiAgICAgICAgKCJwdmV1cHMiLCAiL3Zhci9saWIvcHZldXBzLWhvc3QiLCAiL3Vzci9sb2NhbC9saWJleGVjL3B2ZXVwcy1yZWNlaXZlciIpLAogICAgICAgICgicHZldXBzLWxhYiIsICIvdmFyL2xpYi9wdmV1cHMtbGFiLXNzaCIsICIvdXNyL2xvY2FsL2xpYmV4ZWMvcHZldXBzLWxhYi1zaGVsbCIpLAogICAgKToKICAgICAgICBsYWIgPSB1c2VyLmVuZHN3aXRoKCItbGFiIikKICAgICAgICBydWxlID0gIi9ldGMvc3Vkb2Vycy5kLyIgKyB1c2VyCiAgICAgICAgc3NoID0gaG9tZSArICIvLnNzaCIKICAgICAgICBmaWxlcyA9IHsKICAgICAgICAgICAgcnVsZTogbGFtYmRhIGI6IGIgPT0gZiJ7dXNlcn0gQUxMPShyb290KSBOT1BBU1NXRDogL3Vzci9iaW4vc3lzdGVtY3RsIHBvd2Vyb2ZmXG4iLmVuY29kZSgpIG9yIChub3QgbGFiIGFuZCBiID09ICJwdmV1cHMgQUxMPShyb290KSBOT1BBU1NXRDogL3Vzci9iaW4vc3lzdGVtY3RsIHBvd2Vyb2ZmLCAvdXNyL2Jpbi9zeXN0ZW1kLXJ1biAtLXVuaXQ9cHZldXBzLWd1ZXN0LXN0b3Auc2VydmljZSAtLWNvbGxlY3QgLS1uby1ibG9jayAvdXNyL2Jpbi9wdmVub2RlIHN0b3BhbGwgLS1mb3JjZS1zdG9wIDAgLS10aW1lb3V0IDEyMCwgL3Vzci9iaW4vcHZlc2ggZ2V0IC9ub2Rlcy9sb2NhbGhvc3QvcWVtdSAtLW91dHB1dC1mb3JtYXQganNvbiwgL3Vzci9iaW4vcHZlc2ggZ2V0IC9ub2Rlcy9sb2NhbGhvc3QvbHhjIC0tb3V0cHV0LWZvcm1hdCBqc29uLCAvdXNyL2Jpbi9wdmVzaCBnZXQgL2NsdXN0ZXIvc3RhdHVzIC0tb3V0cHV0LWZvcm1hdCBqc29uLCAvdXNyL2Jpbi9wdmVzaCBnZXQgL2NsdXN0ZXIvaGEvcmVzb3VyY2VzIC0tb3V0cHV0LWZvcm1hdCBqc29uXG4iLmVuY29kZSgpKSwKICAgICAgICAgICAgc2hlbGw6IGxhbWJkYSBiOiBoYXNobGliLnNoYTI1NihiKS5oZXhkaWdlc3QoKSBpbiAoe0xBQn0gaWYgbGFiIGVsc2UgUkVDRUlWRVJTKSwKICAgICAgICAgICAgc3NoICsgIi9hdXRob3JpemVkX2tleXMiOiBsYW1iZGEgYjogdmFsaWRfa2V5KGIsIHVzZXIpLAogICAgICAgIH0KICAgICAgICBpZiBub3QgbGFiOgogICAgICAgICAgICBmaWxlcy51cGRhdGUoCiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgIi9ydW4vcHZldXBzLWhvc3QtYXJtZWQiOiBsYW1iZGEgYjogYiA9PSBiImFybWVkXG4iLAogICAgICAgICAgICAgICAgICAgICIvZXRjL3NzaC9zc2hkX2NvbmZpZy5kLzAwLXB2ZXVwcy5jb25mIjogbGFtYmRhIGI6IGhhc2hsaWIuc2hhMjU2KGIpLmhleGRpZ2VzdCgpCiAgICAgICAgICAgICAgICAgICAgPT0gTUFUQ0gsCiAgICAgICAgICAgICAgICAgICAgaG9tZSArICIvYXV0aG9yaXplZF9rZXlzIjogbGFtYmRhIGI6IHZhbGlkX2tleShiLCB1c2VyKSwKICAgICAgICAgICAgICAgICAgICBob21lICsgIi8ubWFuYWdlZCI6IGxhbWJkYSBiOiBiCiAgICAgICAgICAgICAgICAgICAgPT0gKHN0cihpcGFkZHJlc3MuSVB2NEFkZHJlc3MoYi5kZWNvZGUoKS5zdHJpcCgpKSkgKyAiXG4iKS5lbmNvZGUoKSwKICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgKQogICAgICAgIHN0YXJ0ID0gbGVuKGNvbmZsaWN0cykKICAgICAgICBmb3IgcGF0aCwgY2hlY2sgaW4gZmlsZXMuaXRlbXMoKToKICAgICAgICAgICAgdHJ5OgogICAgICAgICAgICAgICAgZGF0YSA9IGluc3BlY3QocGF0aCkKICAgICAgICAgICAgICAgIGlmIG5vdCBjaGVjayhkYXRhKToKICAgICAgICAgICAgICAgICAgICByYWlzZSBWYWx1ZUVycm9yCiAgICAgICAgICAgICAgICBwbGFuW3BhdGhdID0gZGF0YQogICAgICAgICAgICBleGNlcHQgRmlsZU5vdEZvdW5kRXJyb3I6CiAgICAgICAgICAgICAgICBtaXNzaW5nLmFwcGVuZChwYXRoKQogICAgICAgICAgICBleGNlcHQgKE9TRXJyb3IsIFZhbHVlRXJyb3IpOgogICAgICAgICAgICAgICAgY29uZmxpY3RzLmFwcGVuZChwYXRoKQogICAgICAgIGZvciBwYXRoIGluIChzc2gsIGhvbWUpOgogICAgICAgICAgICB0cnk6CiAgICAgICAgICAgICAgICBpbnNwZWN0KHBhdGgsIFRydWUpCiAgICAgICAgICAgICAgICBmb3IgY2hpbGQgaW4gKFJPT1QgLyBwYXRoWzE6XSkuaXRlcmRpcigpOgogICAgICAgICAgICAgICAgICAgIG5hbWUgPSBwYXRoICsgIi8iICsgY2hpbGQubmFtZQogICAgICAgICAgICAgICAgICAgIGlmIG5hbWUgbm90IGluIGZpbGVzIGFuZCBuYW1lICE9IHNzaDoKICAgICAgICAgICAgICAgICAgICAgICAgY29uZmxpY3RzLmFwcGVuZChuYW1lKQogICAgICAgICAgICAgICAgcGxhbltwYXRoXSA9IE5vbmUKICAgICAgICAgICAgZXhjZXB0IEZpbGVOb3RGb3VuZEVycm9yOgogICAgICAgICAgICAgICAgbWlzc2luZy5hcHBlbmQocGF0aCkKICAgICAgICAgICAgZXhjZXB0IChPU0Vycm9yLCBWYWx1ZUVycm9yKToKICAgICAgICAgICAgICAgIGNvbmZsaWN0cy5hcHBlbmQocGF0aCkKICAgICAgICB0cnk6CiAgICAgICAgICAgIHUsIGcgPSBhY2NvdW50cyh1c2VyLCBob21lLCBzaGVsbCkKICAgICAgICAgICAgaWYgKHUgb3IgZykgYW5kICgKICAgICAgICAgICAgICAgIGxlbihjb25mbGljdHMpICE9IHN0YXJ0IG9yIChub3QgdSBhbmQgaG9tZSBub3QgaW4gcGxhbiBhbmQgc2hlbGwgbm90IGluIHBsYW4pCiAgICAgICAgICAgICk6CiAgICAgICAgICAgICAgICByYWlzZSBWYWx1ZUVycm9yCiAgICAgICAgICAgIGZvciBraW5kLCBmb3VuZCBpbiAoKCJ1c2VyIiwgdSksICgiZ3JvdXAiLCBnKSk6CiAgICAgICAgICAgICAgICBsYWJlbCA9IGtpbmQgKyAiICIgKyB1c2VyCiAgICAgICAgICAgICAgICBpZiBmb3VuZDoKICAgICAgICAgICAgICAgICAgICBwbGFuW2xhYmVsXSA9IChob21lLCBzaGVsbCkKICAgICAgICAgICAgICAgIGVsc2U6CiAgICAgICAgICAgICAgICAgICAgbWlzc2luZy5hcHBlbmQobGFiZWwpCiAgICAgICAgZXhjZXB0IChPU0Vycm9yLCBWYWx1ZUVycm9yLCBJbmRleEVycm9yKToKICAgICAgICAgICAgY29uZmxpY3RzLmFwcGVuZCgiYWNjb3VudC9ncm91cCAiICsgdXNlcikKICAgIHJldHVybiBwbGFuLCBtaXNzaW5nLCBjb25mbGljdHMKCgpkZWYgcnVuKCphcmdzKToKICAgIHRyeToKICAgICAgICByZXR1cm4gc3VicHJvY2Vzcy5ydW4oYXJncywgdGltZW91dD0zMCwgc3RkaW49c3VicHJvY2Vzcy5ERVZOVUxMKS5yZXR1cm5jb2RlID09IDAKICAgIGV4Y2VwdCAoT1NFcnJvciwgc3VicHJvY2Vzcy5UaW1lb3V0RXhwaXJlZCk6CiAgICAgICAgcmV0dXJuIEZhbHNlCgoKZGVmIHJlcG9ydChsYWJlbCwgaXRlbXMpOgogICAgcHJpbnQobGFiZWwsICIsICIuam9pbihyZXByKHgpIGZvciB4IGluIGl0ZW1zKSBvciAibm9uZSIsIGZsdXNoPVRydWUpCgoKZGVmIGNsZWFudXAoY29uZmlybSk6CiAgICAjIE5ldmVyIHBhcnRpYWxseSByZW1vdmUgYSB2MiBvciBwcmV2aW91c2x5IG1pZ3JhdGVkIHJlY2VpdmVyLiBJdHMKICAgICMgcGVybWFuZW50IHJlcXVlc3QgaWRlbnRpdGllcyBhbmQgdHJhbnNhY3Rpb24gZXZpZGVuY2UgbXVzdCBzdXJ2aXZlLgogICAgdjJfcGF0aHMgPSAoInZhci9saWIvcHZldXBzLWhvc3QtdjIiLCAidmFyL2xpYi9wdmV1cHMtaG9zdC1taWdyYXRpb24iLAogICAgICAgICAgICAgICAgInVzci9sb2NhbC9saWJleGVjL3B2ZXVwcy1yZWNlaXZlci12Mi1yb290IikKICAgIGlmIGFueShvcy5wYXRoLmxleGlzdHMoUk9PVCAvIG5hbWUpIGZvciBuYW1lIGluIHYyX3BhdGhzKToKICAgICAgICBwcmludCgiUmVjZWl2ZXIgdjIgb3IgbWlncmF0aW9uIGV2aWRlbmNlIGRldGVjdGVkLiBObyBmaWxlcyByZW1vdmVkLiAiCiAgICAgICAgICAgICAgIlVzZSB0aGUgcmV2aWV3ZWQgcmVjZWl2ZXIgcmV0aXJlbWVudCBwcm9jZWR1cmUuIiwgZmx1c2g9VHJ1ZSkKICAgICAgICByZXR1cm4gMQogICAgcGxhbiwgbWlzc2luZywgY29uZmxpY3RzID0gaW52ZW50b3J5KCkKICAgIHJlcG9ydCgiRGV0ZWN0ZWQiLCBwbGFuKQogICAgcmVwb3J0KCJNaXNzaW5nIiwgbWlzc2luZykKICAgIHJlcG9ydCgiQ29uZmxpY3RzIiwgY29uZmxpY3RzKQogICAgaWYgcGxhbiBhbmQgbm90IGNvbmZpcm0oKToKICAgICAgICByZXBvcnQoIlByZXNlcnZlZCIsIGxpc3QocGxhbikgKyBjb25mbGljdHMpCiAgICAgICAgcmV0dXJuIDEKICAgIGlmIGludmVudG9yeSgpICE9IChwbGFuLCBtaXNzaW5nLCBjb25mbGljdHMpOgogICAgICAgIHByaW50KCJJbnZlbnRvcnkgY2hhbmdlZC4gTm90aGluZyByZW1vdmVkLiBJbnNwZWN0IGFuZCByZXRyeS4iKQogICAgICAgIHJldHVybiAxCiAgICByZW1vdmVkID0gW10KCiAgICBkZWYgcHJpb3JpdHkocGF0aCk6CiAgICAgICAgaWYgcGF0aC5zdGFydHN3aXRoKCgiL2V0Yy9zdWRvZXJzLmQvIiwgIi9ydW4vIikpOgogICAgICAgICAgICByZXR1cm4gMAogICAgICAgIGlmIHBhdGguc3RhcnRzd2l0aCgoInVzZXIgIiwgImdyb3VwICIpKToKICAgICAgICAgICAgcmV0dXJuIDIKICAgICAgICBpZiBwbGFuW3BhdGhdIGlzIE5vbmU6CiAgICAgICAgICAgIHJldHVybiAzCiAgICAgICAgcmV0dXJuIDEKCiAgICBmb3IgcGF0aCBpbiBzb3J0ZWQocGxhbiwga2V5PXByaW9yaXR5KToKICAgICAgICB0cnk6CiAgICAgICAgICAgIGlmIHBhdGguc3RhcnRzd2l0aCgoInVzZXIgIiwgImdyb3VwICIpKToKICAgICAgICAgICAgICAgIGtpbmQsIHVzZXIgPSBwYXRoLnNwbGl0KCkKICAgICAgICAgICAgICAgIHUsIGcgPSBhY2NvdW50cyh1c2VyLCAqcGxhbltwYXRoXSkKICAgICAgICAgICAgICAgIGlmIGtpbmQgPT0gInVzZXIiOgogICAgICAgICAgICAgICAgICAgIGlmIG5vdCB1IG9yIG5vdCBydW4oIi91c3Ivc2Jpbi91c2VyZGVsIiwgdXNlcik6CiAgICAgICAgICAgICAgICAgICAgICAgIHJhaXNlIFZhbHVlRXJyb3IKICAgICAgICAgICAgICAgIGVsaWYgdSBvciAoZyBhbmQgbm90IHJ1bigiL3Vzci9zYmluL2dyb3VwZGVsIiwgdXNlcikpOgogICAgICAgICAgICAgICAgICAgIHJhaXNlIFZhbHVlRXJyb3IKICAgICAgICAgICAgZWxzZToKICAgICAgICAgICAgICAgIGlmIGluc3BlY3QocGF0aCwgcGxhbltwYXRoXSBpcyBOb25lKSAhPSBwbGFuW3BhdGhdOgogICAgICAgICAgICAgICAgICAgIHJhaXNlIFZhbHVlRXJyb3IKICAgICAgICAgICAgICAgIHAgPSBST09UIC8gcGF0aFsxOl0KICAgICAgICAgICAgICAgIGlmIHBsYW5bcGF0aF0gaXMgTm9uZToKICAgICAgICAgICAgICAgICAgICBwLnJtZGlyKCkKICAgICAgICAgICAgICAgIGVsc2U6CiAgICAgICAgICAgICAgICAgICAgcC51bmxpbmsoKQogICAgICAgICAgICByZW1vdmVkLmFwcGVuZChwYXRoKQogICAgICAgIGV4Y2VwdCAoVmFsdWVFcnJvciwgT1NFcnJvciwgSW5kZXhFcnJvcik6CiAgICAgICAgICAgIGNvbmZsaWN0cy5hcHBlbmQocGF0aCkKICAgIGlmIG5vdCBydW4oIi91c3Ivc2Jpbi92aXN1ZG8iLCAiLWMiKToKICAgICAgICBjb25mbGljdHMuYXBwZW5kKCJzdWRvZXJzIHZhbGlkYXRpb24iKQogICAgaWYgbm90IHJ1bigiL3Vzci9zYmluL3NzaGQiLCAiLXQiKToKICAgICAgICBjb25mbGljdHMuYXBwZW5kKCJTU0ggdmFsaWRhdGlvbiIpCiAgICBlbGlmIGFueSh4LnN0YXJ0c3dpdGgoIi9ldGMvc3NoLyIpIGZvciB4IGluIHJlbW92ZWQpOgogICAgICAgIGlmIG5vdCBydW4oIi91c3IvYmluL3N5c3RlbWN0bCIsICJyZWxvYWQiLCAic3NoLnNlcnZpY2UiKToKICAgICAgICAgICAgY29uZmxpY3RzLmFwcGVuZCgiU1NIIHJlbG9hZCIpCiAgICByZXBvcnQoIlJlbW92ZWQiLCByZW1vdmVkKQogICAgcmVwb3J0KCJNaXNzaW5nIiwgbWlzc2luZykKICAgIHJlcG9ydCgiUHJlc2VydmVkIiwgY29uZmxpY3RzKQogICAgcmVwb3J0KCJDb25mbGljdHMgcmVxdWlyaW5nIG1hbnVhbCByZXZpZXciLCBjb25mbGljdHMpCiAgICByZXR1cm4gaW50KGJvb2woY29uZmxpY3RzKSkKCgpkZWYgY29uZmlybSgpOgogICAgcHJpbnQoIlRoaXMgcmV2b2tlcyBQVkVVUFMgc2h1dGRvd24gYWNjZXNzIG9uIFRISVMgaG9zdC4gVHlwZSBSRU1PVkUgdG8gcHJvY2VlZC4iLCBmbHVzaD1UcnVlKQogICAgd2l0aCBvcGVuKCIvZGV2L3R0eSIpIGFzIHR0eToKICAgICAgICByZXR1cm4gdHR5LnJlYWRsaW5lKCkuc3RyaXAoKSA9PSAiUkVNT1ZFIgoKCmlmIF9fbmFtZV9fID09ICJfX21haW5fXyI6CiAgICBpZiBvcy5nZXRldWlkKCkgIT0gMCBvciBub3Qgb3MuYWNjZXNzKCIvdXNyL2Jpbi9wdmV2ZXJzaW9uIiwgb3MuWF9PSyk6CiAgICAgICAgcmFpc2UgU3lzdGVtRXhpdCgiUnVuIGFzIHJvb3Qgb24gUHJveG1veC4iKQogICAgcmFpc2UgU3lzdGVtRXhpdChjbGVhbnVwKGNvbmZpcm0pKQpQWV9DTEVBTlVQCujEji0=')).decode()  # generated cleanup payload
# fmt: on


def cleanup_panel(csrf):
    command = "bash <<'PVEUPS_OFFLINE'\n" + CLEANUP + "PVEUPS_OFFLINE"
    return (
        "<section><h2>Host cleanup</h2><p>Run as root on the intended Proxmox console. Review detected files before confirming. Works offline, independently of controller removal. V2 and previously migrated receivers require the reviewed console retirement procedure; the legacy cleanup refuses their evidence.</p>"
        + '<button type="button" id="copy-cleanup">Copy cleanup command</button>'
        + form(csrf, "download_cleanup", "", "Download cleanup script", "secondary", True)
        + '<pre id="cleanup-code" class="enrollment-code" hidden>'
        + esc(command)
        + '</pre><p role="status" id="cleanup-status"></p></section>'
    )


def ui_enrollment_panel(csrf, n, result):
    a = n["ip"]
    out = (
        '<div class="enrollment-step"><h3>1. Run the connecting script</h3><p>Open the physical Proxmox root console for '
        + esc(n["name"])
        + " (<strong>"
        + esc(a)
        + '</strong>). Copy and run the complete block once. For incomplete installations use Host cleanup under Nodes, then retry.</p><p class="muted small">Detect environment → Install dependencies → Create restricted account → Verify permissions</p>'
    )
    if result.get("script"):
        script = "bash <<'PVEUPS_HOST_SCRIPT'\n" + result["script"] + "PVEUPS_HOST_SCRIPT"
        out += (
            '<div class="script-legend"><span class="syntax-command">Commands</span><span class="syntax-string">Strings / keys</span><span class="syntax-comment">Comments</span><span class="syntax-number">Numbers / IPs</span></div><div class="actions script-copy-toolbar"><button type="button" class="secondary" data-copy-enrollment>Copy entire script</button>'
            + form(csrf, "download", hidden("ip", a), "Download .sh", "secondary", True)
            + '</div><pre class="enrollment-code" id="enroll-command" tabindex="0" aria-label="Connecting script">'
            + esc(script)
            + '</pre><p id="enroll-copy-status" role="status" class="muted small"></p>'
        )
    else:
        out += (
            '<p class="warn">Node saved, but script generation did not complete. Retry generation below. Check controller routing and key permissions if it fails again.</p>'
            + form(csrf, "enroll", hidden("ip", a), "Generate connecting script", "", True)
        )
    return (
        out
        + '</div><div class="enrollment-step"><h3>2. Pin and verify</h3><p>Copy the single value line from each numbered console section into its matching field. The public key starts with ssh-ed25519; the fingerprint starts with SHA256:. Do not include headings or other text. UPS Control will test restricted SSH without powering off the host.</p></div>'
    )


def cluster_order(s):
    return sorted(s.get("clusters", {}), key=lambda n: (0, int(n), n) if n.isascii() and n.isdigit() else (1, 0, n))


def shutdown_button(target, label, enabled=True):
    return ('<button type="button" class="danger" data-shutdown-target="' + esc(target)
            + '"' + ("" if enabled else " disabled") + ">" + esc(label) + "</button>")


def cluster_form(csrf, name="", spec=None):
    if not isinstance(spec, dict):
        spec = dict(mode="independent" if spec == "independent" else "coordinated", deadline=180, reserve=60, fallback="hold", outside=False)
    fields = (hidden("name", name) if name else hidden("create", "yes")
              + field("name", "Cluster ID / Name", placeholder="HomeLab"))
    fields += select("mode", "Shutdown policy", [("coordinated", "Coordinated (guests first, then hosts)"), ("independent", "Independent nodes; native manual cluster shutdown")], spec["mode"])
    fields += field("stage", "Coordinated cluster stage (1–8)", spec.get("stage", 1), "number")
    fields += field("deadline", "Guest verification deadline (seconds; coordinated 100–240, independent 30–240)", spec.get("deadline", 180), "number")
    fields += field("reserve", "UPS remaining runtime reserve (seconds; 30–300)", spec.get("reserve", 60), "number")
    fields += select("fallback", "When deadline expires", [("hold", "Hold host poweroff; inspect guests"), ("native", "Native graceful poweroff; Proxmox may force remaining guests")], spec.get("fallback", "hold"))
    fields += check("outside", "Active controller runs outside this protected cluster; all members enrolled; no HA", spec.get("outside", False))
    fields += "<p class=\"muted\">Coordinated mode: any enabled member threshold initiates the entire cluster, including monitor-only members. Full online membership, quorum and the new receiver are checked. Guest shutdown on dependency hosts occurs last. If initial quorum or membership verification fails, no automatic coordinated shutdown is sent; Proxmox management offers explicit native emergency shutdown. Never change quorum votes.</p>"
    return form(csrf, "save_cluster", fields, "Save cluster")


def cluster_panel(csrf, s):
    out = '<section id="cluster-management"><div class="cluster-heading"><h2>Proxmox clusters</h2></div>'
    if not s.get("clusters"):
        out += '<p class="muted">No clusters configured.</p>' + ui_button("Add cluster ID", "add-cluster")
    for name in cluster_order(s):
        mode = s["clusters"][name]
        members = [n for n in s["nodes"] if n.get("cluster") == name]
        out += '<section class="cluster-card"><div class="panelhead"><h3>' + esc(name) + '</h3>'
        if members:
            out += shutdown_button("cluster:" + name, "Shut down cluster", s.get("firewall", False))
        out += '</div>'
        for n in members:
            status, tone = node_display_status(n)
            out += '<div class="cluster-member">' + PROXMOX_MARK + '<div><strong>' + esc(n["name"]) + '</strong><small>' + esc(n["ip"]) + '</small></div><span class="node-status ' + tone + '" data-node-status="' + esc(n["ip"]) + '" data-enrolled="' + ("yes" if n.get("pinned") else "no") + '" data-receiver="' + esc(n.get("receiver","unverified")) + '">' + esc(status) + '</span></div>'
        if not members:
            out += '<p class="muted">No members assigned.</p>'
        out += '<details><summary>Cluster settings</summary>' + cluster_form(csrf, name, mode)
        if members and isinstance(mode, dict) and mode.get("mode") == "coordinated":
            out += form(csrf, "verify_cluster", hidden("name", name), "Verify cluster (read-only)", "secondary", True)
        if not members:
            out += form(csrf, "remove_cluster", hidden("name", name) + check("confirm", "Confirm removal"), "Remove empty cluster", "danger")
        out += "</details></section>"
    return out + '<p class="muted small">Groups are local to UPS Control. No Corosync, quorum or HA settings are changed.</p></section>'


# BEGIN MODULE topology.py
def topology_groups(s):
    """Derive group membership and feeds from the same sanitized configuration."""
    groups = {}
    for node in s.get("nodes", []):
        groups.setdefault(node.get("cluster") or "", []).append(node)
    def key(name):
        return (1, 0, "") if not name else (0, int(name), name) if name.isascii() and name.isdigit() else (0, 0, name)
    result = []
    for name in sorted(groups, key=key):
        spec = s.get("clusters", {}).get(name, {})
        result.append(dict(name=name, mode=spec.get("mode", "independent") if isinstance(spec, dict) else "independent",
                           nodes=groups[name]))
    return result


def topology_feeds(s, n):
    selected = n.get("ups_ips", [])
    known = {u["ip"]: u for u in s.get("ups", [])}
    return [known[a] for a in selected if a in known] if selected else list(known.values())


def shutdown_preview(s):
    """Describe existing order; does not change the dispatch engine."""
    groups = topology_groups(s)
    coordinated = [g for g in groups if g["mode"] == "coordinated" and g["name"]]
    independent = [n for g in groups if g not in coordinated for n in g["nodes"] if not n.get("local")]
    controller = [n for g in groups for n in g["nodes"] if n.get("local")]
    return dict(coordinated=coordinated, independent=independent, controller=controller)
# END MODULE topology.py


def dashboard_shutdown_button(target, label, enabled):
    out = shutdown_button(target, label, enabled).replace("data-shutdown-target", "data-dashboard-shutdown", 1)
    if label == "Shutdown":
        out = out.replace('class="danger"', 'class="danger power-icon" title="Shut down this node" aria-label="Shutdown"').replace(">Shutdown</button>", ">" + ui_icon("power") + "</button>")
    return out


def node_display_status(n):
    # The existing receiver result does not distinguish all transport failures
    # from rejected verification. Do not invent live reachability.
    if not n.get("pinned"):
        return "Not connected", "critical"
    if n.get("receiver") == "live":
        return "Ready", "good"
    return "Attention", "warn"


def dashboard_nodes(s):
    out = (
        '<section id="dashboard-nodes"><div class="panelhead"><h2>Infrastructure</h2><div class="section-links">' + ui_button("ADD", "add-node") + '<span class="separator" aria-hidden="true">|</span><a href="#nodes">View All</a></div></div>'
    )
    if not s["nodes"]:
        return out + '<p class="muted">No Proxmox nodes configured.</p></section>'
    def ready(n):
        return n.get("pinned") and n.get("receiver") == "live"
    for group in topology_groups(s):
        name, nodes = group["name"], group["nodes"]
        out += '<div class="dashboard-group"><div class="panelhead"><h3>' + esc(name or "Standalone") + '</h3>'
        if name:
            out += dashboard_shutdown_button("cluster:" + name, "Shut down cluster", bool(s.get("firewall") and all(map(ready, nodes))))
        out += '</div><div class="node-list">'
        for n in nodes:
            status, tone = node_display_status(n)
            out += ('<div class="node-mini"><div class="node-identity">' + PROXMOX_MARK + '<div><strong>' + esc(n["name"])
                    + '</strong><small>' + esc(n["ip"])
                    + (' · Controller' if n.get("local") else '')
                    + '</small></div></div><span class="node-status ' + tone + '" data-node-status="' + esc(n["ip"]) + '" data-enrolled="' + ("yes" if n.get("pinned") else "no") + '" data-receiver="' + esc(n.get("receiver","unverified")) + '" title="Last receiver verification; not proof of host power">' + esc(status)
                    + '</span><div class="node-mini-actions">' + ui_button("Manage", "node-" + n["ip"])
                    + dashboard_shutdown_button(n["ip"], "Shutdown", bool(s.get("firewall") and ready(n))) + "</div></div>")
        out += '</div></div>'
    return out + '</section>'


def power_map(s):
    """Read-only diagram of configured trigger relationships, not wiring."""
    sources = s.get("ups", [])
    nodes = [n for group in topology_groups(s) for n in group["nodes"]]
    if len(sources) > 20 or len(nodes) > 40:
        return '<p class="muted">Large topology: use the complete assignment list below.</p>'
    if not sources or not nodes:
        return ""
    height = max(len(sources), len(nodes)) * 54 + 58
    def y(index, total):
        return 40 + (height - 58) // 2 + (2 * index - total + 1) * 27
    def short(value):
        return esc(value if len(value) <= 27 else value[:26] + "…")
    positions = {u["ip"]: y(i, len(sources)) for i, u in enumerate(sources)}
    out = ('<div class="power-map-scroll' + (' large-map' if max(len(sources), len(nodes)) > 8 else '') + '"><svg class="power-map" viewBox="0 0 760 ' + str(height)
           + '" role="img" aria-label="Configured UPS to node trigger feeds">'
           '<text x="16" y="21" class="map-caption">UPS sources</text><text x="482" y="21" class="map-caption">Proxmox clusters</text>')
    offset = 0
    for group in topology_groups(s):
        count = len(group["nodes"])
        if count:
            top = y(offset, len(nodes)) - 25
            bottom = y(offset + count - 1, len(nodes)) + 25
            out += '<rect class="map-group" x="476" y="' + str(top) + '" width="274" height="' + str(bottom - top) + '" rx="8"/>'
            offset += count
    for i, node in enumerate(nodes):
        dest = y(i, len(nodes))
        for feed in topology_feeds(s, node):
            start = positions.get(feed["ip"])
            if start is None:
                continue
            out += ('<path class="map-link muted" data-map-link="' + esc(feed["ip"]) + '" d="M248 ' + str(start)
                    + ' C355 ' + str(start) + ' 372 ' + str(dest) + ' 482 ' + str(dest)
                    + '"><title>' + esc(feed["name"] + " → " + node["name"]) + '</title></path>')
    for i, u in enumerate(sources):
        center = y(i, len(sources))
        out += ('<g data-map-source="' + esc(u["ip"]) + '" class="muted"><title>' + esc(u["name"]) + '</title>'
                '<rect class="map-source" x="16" y="' + str(center-21) + '" width="232" height="42" rx="6"/>'
                '<text x="26" y="' + str(center-3) + '">' + short(u["name"]) + '</text>'
                '<text class="map-caption" x="26" y="' + str(center+13) + '" data-map-status="' + esc(u["ip"]) + '">Unknown</text></g>')
    for i, node in enumerate(nodes):
        center = y(i, len(nodes))
        mode = "AND" if node.get("ups_policy", "any") == "all" else "OR"
        stage = effective_stage(s, node)
        feeds = topology_feeds(s, node)
        feed_label = "Single feed" if len(feeds) == 1 else mode + " · " + str(len(feeds)) + " feeds"
        label = (node.get("cluster") or "Standalone") + " · " + feed_label
        if node.get("local"):
            label += " · Controller"
        status, tone = node_display_status(node)
        out += ('<g data-map-node="' + esc(node["ip"]) + '" class="' + tone + '" data-enrolled="' + ("yes" if node.get("pinned") else "no") + '" data-receiver="' + esc(node.get("receiver","unverified")) + '"><title>' + esc(node["name"] + " · " + label + " · " + status + " (receiver verification)") + '</title>'
                '<rect class="map-node" x="482" y="' + str(center-21) + '" width="262" height="42" rx="6"/>'
                '<text x="492" y="' + str(center-3) + '">' + short(node["name"]) + '</text>'
                '<text class="map-caption" x="492" y="' + str(center+13) + '">' + short(label) + '</text></g>')
    return out + ('</svg></div><div class="map-key"><span class="good">━ Utility / normal reading</span>'
                  '<span class="warn">━ Battery / warning</span><span class="critical">━ Critical battery</span>'
                  '<span class="failed-read">┅ UPS read failed</span><span class="muted">┄ Unknown / unavailable</span></div>')


def power_topology(s):
    if not s.get("ups") or not s.get("nodes"):
        return ""
    out = '<section id="power-topology"><div class="panelhead"><h2>Power dependencies</h2><a href="#nodes">Manage assignments</a></div>'
    out += power_map(s) + '<details class="topology-details"><summary>Which UPS controls each device?</summary><div class="dependency-list">'
    for group in topology_groups(s):
        for node in group["nodes"]:
            feeds = topology_feeds(s, node)
            all_feeds = node.get("ups_policy", "any") == "all"
            policy = {"disabled":"Monitor only", "custom":"Custom thresholds", "global":"Default thresholds"}.get(node.get("policy_mode","global"),"Policy unknown")
            out += '<div class="dependency-row"><div><strong>' + esc(node["name"]) + '</strong><small>' + esc(group["name"] or "Standalone") + '</small></div><div class="dependency-feeds">'
            for feed in feeds:
                out += '<span class="dependency-feed muted" data-topology-feed="' + esc(feed["ip"]) + '" title="Unknown">' + esc(feed["name"]) + '</span>'
            if not feeds:
                out += '<span class="muted">No UPS assigned</span>'
            rule = "Single UPS threshold" if len(feeds) == 1 else "All assigned UPS thresholds" if all_feeds else "Any assigned UPS threshold"
            out += '</div><div>' + esc(rule) + '<small>' + esc(policy) + '</small></div></div>'
    return out + '</div><small>Monitor-only members of a coordinated cluster may still be included in group shutdown. Feed colors are observations, not authorization.</small></details><small>Lines show configured UPS relationships, not physical wiring.</small></section>'



# BEGIN MODULE stages.py
def effective_stage(config, node):
    """Stages order dispatch batches, not proof of physical shutdown."""
    if node.get("local"):
        return 9
    cluster = config.get("clusters", {}).get(node.get("cluster", ""), {})
    if isinstance(cluster, dict) and cluster.get("mode") == "coordinated":
        value = cluster.get("stage", 1)
    else:
        value = node.get("stage", 1)
    if type(value) is not int or not 1 <= value <= 8:
        raise RuntimeError("Invalid shutdown stage.")
    return value


def stage_batches(config, nodes):
    buckets = {}
    for node in nodes:
        stage = effective_stage(config, node)
        buckets.setdefault(stage, []).append(node)
    return [(stage, buckets[stage]) for stage in sorted(buckets)]
# END MODULE stages.py


def render_shutdown_preview(s):
    plan = shutdown_preview(s)
    out = '<section><h2>Shutdown order preview</h2><p class="muted">Stages run in order within a single triggered batch. Each stage waits for delivery results, not physical poweroff. Independently triggered scopes can start at different times. Failed delivery does not prevent later targets from receiving shutdown; coordinated guest barriers remain enforced. Native emergency cluster shutdown bypasses stages.</p>'
    out += '<ol class="stage-preview">'
    for stage, nodes in stage_batches(s, s.get("nodes", [])):
        title = "Controller host · last" if stage == 9 else "Stage " + str(stage)
        out += '<li><span class="stage-number" aria-hidden="true">' + str(stage) + '</span><div><strong>' + title + '</strong><div class="stage-nodes">'
        out += ''.join('<span>' + esc(n["name"]) + '</span>' for n in nodes) + '</div></div></li>'
    out += '</ol>'
    for g in plan["coordinated"]:
        normal = [n["name"] for n in g["nodes"] if not n.get("late_guests")]
        late = [n["name"] for n in g["nodes"] if n.get("late_guests")]
        out += '<div class="settingsrow"><strong>' + esc(g["name"]) + '</strong><span>Ordinary guests: ' + esc(", ".join(normal) or "None") + ' → late guests: ' + esc(", ".join(late) or "None") + ' → verified barrier → parallel poweroff</span></div>'
    if plan["independent"]:
        out += '<div class="settingsrow"><strong>Independent nodes</strong><span>' + esc(", ".join(n["name"] for n in plan["independent"])) + ' · parallel</span></div>'
    if plan["controller"]:
        out += '<div class="settingsrow"><strong>Controller host · last</strong><span>' + esc(", ".join(n["name"] for n in plan["controller"])) + '</span></div>'
    return out + '</section>'



def notification_panel(csrf, s):
    data = s.get("notifications", {})
    out = '<div data-settings-tile="notifications"><section><h2>Notifications</h2>'
    status = {"ready": "Local ingress enabled", "unavailable": "Sender unavailable", "disabled": "Disabled"}.get(data.get("state"), "Unavailable")
    out += '<div class="settingsrow"><span>Status</span><strong>' + esc(status) + '</strong></div>'
    out += '<div class="settingsrow"><span>Approved TLS endpoints</span><strong>' + esc(str(data.get("endpoints", 0))) + '</strong></div>'
    for key, label in (("queued", "Pending delivery"), ("accepted", "Accepted"), ("failed", "Failed"), ("uncertain", "Uncertain"), ("dropped", "Dropped")):
        if key in data.get("queue", {}):
            out += '<div class="settingsrow"><span>' + label + '</span><strong>' + esc(str(data["queue"][key])) + '</strong></div>'
    out += '<p class="muted">Configure email or HTTPS webhook endpoints through trusted console provisioning. No credentials are displayed. Counts reflect the retained queue/history, not physical shutdown.</p>'
    if data.get("state") == "ready":
        out += form(csrf, "notification_test", hidden("revision", s.get("revision", ""))
                    + field("current", "Current administrator password", "", "password")
                    + check("confirm", "Send a test to enabled notification destinations"), "Send notification test")
    return out + "</section></div>"


def ui_theme_update_panel(csrf, s):
    d = s.get("ui_theme_update", {})
    state = d.get("state", "unavailable")
    messages = {"unavailable": "Setup required", "idle": "Ready to update",
                "queued": "Queued…", "checking": "Checking for updates…",
                "downloading": "Downloading…", "verifying": "Verifying…",
                "backing_up": "Creating recovery backup…", "installing": "Installing…",
                "validating": "Validating installation…", "rolling_back": "Restoring previous UI…",
                "applied": "UI updated", "rolled_back": "Update failed — previous appearance restored.",
                "unchanged": "Already up to date", "failed": "Update failed — retry or inspect the console."}
    state = state if state in messages else "unavailable"
    pending = state in UI_FETCH_PENDING
    out = ('<section class="update-card"><div class="update-card-head"><div><h3>Interface update</h3>'
           '<small class="muted">Appearance only · No service restart</small></div>'
           + (form(csrf, "ui_theme_update", hidden("revision", s.get("revision", "")), "Update UI", "primary", True)
              if state != "unavailable" and not pending else '<button disabled type="button">Update UI</button>')
           + '</div><p id="ui-update-state" data-state="' + esc(state) + '" role="status">' + esc(messages[state]) + '</p>'
           '<progress id="ui-update-progress" aria-label="UI update progress"' + ('' if pending else ' hidden') + '></progress>'
           '<details class="update-info"><summary>' + ('Setup instructions' if state == "unavailable" else 'Version details') + '</summary>'
           '<div class="settingsrow"><span>Installed UI revision</span><strong id="ui-installed">'
           + esc((d.get("installed") or "")[:12] or "Built-in / local") + '</strong></div>'
           '<div class="settingsrow"><span>Available / last checked</span><strong id="ui-available">'
           + esc((d.get("available") or "")[:12] or "Not checked") + '</strong></div>')
    if state == "unavailable":
        out += '<p class="muted">On the trusted VM console, temporarily disable automatic protection and run once:</p><pre>sudo python3 -I /usr/local/libexec/pveups-web.py provision-ui-update</pre><p class="muted">Review and re-enable protection afterward.</p>'
    out += '<p class="muted">Verified production theme data from GitHub main. No application code or protection changes.</p></details></section>'
    return out


def browser_update_panel(csrf, s):
    update = s.get("browser_update", {})
    state = update.get("state")
    out = ('<section class="update-card"><div class="update-card-head"><div><h3>Application update (signed)</h3>'
           '<small class="muted">Installed: v1.0.11</small></div>')
    if state == "ready":
        out += '</div><p>Version ' + esc(update["version"]) + ' ready to install.</p>'
        out += '<details class="update-auth"><summary>Update application</summary><p>Install the verified release? Monitoring may restart. Enabled protection pauses until all safety checks pass. Disabled protection stays off.</p>' + form(csrf, "browser_update", hidden("revision", s.get("revision", "")) + hidden("candidate", update["candidate"])
                          + field("current", "Current administrator password", "", "password")
                          + hidden("confirm", "yes"), "Confirm and update", "primary") + '</details>'
    else:
        out += '<button disabled type="button">Update application</button></div>'
        if state == "applied":
            out += '<p role="status">' + esc(update["outcome"]) + '</p>'
        elif state == "queued":
            out += '<p>Update in progress. Reconnect after maintenance.</p>'
        elif state == "inspect_console":
            out += '<p class="warn">Maintenance requires console inspection.</p>'
        else:
            out += '<p class="muted">No signed release staged.</p>'
    out += '<details class="update-info"><summary>Update requirements</summary><p class="muted">Only independently signed, console-staged releases are accepted here. The browser cannot supply code, URLs or signing keys. Provision the maintenance service and owner public key from the trusted console.</p><p>Installed revision: ' + esc((s.get("application_revision") or "")[:12] or "Unknown") + '</p>'
    if state == "ready":
        out += '<p class="muted">Commit: ' + esc(update["commit"][:12]) + ' · Sequence: ' + esc(str(update["sequence"])) + '</p>'
    return out + '</details></section>'


HISTORY_RANGE_OPTIONS = ((1,"1 hour"),(6,"6 hours"),(24,"24 hours"),(168,"7 days"),
                         (336,"14 days"),(720,"30 days"),(2160,"90 days"))


def history_range_links(address, selected=None, timeline=False):
    route = "/pveups-history-events" if timeline else "/pveups-history-view"
    out = '<div class="history-ranges" role="navigation" aria-label="History range">'
    for hours, label in HISTORY_RANGE_OPTIONS:
        query = urllib.parse.urlencode(dict(ip=address, hours=hours))
        current = ' aria-current="page"' if hours == selected else ''
        out += '<a href="' + route + '?' + esc(query) + '"' + current + '>' + label + '</a>'
    return out + '</div>'


def history_workspace(body, title, csrf=None):
    # Separate read-only routes must link back to the main workspace.
    page = wrap('<div class="history-workspace">' + body + '</div>', title, csrf)
    if csrf:
        page = page.replace('<a href="#', '<a href="/#')
        page = page.replace('data-nav="history"', 'data-nav="history" aria-current="page"', 1)
    return page.replace('</head>', '<script src="/history.js" defer></script></head>', 1)


def history_device_select(address, hours, ups, timeline=False):
    choices = [(u["ip"], u["name"] + " · " + u["ip"]) for u in ups]
    if address not in {a for a, _ in choices}:
        choices.append((address, address))
    route = "/pveups-history-events" if timeline else "/pveups-history-view"
    return ('<form class="history-select" method="get" action="' + route + '">'
            + select("ip", "UPS device", choices, address)
            + hidden("hours", str(hours)) + '<button type="submit">View history</button></form>')


def history_page(data, hours, csrf=None, ups=()):
    import datetime
    def utc(at):
        return datetime.datetime.fromtimestamp(at, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    query = urllib.parse.urlencode(dict(ip=data["address"],hours=hours))
    name = next((u["name"] for u in ups if u["ip"] == data["address"]), data["address"])
    out = '<div class="toolbar"><h1>UPS history</h1><div class="history-actions"><a href="/#history">Back to history</a><a href="/pveups-history?' + esc(query) + '">Export CSV</a><a href="/pveups-history-events?' + esc(query) + '">Recorded timeline</a></div></div>'
    out += '<section class="history-controls">' + history_device_select(data["address"], hours, ups)
    out += history_range_links(data["address"], hours)
    out += '<div class="history-range-summary"><strong>' + esc(name) + '</strong><span>' + esc(utc(data["start"])) + ' — ' + esc(utc(data["end"])) + '</span></div>'
    if data["rows"]:
        out += '<div id="history-zoom" class="history-zoom-controls" data-start="' + str(data["start"]) + '" data-end="' + str(data["end"]) + '" hidden>'
        out += '<label>Zoom<select id="history-scale"><option value="1">Full range</option><option value="2">2×</option><option value="4">4×</option><option value="8">8×</option></select></label>'
        out += '<label class="history-pan">Position<input id="history-pan" type="range" min="0" max="1000" value="1000" disabled></label>'
        out += '<button type="button" id="history-reset" class="secondary">Reset zoom</button></div><p class="history-viewport muted" id="history-viewport" role="status"></p>'
        out += '<div class="history-legend"><span><i></i>Observed value</span><span class="battery"><i></i>On battery</span><span class="unknown"><i></i>Unknown reading</span></div>'
        out += '<small>Blank sections indicate missing data. Longer ranges may contain downsampled observations.</small>'
    out += '</section>'
    if not data["rows"]:
        out += '<section class="history-empty"><h2>No samples in this window</h2><p>Try a different time range or check whether UPS monitoring and history recording are enabled.</p><a href="/#settings">Open settings</a></section>'
    else:
        out += '<div class="history-chart-grid">'
        for index,title,maximum,unit in ((2,"Battery charge (%)",100,"%"),(3,"Runtime (minutes)",max(10,max((r[3] or 0 for r in data["rows"]),default=0))," min"),(4,"Load (%)",max(100,max((r[4] or 0 for r in data["rows"]),default=0)),"%"),(5,"Input voltage (V)",max(250,max((r[5] or 0 for r in data["rows"]),default=0))," V")):
            latest = next((row for row in reversed(data["rows"]) if row[index] is not None), None)
            summary = ('<div class="history-current"><strong>' + esc(str(latest[index]) + unit) + '</strong><small>Latest available sample · ' + esc(utc(latest[0])) + '</small></div>') if latest else '<p class="muted">No observed samples for this metric.</p>'
            out += '<section><h2>' + title + '</h2>' + summary + history_svg(data,index,maximum,title) + '</section>'
        out += '</div>'
    out += history_power_panel(data,query)
    diag = data.get("diagnostics")
    if diag:
        oldest = utc(diag["address_oldest"]) if diag["address_oldest"] is not None else "None"
        shared_oldest = utc(diag["oldest"]) if diag["oldest"] is not None else "None"
        estimate = ("{:.2f} days".format(diag["estimated_days"]) if diag["estimated_days"] is not None else "Insufficient recent samples")
        dropped = str(diag["dropped_session"]) if diag["dropped_session"] is not None else "Unavailable"
        out += '<section class="history-diagnostics"><details><summary>History storage and retention</summary>'
        out += '<p>Configured retention: ' + esc(str(diag["configured_days"])) + ' days · Shared samples: ' + esc(format(diag["total_rows"], ",")) + ' / ' + esc(format(diag["max_rows"], ",")) + '</p>'
        out += '<p>Oldest sample for this UPS: ' + esc(oldest) + ' · Oldest across all UPS devices: ' + esc(shared_oldest) + '</p>'
        out += '<p>Estimated retention: ' + esc(estimate) + ' · Dropped samples (current monitor session): ' + esc(dropped) + '</p></details></section>'
    return history_workspace(out,"UPS history",csrf)


def history_events_page(data,hours,csrf=None,ups=()):
    import datetime
    def utc(at):
        return datetime.datetime.fromtimestamp(at,datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    query=urllib.parse.urlencode(dict(ip=data["address"],hours=hours))
    out='<div class="toolbar"><h1>Recorded power timeline</h1><div class="history-actions"><a href="/#history">Back to history</a><a href="/pveups-history-view?'+esc(query)+'">Back to graphs</a></div></div><section class="history-controls">'
    out+=history_device_select(data["address"],hours,ups,timeline=True)
    out+=history_range_links(data["address"],hours,timeline=True)
    out+='<p>'+esc(utc(data["start"]))+' — '+esc(utc(data["end"]))+'</p><p class="muted">Retained observations, not exact outage start/end times or a replay of shutdown decisions. Data gaps and unavailable readings do not prove recovery.</p>'
    if data["truncated"]:
        out+='<p class="warn">First 512 recorded changes shown. Use a shorter history range for more detail.</p>'
    if not data["events"]:
        return history_workspace(out+'<p>No observations in this range.</p></section>',"Recorded power timeline",csrf)
    out+='</section><section><div class="tablewrap"><table><thead><tr><th>Observed at</th><th>Observation</th><th>Power</th><th>Charge</th><th>Runtime</th></tr></thead><tbody>'
    for row in data["events"]:
        at,source,charge,runtime,previous,previous_source=row
        out+='<tr><td>'+esc(utc(at))+'</td><td>'+esc(history_event_label(row))+'</td><td>'+esc(source)+'</td><td>'+esc("—" if charge is None else str(charge)+"%")+'</td><td>'+esc("—" if runtime is None else str(runtime)+" min")+'</td></tr>'
    return history_workspace(out+'</tbody></table></div></section>',"Recorded power timeline",csrf)


def incident_time(at):
    import datetime
    if type(at) not in (int,float) or not 0<=at<=253402300799:
        return '<span class="muted">Time unknown</span>'
    try:
        label = datetime.datetime.fromtimestamp(at,datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, OverflowError, OSError):
        return '<span class="muted">Time unknown</span>'
    return '<time data-incident-epoch="' + esc(str(at)) + '">' + esc(label) + '</time>'


def incident_delivery_cards(record, names=None):
    names = names or {}
    states = {
        "accepted": ("Request accepted", "good"),
        "readiness_failed": ("Not sent — receiver unavailable", "critical"),
        "not_sent": ("Not sent", "warn"),
        "expired": ("Not sent — deadline expired", "warn"),
        "preflight_failed": ("Not sent — preflight failed", "critical"),
        "guest_barrier_failed": ("Host poweroff not sent — guest barrier", "critical"),
        "uncertain": ("Delivery uncertain", "warn"),
        "dispatching": ("Dispatch recorded — unconfirmed", "warn"),
    }
    delivery = record.get("delivery")
    if not isinstance(delivery,dict) or not delivery:
        return '<p class="muted">No per-node delivery evidence recorded.</p>'
    out = '<div class="incident-node-grid">'
    for address, target in list(delivery.items())[:32]:
        if not isinstance(target,dict):
            continue
        state = target.get("state")
        label,tone = states.get(state,("Delivery status unknown","muted")) if isinstance(state,str) else ("Delivery status unknown","muted")
        name = names.get(address,address)
        out += ('<article class="incident-node"><div><strong>' + esc(name) + '</strong><small>'
                + esc(address) + '</small></div><span class="state ' + tone + '">' + label + '</span>')
        if type(target.get("attempt")) is int and 1<=target["attempt"]<=2:
            out += '<small>Attempt ' + str(target["attempt"]) + '</small>'
        if state=="accepted":
            out += '<small class="muted">Physical poweroff unverified</small>'
        if isinstance(target.get("result"),str):
            out += '<details><summary>Recorded response</summary><pre>' + esc(target["result"]) + '</pre></details>'
        out += '</article>'
    return out + '</div>'


def incident_cards(s):
    raw = s.get("incident")
    names = {n["ip"]:n["name"] for n in s.get("nodes",[]) if isinstance(n,dict) and "ip" in n and "name" in n}
    if raw in (None,"null",""):
        return '<p class="muted">No incident recorded.</p>'
    try:
        data = json.loads(raw)
        if not isinstance(data,dict) or not isinstance(data.get("history"),list):
            raise ValueError("Invalid incident history.")
    except (ValueError,TypeError):
        return '<p class="warn">Recorded incident history unavailable.</p>'
    recent = [r for r in data["history"][-20:] if isinstance(r,dict)]
    current = data.get("current")
    if isinstance(current,dict) and not any(current.get("incident_id") and r.get("incident_id")==current["incident_id"] for r in recent):
        recent.append(current)
    out = '<p class="muted">Recent recorded decisions. Acceptance is not confirmation of physical poweroff. Node names reflect current inventory; addresses and delivery results are recorded evidence.</p>'
    if not recent:
        out += '<p class="muted">No incident recorded.</p>'
    for record in reversed(recent):
        identity = record.get("incident_id")
        link = isinstance(identity,str) and re.fullmatch(r"[0-9a-f]{32}",identity)
        out += '<article class="incident-card"><div class="panelhead"><h3>Shutdown decision' + (' · '+identity[:12] if link else '') + '</h3>' + incident_time(record.get("at")) + '</div>'
        reasons = record.get("reasons")
        if isinstance(reasons,list) and reasons:
            out += '<div class="incident-reasons"><strong>Recorded triggers</strong><ul>' + ''.join('<li>'+esc(reason)+'</li>' for reason in reasons[:32] if isinstance(reason,str)) + '</ul></div>'
        out += incident_delivery_cards(record,names)
        if link:
            out += '<a href="/pveups-incident-view?id='+identity+'">Decision evidence</a>'
        out += '</article>'
    return out + '<details class="event-raw"><summary>Raw incident JSON</summary><button type="button" class="secondary" data-event-copy="incident-raw">Copy JSON</button><pre id="incident-raw">' + esc(raw) + '</pre></details>'


def incident_detail_links(s):
    try:
        recent = json.loads(s.get("incident", ""))["history"][-20:]
    except (ValueError, TypeError, KeyError):
        return ""
    links = []
    for record in reversed(recent):
        identity = record.get("incident_id") if isinstance(record, dict) else None
        if isinstance(identity, str) and re.fullmatch(r"[0-9a-f]{32}", identity):
            links.append('<li><a href="/pveups-incident-view?id='+identity+'">Decision '+identity[:12]+'</a></li>')
    return '<p class="muted">Recent recorded decisions · read-only evidence</p><ul>'+''.join(links)+'</ul>' if links else ""


def incident_detail_page(data):
    detail = json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False)
    notice = ('No decision-time observation was captured for this incident.' if data.get("observation") is None else
              'Decision-time observations and admitted delivery states. Planned targets may differ from admitted targets. '
              'Offsets are relative to decision time, not a live countdown. Missing readings are unknown.')
    return wrap('<div class="toolbar"><h1>Recorded shutdown decision</h1><a href="/#events">Back to events</a></div><section>'
                +'<p class="muted">Read-only evidence, not a re-execution or complete reconstruction of the outage. '+esc(notice)
                +'</p>'+incident_time(data.get("at"))+incident_delivery_cards(data)
                +'<details class="event-raw"><summary>Technical evidence (JSON)</summary><pre>'+esc(detail)+'</pre></details></section>', "Recorded shutdown decision")


UPS_TILE_METRICS = (("charge", "Battery charge"), ("runtime", "Runtime"),
                    ("load", "Output load"), ("watts", "Measured output power"),
                    ("input", "Input voltage"), ("output", "Output voltage"))


def ups_connected_infrastructure(s, address):
    """Configured trigger assignments, not discovered physical cabling."""
    groups = []
    for group in topology_groups(s):
        members = [n for n in group["nodes"]
                   if address in {u["ip"] for u in topology_feeds(s, n)}]
        if not members:
            continue
        group_name = group["name"] or "Standalone"
        body = '<div class="ups-connected-group"><strong>' + esc(group_name) + '</strong><small>' + str(len(members)) + (' node' if len(members) == 1 else ' nodes') + '</small>'
        for n in members:
            label, tone = node_display_status(n)
            body += ('<div class="ups-connected-node"><span>' + esc(n["name"]) + '</span>'
                     '<span class="node-status ' + tone + '" data-node-status="' + esc(n["ip"])
                     + '" data-enrolled="' + ("yes" if n.get("pinned") else "no")
                     + '" data-receiver="' + esc(n.get("receiver", "unverified"))
                     + '" title="Receiver verification, not physical power">' + esc(label) + '</span></div>')
        groups.append(body + '</div>')
    return ('<div class="ups-connected"><div class="panelhead"><h3>Connected infrastructure</h3>'
            '<a href="#nodes">Manage</a></div>'
            + (''.join(groups) if groups else '<p class="muted">No configured node assignments.</p>')
            + '<small class="muted">Configured UPS dependencies</small></div>')


def ups_management_card(csrf, s, u):
    address = u["ip"]
    suffix = esc(address)
    recorded = bool(s.get("policy", {}).get("history_days"))
    query = urllib.parse.urlencode(dict(ip=address, hours=24))
    out = ('<article class="ups-management-card" id="row-' + suffix
           + '" data-ups-preview="' + suffix + '" data-history-enabled="' + ("yes" if recorded else "no") + '">'
           '<div class="panelhead ups-management-head"><div><h2>' + esc(u["name"]) + '</h2>'
           '<small>' + esc(" · ".join(str(x) for x in (u.get("brand"), address, u.get("location")) if x))
           + '</small></div><span class="state muted" data-reading="state">Waiting for readings</span></div>'
           '<div class="ups-management-body"><div><div class="panelhead"><h3>Measurements</h3>'
           '<small>Last 24 hours</small></div><div class="ups-management-metrics">')
    for key, label in UPS_TILE_METRICS:
        initial = "Loading recorded samples…" if recorded else "History disabled"
        out += ('<div class="ups-management-metric"><small>' + label + '</small><strong data-reading="'
                + key + '">—</strong><div class="ups-mini-chart" data-mini-metric="' + key + '">'
                '<small class="muted">' + initial + '</small></div></div>')
    out += '</div></div>' + ups_connected_infrastructure(s, address) + '</div>'
    out += '<div class="ups-management-footer"><a href="/pveups-history-view?' + esc(query) + '">Full history</a>' if recorded else '<div class="ups-management-footer"><small class="muted">History disabled</small>'
    out += ('<div class="actions">' + ui_button("Details", "details-" + address)
            + ui_button("Edit", "edit-" + address)
            + '<button type="button" class="ups-trash" data-dialog="remove-' + suffix
            + '" title="Remove UPS" aria-label="Remove UPS"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18M8 6V4h8v2M5 6l1 15h12l1-15M10 10v7M14 10v7"/></svg></button></div></div></article>')
    return out


def ups_details_panel(u, s):
    suffix = esc(u["ip"])
    def value(key, label, metric=False):
        return ('<div class="' + ("ups-detail-stat" if metric else "settingsrow") + '"><span>'
                + label + '</span><strong id="detail-' + suffix + '-' + key + '">—</strong>'
                + ('<progress hidden max="100" id="detail-' + suffix + '-' + key + '-meter" aria-label="' + label + '"></progress>' if metric and key in ("charge","load") else '')
                + '</div>')
    out = ('<div class="ups-detail-panel"><div class="panelhead"><div><strong>'
           + esc(u["name"]) + '</strong><small>' + esc(" · ".join(str(x) for x in (u.get("brand"), u["ip"], u.get("location")) if x))
           + '</small></div><strong class="state muted" id="detail-' + suffix + '-state">Waiting for readings</strong></div>'
           '<div class="ups-detail-stats">'
           + ''.join(value(k, label, True) for k, label in UPS_TILE_METRICS[:4]) + '</div>'
           '<div class="ups-detail-groups"><section><h3>Electrical and telemetry</h3>'
           + ''.join(value(k, label) for k, label in (("input","Input voltage"),("output","Output voltage"),("seconds","Seconds on battery"),("query","Last query")))
           + '</section><section><h3>Device and security</h3>')
    for label, data in (("IP address", u["ip"]), ("Brand", u.get("brand") or "Not set"), ("Location", u.get("location") or "Not set")):
        out += '<div class="settingsrow"><span>' + label + '</span><strong>' + esc(data) + '</strong></div>'
    security = ("NUT · monitoring only" if u.get("driver") == "nut" else
                "SNMP v" + str(u.get("version","—")) + (" · " + str(u.get("level","authPriv")) if u.get("version") == "3" else "") + " · UDP " + str(u.get("port",161)))
    out += '<div class="settingsrow"><span>Connection</span><strong>' + esc(security) + '</strong></div></section></div>'
    return out + ups_connected_infrastructure(s, u["ip"]) + '</div>'


def history_panel(s):
    out = '<div data-page="history" id="history"><div class="toolbar"><h1>UPS history</h1></div>'
    days = s.get("policy", {}).get("history_days", 0)
    if not days:
        return out + '<section class="history-empty"><h2>History recording is disabled</h2><p>Set history retention in Monitoring preferences to begin collecting samples.</p><a href="#settings">Open settings</a></section></div>'
    out += '<section class="history-comparison"><div class="panelhead"><h2>Compare UPS devices</h2><small>Retention: ' + esc(str(days)) + ' days</small></div>'
    clusters = sorted({n.get("cluster") or "Standalone" for n in s.get("nodes",[])})
    locations = sorted({u.get("location") or "Not set" for u in s.get("ups",[])})
    out += '<div class="history-compare-controls"><label>Range<select id="history-compare-range">' + ''.join('<option value="' + str(hours) + '"' + (' selected' if hours==24 else '') + '>' + label + '</option>' for hours,label in HISTORY_RANGE_OPTIONS if hours<=336) + '</select></label>'
    out += '<label>Sort<select id="history-compare-sort"><option value="name">Name</option><option value="location">Location</option><option value="cluster">Cluster</option></select></label>'
    for ident,label,options in (("location","Location",locations),("cluster","Cluster",clusters)):
        out += '<label>' + label + '<select id="history-compare-' + ident + '"><option value="">All</option>' + ''.join('<option>' + esc(option) + '</option>' for option in options) + '</select></label>'
    out += '<button type="button" id="history-compare-refresh" class="secondary">Refresh</button></div><p class="muted small" id="history-compare-status" role="status">Recorded samples · common scales · missing values are gaps.</p><div class="history-compare-grid" id="history-compare-grid">'
    for u in sorted(s.get("ups",[]),key=lambda x:x["name"].casefold()):
        query = urllib.parse.urlencode(dict(ip=u["ip"],hours=24))
        assigned = sorted({n.get("cluster") or "Standalone" for n in s.get("nodes",[]) if u["ip"] in {feed["ip"] for feed in topology_feeds(s,n)}})
        out += ('<article class="history-compare-card" data-compare-ip="' + esc(u["ip"])
                + '" data-name="' + esc(u["name"]) + '" data-location="' + esc(u.get("location") or "Not set")
                + '" data-clusters="' + esc(json.dumps(assigned)) + '"><div class="history-compare-identity"><h3>' + esc(u["name"])
                + '</h3><small>' + esc(u["ip"]) + '</small><small>' + esc(u.get("location") or "Not set") + '</small><small>'
                + esc(", ".join(assigned) or "No assigned nodes") + '</small><a class="history-open" href="/pveups-history-view?' + esc(query) + '">24 hours</a></div><div class="history-compare-metrics">')
        for key,label in UPS_TILE_METRICS:
            out += '<div class="ups-management-metric"><small>' + label + '</small><div class="ups-mini-chart" data-mini-metric="' + key + '"><small class="muted">Loading recorded samples…</small></div><small data-compare-stats="' + key + '">—</small></div>'
        out += '</div></article>'
    if not s.get("ups"):
        out += '<p class="muted">No UPS devices configured. <a href="#ups">Add a UPS</a>.</p>'
    return out + '</div></section></div>'



def dashboard(csrf, s, msg="", error=False, result=None, page="dashboard"):
    enabled = s.get("protection", False) and s["monitor"] and s["firewall"]
    issues = missing(s)
    out = ""
    msg, _, technical = msg.partition("\nTechnical details\n")
    if msg:
        out += (
            '<section id="ui-action-result" class="result'
            + (" error" if error else "")
            + '"><div class="panelhead"><h2>'
            + ("Action failed" if error else "Result")
            + '</h2><button type="button" id="ui-dismiss-result" class="secondary" aria-label="Dismiss result">Dismiss</button></div><pre id="local-action-result">'
            + esc(msg)
            + "</pre>"
            + (
                "<details><summary>Technical details</summary><pre>"
                + esc(technical)
                + "</pre></details>"
                if technical
                else ""
            )
            + "</section>"
        )
    for channel in ("github_update", "browser_update"):
        outcome = s.get(channel, {}).get("outcome")
        if outcome and not s.get("protection") and outcome.startswith("Automatic rearm blocked"):
            out += '<section class="warn" role="status">' + esc(outcome) + ' <a href="#policy">Review protection</a></section>'
    enrollment = (
        result
        if isinstance(result, dict)
        and ("script" in result or result.get("enrollment_error"))
        and any(n["ip"] == result.get("ip") for n in s["nodes"])
        else None
    )
    if enrollment:
        page = "nodes"
        out += "<span hidden></span>"
    feedback = out
    out = ""
    out += (
        '<div data-page="dashboard" id="dashboard"><div class="toolbar"><h1>Dashboard</h1><div class="actions">'
        + '<button type="button" data-dialog="monitoring-control" id="monitor-button" class="status-action ' + ("good" if s["monitor"] else "critical") + '">' + ui_icon("events") + 'Monitoring <strong id="monitor-mode" hidden>' + ("Active" if s["monitor"] else "Stopped") + '</strong></button>'
        + '<button type="button" id="protection-button" data-protection-toggle class="status-action ' + ("good" if enabled else "critical") + '">' + ui_icon("protection") + 'Protection <strong id="protection-button-state" hidden>' + ("Enabled" if enabled else "Off") + '</strong></button>'
        + "</div></div>"
        + ui_details("monitoring-control", "Monitoring", '<p>Start or stop live UPS monitoring. Stopping monitoring disarms automatic protection.</p>'
            + local_control(csrf, "start_ups", "", "Start UPS monitoring", "", True, not s["ups"] or s["monitor"])
            + local_control(csrf, "stop", "", "Stop monitoring", "secondary", True, not s["monitor"]))
    )
    out += (
        '<div class="grid summary-grid"><a class="tile summary-link" href="#ups"><small>UPS online</small><div class="metric" id="online-count">— / '
        + str(len(s["ups"]))
        + '</div></a><a class="tile summary-link" href="#nodes"><small>Proxmox nodes</small><div class="metric">'
        + str(len(s["nodes"]))
        + '</div></a><a class="tile summary-link" href="#nodes"><small>Clusters</small><div class="metric">'
        + str(len(s.get("clusters", {})))
        + '</div></a><a class="tile summary-link" href="#policy"><small>Protection</small><div class="metric protection-status" id="dashboard-protection-summary">'
        + ("Enabled" if enabled else "Off")
        + '</div></a></div>'
    )
    out += (
        '<div class="power-alert muted" id="power-alert" role="status"><strong id="power-alert-title">Waiting for power readings</strong><small id="power-alert-detail">No fresh observations yet.</small></div>'
        '<div class="dashboard-primary"><div><div class="panelhead"><h2>UPS devices</h2><div class="section-links">' + ui_button("ADD", "add-ups") + '<span class="separator" aria-hidden="true">|</span><a href="#ups">View All</a></div></div>'
        '<div class="grid ups-grid" id="local-live-telemetry" aria-live="polite"></div><p class="muted small dashboard-sr-only" id="local-telemetry-note" role="status">Loading live readings…</p></div><div>'
    )
    out += dashboard_nodes(s) + '</div></div>'
    out += '<div class="dashboard-secondary">' + power_topology(s)
    out += '<section><h2>Last shutdown activity</h2><div id="operation-progress" aria-live="polite">No recent shutdown activity.</div><details><summary>About shutdown results</summary><small>Accepted means the command was acknowledged, not that a host is physically off. Verify power independently.</small></details></section>'
    out += '<section><h2>System health</h2><p>Firewall: <strong id="dashboard-firewall" class="' + ("good" if s["firewall"] else "critical") + '">' + ("Active" if s["firewall"] else "Inactive") + '</strong></p><p id="receiver-health">Waiting for receiver checks.</p><p id="incident-storage-health" role="status">Checking storage.</p><p id="disk-capacity-warning" role="status">Checking disk usage.</p><p id="emergency-reserve-status" role="status">Checking emergency reserve.</p><details class="health-detail"><summary>Details</summary><p id="receiver-health-detail" class="muted"></p><p id="storage-health-detail" class="muted"></p><small>Receiver checks are read-only and scheduled when utility is stable. Failed checks retry once. A recovered receiver is verified again and saved when protection is explicitly enabled, or when Refresh all nodes is used.</small></details></section>'
    out += '<section class="timing-detail"><h2>Protection timing</h2><p>Shutdown follows your battery and runtime settings.</p><details><summary>Timing details</summary><div id="deadline-diagnostics" aria-live="polite">Waiting for timing information.</div><small class="muted">Estimates only; readiness and new readings may change dispatch time.</small><p id="startup-reconciliation" class="muted small"></p></details></section>'
    out += '</div>'
    out += '<section><div class="panelhead"><h2>Protection coverage</h2><span id="dashboard-protection" class="badge">' + ("Enabled" if enabled else "Off") + '</span></div><div class="coverage-list">'
    for n in ui_protection_targets(s):
        status, tone = node_display_status(n)
        out += '<span>' + esc(n["name"]) + ' <strong class="node-status ' + tone + '" data-node-status="' + esc(n["ip"]) + '" data-enrolled="' + ("yes" if n.get("pinned") else "no") + '" data-receiver="' + esc(n.get("receiver","unverified")) + '">' + esc(status) + '</strong></span>'
    out += '</div><small>Configured automatic shutdown targets; readiness alone does not enable protection.</small>'
    if issues:
        out += '<details><summary>What needs attention</summary><ul>' + "".join("<li>" + esc(issue) + "</li>" for issue in issues) + '</ul></details>'
    out += '<p><a href="#policy">Configure protection</a></p>'
    out += "</section></div>"
    out += (
        '<div data-page="ups" id="ups"><div class="toolbar"><h1>UPS management</h1><div class="actions">'
        + '<span id="ups-refresh-status" role="status" aria-live="polite"></span><button type="button" class="secondary" id="ups-refresh">Refresh</button>'
        + ui_button("+ Add UPS", "add-ups", True)
        + '</div></div><div class="ups-management-grid">'
    )
    dialogs = ""
    for u in s["ups"]:
        a = u["ip"]
        out += ups_management_card(csrf, s, u)
        details = ups_details_panel(u, s)
        dialogs += (
            ui_details("details-" + a, u["name"] + " — UPS details", details)
            + ui_details("edit-" + a, "Edit " + u["name"], ups_form(csrf, u))
            + ui_details(
                "remove-" + a,
                "Remove " + u["name"],
                form(
                    csrf,
                    "remove_ups",
                    hidden("ip", a) + check("confirm", "Confirm removal"),
                    "Remove UPS",
                    "danger",
                ),
            )
        )
    out += (
        ("" if s["ups"] else '<p class="empty">No UPS devices configured.</p>')
        + "</div>"
        + dialogs
        + ui_details("add-ups", "Add UPS", ups_form(csrf))
        + "</div>"
    )
    out += (
        '<div data-page="protection" id="protection"><div class="toolbar"><h1 class="protection-page-title" id="protection-page-title">Shutdown protection</h1><span class="badge">'
        + ("Enabled" if enabled else "Off")
        + "</span></div>"
        + ui_subnav([("nodes", "Proxmox nodes"), ("policy", "Shutdown policy")])
    )
    out += (
        '<div data-subpage="nodes" id="nodes"><div class="inventory-layout"><section class="node-inventory"><div class="panelhead inventory-toolbar"><div><h2>Proxmox management</h2><small>Manage secure connections and UPS assignments.</small></div>'
        + '<div class="actions">' + local_control(csrf, "refresh_nodes", "", "Refresh all nodes", "secondary", True, not s["nodes"]) + ui_button("Add cluster ID", "add-cluster") + ui_button("Add node", "add-node", True) + '</div>'
        + '</div><datalist id="cluster-suggestions">' + "".join('<option value="' + esc(k) + '"></option>' for k in cluster_order(s)) + '</datalist>'
        + '<div id="assignment-table">'
    )
    dialogs = ""
    for n in s["nodes"]:
        a = n["ip"]
        active_enrollment = bool(enrollment and enrollment["ip"] == a)
        manage = ui_button("Manage", "node-" + a)
        if active_enrollment:
            manage = manage.replace("data-dialog=", "data-enrollment-open data-dialog=", 1)
        generate = (
            form(csrf, "enroll", hidden("ip", a), "Generate connecting script", "secondary", True)
            if not n["pinned"]
            else ""
        )
        status, tone = node_display_status(n)
        power = shutdown_button(a, "Shut down", s.get("firewall", False)).replace('class="danger"', 'class="danger power-icon" aria-label="Shut down" title="Shut down this node"').replace(">Shut down</button>", ">" + ui_icon("power") + "</button>")
        out += (
            '<article class="inventory-node" data-assignment-node="' + esc(a) + '"><div class="inventory-node-header"><div class="inventory-node-name">'
            + PROXMOX_MARK + '<div><strong>' + esc(n["name"]) + '</strong><small>' + esc(a) + '</small></div></div>'
            + '<span class="node-status ' + tone + '" data-node-status="' + esc(a) + '" data-enrolled="' + ("yes" if n["pinned"] else "no") + '" data-receiver="' + esc(n.get("receiver","unverified")) + '" title="Last secure receiver verification">' + esc(status) + '</span>'
            + '<div class="actions">' + manage + power + '</div></div>'
            + '<div class="inventory-node-fields">' + select("cluster", "Cluster", [("", "Standalone")] + [(k, k) for k in cluster_order(s)], n.get("cluster", ""))
            + '<div><small>Attached UPS</small><details class="inline-ups"><summary>' + esc(ups_assignment_label(n, s)) + '</summary>' + ups_assignment_fields(n, s, compact=True) + '</details></div></div>'
            + '<div class="inventory-node-meta"><span>Policy: ' + esc({"global":"Default","custom":"Custom","disabled":"Monitor only"}.get(n.get("policy_mode","global"), n.get("policy_mode","global"))) + '</span>'
            + '<span>Thresholds: ' + esc(str(n.get("charge", s["policy"]["charge"]))) + "% / " + esc(str(n.get("runtime", s["policy"]["runtime"]))) + ' min</span>'
            + ('<span>Controller host · last</span>' if n["local"] else '') + '</div>'
            + ('<div class="inventory-node-enrollment"><p class="warn">Connection not set up. Run the connecting script, then verify the host key in Manage.</p>' + generate + '</div>' if generate else '')
            + '</article>'
        )
        pin_form = form(
            csrf,
            "pin",
            hidden("ip", a)
            + field("hostkey", "1. HOST Ed25519 public key from trusted console")
            + field("fingerprint", "2. HOST SHA256 fingerprint from trusted console")
            + check("confirm", "I independently verified this fingerprint"),
            "Pin & verify",
        )
        other_actions = local_control(
            csrf, "test_node", hidden("ip", a), "Test restricted SSH", "secondary", True, not n["pinned"]
        ) + (
            '<button type="button" class="danger" data-remove-node="'
            + esc(a)
            + '" data-node-name="'
            + esc(n["name"])
            + '" data-enrollment-id="'
            + esc(n.get("enrollment_id", ""))
            + '">Remove node</button>'
        )
        edit = (
            node_form(csrf, n, s)
            + form(csrf, "enroll", hidden("ip", a), "Install / connecting script", "secondary", True)
            + other_actions
        )
        inside = (
            ui_enrollment_panel(csrf, n, enrollment)
            + pin_form
            + "<details><summary>Other node settings</summary>"
            + edit
            + "</details>"
            if active_enrollment
            else edit + pin_form
        )
        dialogs += ui_details(
            "node-" + a,
            ("Enroll " if active_enrollment else "Manage ") + n["name"],
            inside,
        )
    out += (
        "</div>"
        + (form(csrf, "save_assignments", hidden("revision", s.get("revision", "")) + hidden("assignments", "") + '<p class="muted">Saving assignments turns automatic protection off. Review and re-enable afterward.</p>', "Save assignments").replace("<form ", '<form id="assignment-form" ', 1) if s["nodes"] else '<p class="empty">No nodes configured.</p>')
        + "</section>"
        + cluster_panel(csrf, s) + '</div>'
        + ui_details("add-cluster", "Add cluster ID / Name", cluster_form(csrf, spec=dict(mode="independent", deadline=180, reserve=60, fallback="hold", outside=False)))
        + dialogs
        + ui_details("add-node", "Add Proxmox node", node_form(csrf, s=s))
        + actual_shutdown_panel(csrf, s)
        + '<details class="node-maintenance" id="node-maintenance"><summary>Host cleanup &amp; maintenance</summary>' + cleanup_panel(csrf) + '</details></div>'
    )
    out += '<div data-subpage="policy" id="policy">'
    tone = "good" if enabled or not issues else "critical" if not s.get("firewall") else "warn"
    title = "Enabled" if enabled else "Needs attention" if issues else "Ready to enable"
    out += '<section class="readiness-card policy-readiness ' + tone + '">' + ui_icon("protection") + '<div><h2>Automatic protection</h2><p class="' + tone + '">' + title + '</p><small>' + ("Automatic shutdown is authorized." if enabled else "Review readiness before authorizing real shutdown.") + '</small></div>'
    if s.get("protection"):
        out += ui_button("Disable protection", "protection-review")
        review = '<p class="warn">Disabling protection leaves servers without automatic UPS shutdown.</p>' + form(csrf, "disable_protection", hidden("revision", s.get("revision", "")) + field("current", "Current administrator password", "", "password"), "Disable protection", "danger")
    else:
        if issues:
            out += ui_button("Enable protection", "protection-review", True)
            review = '<p class="warn">Protection cannot be enabled until these requirements are resolved.</p><div class="readiness-list">'
            for issue in issues:
                target = next((n for n in ui_protection_targets(s) if issue.startswith(n["name"] + " — ")), None)
                if target:
                    action = '<button type="button" class="secondary" data-review-node="' + esc(target["ip"]) + '">Manage device</button>'
                elif issue in ("Add a UPS.", "NUT is monitoring-only in this candidate."):
                    action = '<a href="#ups" data-review-link>Open UPS</a>'
                elif issue in ("Add a Proxmox node.", "No automatic shutdown targets enabled."):
                    action = '<a href="#nodes" data-review-link>Open Proxmox</a>'
                elif issue == "Restore the managed firewall.":
                    action = '<a href="#security" data-review-link>Open security</a>'
                else:
                    action = '<a href="#dashboard" data-review-link>Open dashboard</a>'
                review += '<div class="settingsrow"><span>' + esc(issue) + '</span>' + action + '</div>'
            review += '</div><p class="muted">Refresh after resolving the listed items. The server independently checks readiness before enabling.</p>'
        else:
            out += form(csrf, "enable_protection", hidden("revision", s.get("revision", "")) + hidden("confirm", "yes"), "Enable protection", "primary", True)
            review = '<p>Click Enable protection to authorize real graceful shutdown according to the configured policy.</p>'
    out += '</section>' + ui_details("protection-review", "Review automatic protection", review)
    out += '<section><h2>Shutdown policy</h2><p>Charge or runtime at or below threshold requires consecutive samples. Low or depleted battery alarms act immediately on battery. A nonzero loss timeout applies after two battery samples. Individual UPS dependencies and cluster policies also apply.</p>' + ui_policy(csrf, s) + '<p class="muted">Saving inventory, UPS assignments or shutdown policy resets automatic protection to off. Review and enable protection again.</p></section></div></div>'
    out += (
        '<div data-page="events" id="events"><div class="toolbar"><h1>Events &amp; incidents</h1>'
        + form(csrf, "logs", "", "Refresh", "secondary", True)
        + '</div><div class="event-summary" aria-label="Selected log severity counts">'
        + ''.join('<button type="button" class="event-count" data-event-level="'+key+'"><small>'+label+'</small><strong id="event-count-'+key+'">—</strong></button>' for key,label in (("all","Events"),("error","Errors / critical"),("warning","Warnings"),("info","Information"),("unknown","Unclassified")))
        + '</div><section><div class="panelhead"><h2>Recent events</h2><small>Newest first</small></div><div class="event-controls"><label>Category<select id="event-category"><option value="monitor">UPS monitoring</option><option value="shutdown">Shutdown &amp; protection</option><option value="web">Website &amp; management</option><option value="firewall">Firewall</option><option value="all">All application logs</option></select></label><label>Severity<select id="event-level"><option value="all">All levels</option><option value="warning">Warnings</option><option value="error">Errors / critical</option><option value="info">Information</option><option value="unknown">Unclassified</option></select></label><label>Search<input id="event-search" placeholder="Filter events" autocomplete="off"></label></div><label class="event-technical"><input type="checkbox" id="event-routine"> Include routine telemetry</label><p id="event-log-status" class="event-log-status" role="status">Load recent monitoring logs.</p><div id="event-log" class="event-list">No logs loaded.</div><details class="event-raw"><summary>Technical logs</summary><button type="button" class="secondary" data-event-copy="event-raw">Copy logs</button><pre id="event-raw" class="event-log" tabindex="0">No logs loaded.</pre></details></section><section><div class="panelhead"><h2>Shutdown decisions and incidents</h2><small id="incident-refresh-status" role="status"></small></div><div id="incident-cards">'
        + incident_cards(s)
        + "</div></section></div>"
    )
    out += history_panel(s)
    out += '<div data-page="settings" id="settings"><div class="toolbar"><h1>Settings</h1></div>'
    out += '<p class="muted">Configuration changes may disarm protection; review status after saving.</p><div class="settings-jump" aria-label="Settings sections">'
    for target,label in (("network","Network"),("security","Security"),("monitoring","Monitoring"),("notifications","Notifications"),("backups","Backups"),("updates","Updates")):
        out += '<button type="button" class="secondary" data-settings-jump="' + target + '">' + label + '</button>'
    out += '</div><div class="settings-grid">'
    out += '<div data-settings-tile="network">'
    st = s["settings"]
    selected = st["interface"] + "|" + st["bind"]
    choices = [(selected, selected)]
    enabled = st.get("ssh_enabled", True)
    out += (
        '<section id="network"><h2>Management network</h2><div class="settingsrow"><span>Interface / address</span><strong>'
        + esc(st["interface"])
        + " · "
        + esc(st["bind"])
        + '</strong></div><div class="settingsrow"><span>HTTPS port</span><strong>8443</strong></div><div class="settingsrow"><span>Authorized browser networks</span><strong>'
        + "<br>".join(esc(net) for net in st["clients"].split(","))
        + '</strong></div><div class="settingsrow"><span>SSH access · TCP 22</span><strong class="'
        + ("good" if enabled else "muted")
        + '">'
        + ("Enabled" if enabled else "Disabled")
        + '</strong></div><div class="actions">'
        + ui_button("Edit network", "edit-network")
        + ui_button("SSH settings", "edit-ssh")
        + "</div></section>"
    )
    out += ui_details(
        "edit-network",
        "Edit management network",
        '<p class="warn">Change the browser allowlist here. Management interface/address changes require console maintenance. Retain VM console access.</p>'
        + form(
            csrf,
            "save_management",
            select("management", "Current management interface", choices, selected)
            + field("clients", "Authorized management IPv4 addresses / networks", st["clients"])
            + hidden("previous_clients", st["clients"])
            + hidden("remove_review", "") + hidden("remove_confirm", "")
            + '<div id="allowlist-editor" hidden><p class="muted">Add an individual IPv4 address or a CIDR network. Existing access is retained until you apply changes.</p><div id="allowlist-rows"></div><button type="button" class="secondary" id="allowlist-add">+ Add IP / network</button><p id="allowlist-message" role="status"></p></div>'
            + check("confirm", "Apply with console access"),
            "Apply network settings",
        ),
    )
    out += ui_details(
        "edit-ssh",
        "SSH management",
        '<p class="muted">SSH access is restricted to the configured management interface and client networks. Linux SSH authentication is unchanged. Disabling SSH may disconnect active sessions.</p>'
        + ("<p>SSH sources (console managed): " + esc(st["ssh_clients"]) + "</p>"
           if "ssh_clients" in st else "<p>SSH shares the browser allowlist.</p>")
        + form(
            csrf,
            "save_ssh",
            select(
                "enabled",
                "SSH access from allowed management networks",
                [("yes", "Enabled"), ("no", "Disabled")],
                "yes" if st.get("ssh_enabled", False) else "no",
            )
            + field("current", "Current administrator password", "", "password"),
            "Save SSH access",
        ),
    )
    out += (
        '</div><div data-settings-tile="security" id="security"><section><h2>System & security</h2><div class="settingsrow"><span>Administrator</span><strong>admin</strong></div><div class="settingsrow"><span>HTTPS</span><strong>Enabled · 8443</strong></div><div class="settingsrow"><span>Firewall</span><strong>'
        + ("Active" if s["firewall"] else "Inactive")
        + "</strong></div>"
        + ui_button("Change administrator password", "change-password")
        + "</section>"
        + ui_details(
            "change-password",
            "Change administrator password",
            form(
                csrf,
                "password",
                field("current", "Current password", "", "password")
                + field("new", "New password (12+ characters)", "", "password")
                + field("repeat", "Repeat new password", "", "password"),
                "Change password",
            ),
        )
        + "</div>"
    )
    out += (
        '<div data-settings-tile="monitoring" id="monitoring"><section><h2>Monitoring preferences</h2>'
        + ui_policy(csrf, s, True)
        + '<p class="muted">Dashboard refresh: 5 seconds. Optional voltage and load readings: every 30 seconds. Saving settings preserves monitoring and disables automatic protection.</p></section></div>'
    )
    out += notification_panel(csrf, s)
    out += (
        '<div data-settings-tile="updates" id="updates"><section><h2>Updates</h2><div class="settingsrow"><span>Version</span><strong>1.0.11</strong></div>'
        + '<details id="software-update" open><summary>Update UPS Control</summary>' + (github_update_panel(csrf, s) or browser_update_panel(csrf, s)) + '</details></section></div>'
        + '<div data-settings-tile="backups" id="backups"><section><h2>Backups</h2>'
        + '<div class="maintenance-block" id="local-backups"><h3>Private local backups</h3><p class="settings-note">Root-only backups contain private configuration. Export and reviewed policy restore require the trusted VM console. Never restore power authorization from a backup.</p>'
        + form(csrf, "backup", "", "Create backup", "", True)
        + form(csrf, "backups", "", "List backups", "secondary", True)
        + "</div></section></div></div></div>"
    )
    out += '<dialog id="ui-dialog" aria-labelledby="ui-dialog-title"><div class="panelhead"><h2 id="ui-dialog-title">Settings</h2><button class="dialog-close" id="ui-dialog-close" type="button" aria-label="Close dialog">Close</button></div><div id="ui-dialog-slot"></div></dialog>'
    out += (
        '<dialog id="remove-node-dialog" aria-labelledby="remove-node-title">'
        '<h2 id="remove-node-title">Remove Proxmox node?</h2>'
        '<p>Are you sure you want to remove <strong id="remove-node-target"></strong> from UPS Control?</p>'
        '<p class="warn">Removal disables automatic protection and deletes controller keys. Host files remain, even when unreachable. Run host cleanup separately. UPS polling continues.</p>'
        + form(
            csrf,
            "remove_node",
            hidden("ip", "") + hidden("enrollment_id", "") + hidden("confirm", "")
            + '<button type="button" class="secondary" id="remove-node-cancel" autofocus>Cancel</button>',
            "Confirm removal",
            "danger",
        )
        + "</dialog>"
    )
    out = ui_place_feedback(out, feedback, page)
    return wrap(out, csrf=csrf).replace(
        "</head>",
        '<script src="/layout.js" defer></script><script src="/events.js" defer></script><script src="/pveups-local.js" defer></script></head>',
        1,
    )


class Sessions:
    def __init__(self):
        self.data = {}
        self.manual_results = {}
        self.failures = {}
        self.lock = threading.Lock()

    def create(self, record=None):
        with self.lock:
            now = time.monotonic()
            self.data = {k: v for k, v in self.data.items() if now < v[1]}
            if len(self.data) >= 64:
                self.data.pop(next(iter(self.data)))
            token = secrets.token_urlsafe(32)
            csrf = secrets.token_urlsafe(32)
            self.data[token] = (csrf, now + 1800, credential_identity(record) if record is not None else None)
            return token, csrf

    def get(self, token, record=None):
        with self.lock:
            v = self.data.get(token)
            if (not v or time.monotonic() >= v[1]
                    or record is not None and v[2] != credential_identity(record)):
                self.data.pop(token, None)
                return None
            return v[0]

    def remove(self, token):
        with self.lock:
            self.data.pop(token, None)
            self.manual_results={k:v for k,v in self.manual_results.items() if v[0]!=token}

    def clear(self):
        with self.lock:
            self.data.clear()
            self.manual_results.clear()

    def remember_manual_result(self, token, page, message, error):
        # Only display data is stored. A GET can never invoke manual_shutdown.
        # Bound memory independently of broker result size or number of tabs.
        with self.lock:
            now=time.monotonic()
            self.manual_results={k:v for k,v in self.manual_results.items()
                                 if now<v[1] and v[0] in self.data}
            if len(self.manual_results)>=64:
                self.manual_results.pop(next(iter(self.manual_results)))
            key=secrets.token_urlsafe(24)
            self.manual_results[key]=(token,now+120,page,str(message)[:16384],bool(error))
            return key

    def take_manual_result(self, token, key):
        with self.lock:
            item=self.manual_results.get(key)
            if item is None or item[0]!=token:
                return None
            self.manual_results.pop(key,None)
            if time.monotonic()>=item[1] or token not in self.data:
                return None
            return item[2:]

    def attempt(self, ip):
        # Bound both per-address and global authentication attempts.
        with self.lock:
            now = time.monotonic()
            self.failures = {
                k: [x for x in xs if now - x < 60]
                for k, xs in self.failures.items()
                if any(now - x < 60 for x in xs)
            }
            if sum(map(len, self.failures.values())) >= 20 or len(self.failures.get(ip, [])) >= 5:
                return False
            self.failures.setdefault(ip, []).append(now)
            return True


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 8

    def __init__(self, address, handler, context, config):
        super().__init__(address, handler)
        self.context = context
        self.config = config
        self.sessions = Sessions()
        # Independent 5/address and 20/global per-minute budgets. Failed
        # unauthenticated logins cannot consume an existing administrator's
        # emergency controls. Protected actions still require session/CSRF
        # and the existing broker password/confirmation/revision checks.
        self.login_attempts = Sessions()
        self.power_attempts = Sessions()
        self.admin_attempts = Sessions()
        self.release_checks = Sessions()
        self.slots = threading.BoundedSemaphore(8)
        self.api_lock = threading.Lock()
        self.api_next = 0.0

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            request.settimeout(15)
            with self.context.wrap_socket(request, server_side=True) as tls:
                self.finish_request(tls, address)
        except (OSError, ssl.SSLError, TimeoutError):
            pass
        finally:
            self.shutdown_request(request)
            self.slots.release()

    def verify_request(self, request, address):
        try:
            return any(
                ipaddress.IPv4Address(address[0]) in ipaddress.IPv4Network(n)
                for n in (settings() if getattr(self, "live_settings", False) else self.config)[
                    "clients"
                ].split(",")
            )
        except (ValueError, OSError, KeyError, TypeError):
            return False


LOCAL_DASHBOARD_JS = r"""(function(){
'use strict';
const live=document.getElementById('local-live-telemetry'),note=document.getElementById('local-telemetry-note');
let last,expiry,refreshTimer,refreshMs=5000;let probeBusy=false,refreshPending=null;
function add(parent,tag,value,cls){const x=document.createElement(tag);x.textContent=value;if(cls)x.className=cls;parent.appendChild(x);return x;}
function set(id,value){const x=document.getElementById(id);if(x)x.textContent=value}
function status(r,fresh,running,known){
 if(!running)return ['Monitoring stopped','muted'];
 if(!fresh)return ['Waiting for fresh readings','muted'];
 if(!r)return [known?'Offline / read failed':'Waiting for readings','muted'];
 if(r.battery_status===4)return ['Critical battery','critical'];
 if(r.battery_status===3)return ['Low battery','warn'];
 if(r.source===5)return ['On battery','warn'];
 if(r.source===3)return ['Utility power','good'];
 return ['Other power source','warn'];
}
function value(v,unit=''){return v==null?'—':String(v)+unit}
function timeText(t){return t?new Date(t*1000).toLocaleTimeString():'—'}
let historyPreviewBusy=false;
const historyPreviewCache=new Map();
function miniGraph(host, points, start, end, gap, label, unit, bounds=null){
 host.replaceChildren();
 const valid=points.filter(p=>Number.isFinite(p[1]));
 if(!valid.length){add(host,'small','No recorded samples','muted');return;}
 const low=bounds?bounds[0]:0,high=Math.max(low+1,bounds?bounds[1]:0,...valid.map(p=>p[1]));
 const x=t=>2+96*(t-start)/Math.max(1,end-start),y=v=>30-27*(v-low)/(high-low);
 const ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg');
 svg.setAttribute('viewBox','0 0 100 32');svg.setAttribute('role','img');svg.setAttribute('aria-label',label+' recorded samples');
 const segments=[];let line=[],prior=null;
 for(const [at,v,connect] of points){
  if(!Number.isFinite(v)||prior!==null&&(at-prior>gap||connect===false)){if(line.length)segments.push(line);line=[];}
  if(Number.isFinite(v)){line.push([at,v]);prior=at;if(connect===false){segments.push(line);line=[];prior=null;}}else prior=null;
 }
 if(line.length)segments.push(line);
 for(const part of segments){
  const el=document.createElementNS(ns,part.length===1?'circle':'polyline');
  if(part.length===1){el.setAttribute('cx',x(part[0][0]));el.setAttribute('cy',y(part[0][1]));el.setAttribute('r','1.5');el.setAttribute('fill','currentColor');}
  else{el.setAttribute('points',part.map(p=>x(p[0]).toFixed(2)+','+y(p[1]).toFixed(2)).join(' '));el.setAttribute('stroke','currentColor');el.setAttribute('fill','none');el.setAttribute('stroke-width','1.5');el.setAttribute('vector-effect','non-scaling-stroke');}
  svg.appendChild(el);
 }
 host.appendChild(svg);
 const values=valid.map(p=>p[1]),fmt=n=>Number(n.toFixed(1))+unit;
 add(host,'small',fmt(Math.min(...values))+' – '+fmt(Math.max(...values)),'muted');
}
function previewSeries(data){
 return {
  charge:[data.rows.map(r=>[r[0],r[2],true]),'Battery charge','%'],
  runtime:[data.rows.map(r=>[r[0],r[3],true]),'Runtime',' min'],
  load:[data.rows.map(r=>[r[0],r[4],true]),'Load','%'],
  input:[data.rows.map(r=>[r[0],r[5],true]),'Input voltage',' V'],
  output:[(data.output_voltage||[]).map(r=>[r[0],r[1],true]),'Output voltage',' V'],
  watts:[(data.power?.points||[]).map(r=>[(r[0]+r[1])/2,r[3],r[9]===true]),'Measured average output power',' W']
 };
}
function paintHistoryPreview(card,data,scales=null){
 for(const [key,[points,label,unit]] of Object.entries(previewSeries(data))){
  const host=card.querySelector('[data-mini-metric="'+key+'"]');
  const bounds=scales?[0,scales[key]]:key==='charge'||key==='load'?[0,100]:null;
  if(host)miniGraph(host,points,data.start,data.end,Math.max(120,2*data.bucket_seconds),label,unit,bounds);
  const stats=card.querySelector('[data-compare-stats="'+key+'"]');
  if(stats){
   const values=points.filter(p=>Number.isFinite(p[1])).map(p=>p[1]);
   const fmt=n=>Number(n.toFixed(1))+unit;
   stats.textContent=values.length?'Last '+fmt(values.at(-1))+' · Min '+fmt(Math.min(...values))+' · Avg '+fmt(values.reduce((a,b)=>a+b,0)/values.length)+' · Max '+fmt(Math.max(...values)):'No recorded samples';
  }
 }
}
let compareBusy=false,comparePending=false;
function compareCards(){
 const grid=document.getElementById('history-compare-grid');if(!grid)return [];
 const sort=document.getElementById('history-compare-sort').value,loc=document.getElementById('history-compare-location').value,cluster=document.getElementById('history-compare-cluster').value;
 const cards=Array.from(grid.querySelectorAll('[data-compare-ip]'));
 const key=c=>sort==='cluster'?JSON.parse(c.dataset.clusters).join(', '):c.dataset[sort];
 cards.sort((a,b)=>key(a).localeCompare(key(b))||a.dataset.name.localeCompare(b.dataset.name));
 for(const card of cards){grid.appendChild(card);card.hidden=!!(loc&&card.dataset.location!==loc||cluster&&!JSON.parse(card.dataset.clusters).includes(cluster));}
 return cards.filter(c=>!c.hidden);
}
async function loadComparison(force=false){
 const area=document.getElementById('history'),range=document.getElementById('history-compare-range');
 if(!area||area.hidden||!range||document.hidden)return;
 if(compareBusy){comparePending=true;return;}
 compareBusy=true;
 const hours=range.value,status=document.getElementById('history-compare-status'),cards=compareCards(),loaded=[];
 const scales={charge:100,runtime:1,load:100,input:1,output:1,watts:1};
 try{
  status.textContent='Loading recorded samples…';
  let anchor=null;
  for(const card of cards){
   if(area.hidden||range.value!==hours||comparePending||document.hidden)break;
   const ip=card.dataset.compareIp,key=ip+'|'+hours,cached=historyPreviewCache.get(key);
   const link=card.querySelector('.history-open');link.href='/pveups-history-view?'+new URLSearchParams({ip,hours});link.textContent=range.selectedOptions[0].textContent;
   try{
    let data;
    if(!force&&cached&&performance.now()-cached.at<60000&&(anchor===null||cached.data.end===anchor))data=cached.data;
    else{
     const response=await fetch('/pveups-history-preview?'+new URLSearchParams(anchor===null?{ip,hours}:{ip,hours,end:anchor}),{credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(12000)});
     if(response.redirected||response.status===401){window.location.replace('/login');return;}
     if(!response.ok)throw Error('History unavailable');
     data=await response.json();historyPreviewCache.set(key,{at:performance.now(),data});
    }
    if(anchor===null)anchor=data.end;
    if(data.end!==anchor||data.start!==loaded[0]?.[1].start&&loaded.length)throw Error('History window changed');
    loaded.push([card,data]);
    for(const [metric,[points]] of Object.entries(previewSeries(data)))for(const point of points)if(Number.isFinite(point[1]))scales[metric]=Math.max(scales[metric],point[1]);
   }catch{for(const host of card.querySelectorAll('[data-mini-metric]')){host.replaceChildren();add(host,'small','History unavailable · retry','muted');}for(const stat of card.querySelectorAll('[data-compare-stats]'))stat.textContent='—';}
  }
  if(!comparePending&&range.value===hours&&!area.hidden){
   for(const [card,data] of loaded)paintHistoryPreview(card,data,scales);
   status.textContent=loaded.length+' / '+cards.length+' devices loaded · common scales · last/min/average/max of plotted samples (power: bucket averages).';
  }
 }finally{compareBusy=false;if(comparePending){comparePending=false;loadComparison();}}
}
for(const id of ['history-compare-range','history-compare-sort','history-compare-location','history-compare-cluster'])document.getElementById(id)?.addEventListener('change',()=>loadComparison());
document.getElementById('history-compare-refresh')?.addEventListener('click',()=>loadComparison(true));
document.addEventListener('ups-control-history-open',()=>loadComparison());

async function loadHistoryPreviews(force=false){
 const area=document.getElementById('ups');
 if(!area||area.hidden||historyPreviewBusy||document.hidden)return;
 historyPreviewBusy=true;
 try{
  // One bounded authenticated request at a time, never on the dashboard.
  for(const card of Array.from(area.querySelectorAll('[data-ups-preview][data-history-enabled="yes"]')).slice(0,20)){
   if(area.hidden||document.hidden)break;
   const ip=card.dataset.upsPreview,cached=historyPreviewCache.get(ip);
   if(!force&&cached&&performance.now()-cached.at<60000){paintHistoryPreview(card,cached.data);continue;}
   try{
    const response=await fetch('/pveups-history-preview?'+new URLSearchParams({ip,hours:'24'}),{credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(12000)});
    if(response.redirected||response.status===401){window.location.replace('/login');return;}
    if(!response.ok)throw Error('History unavailable');
    const data=await response.json();
    historyPreviewCache.set(ip,{at:performance.now(),data});paintHistoryPreview(card,data);
   }catch{for(const host of card.querySelectorAll('[data-mini-metric]')){host.replaceChildren();add(host,'small','History unavailable · retry','muted');}}
  }
 }finally{historyPreviewBusy=false;}
}
function render(d){
 last=d;
 clearTimeout(expiry);
 const t=d.telemetry||{},age=Number.isFinite(d.server_time)&&Number.isFinite(t.at)?d.server_time-t.at:Infinity,fresh=!!(d.monitor&&t.at&&age>=0&&age<Math.max(25,d.poll*3+10));
 if(fresh)expiry=setTimeout(()=>render({...d,telemetry:{}}),1000*(Math.max(25,d.poll*3+10)-age));
 const readings=t.readings||{},metrics=t.metrics||{};let online=0,batteryCount=0,utilityCount=0,criticalCount=0,otherCount=0;
 const focused=document.activeElement?.dataset?.dialog;const hadFocus=live.contains(document.activeElement);
 live.replaceChildren();
 for(const u of d.ups){
  const known=Object.prototype.hasOwnProperty.call(readings,u.ip),r=fresh?readings[u.ip]:null,m=r?(metrics[u.ip]||{}):{},st=status(r,fresh,d.monitor,known);
  const topo=document.getElementById("topology-ups-"+u.ip);if(topo){topo.textContent=st[0];topo.className="state "+st[1];}
  for(const chip of document.querySelectorAll('[data-topology-feed]')){
   if(chip.dataset.topologyFeed!==u.ip)continue;
   chip.className='dependency-feed '+st[1];chip.title=st[0];chip.setAttribute('aria-label',chip.textContent+' · '+st[0]);
  }
  for(const link of document.querySelectorAll('[data-map-link]'))if(link.dataset.mapLink===u.ip)link.setAttribute('class','map-link '+(fresh&&known&&!r?'failed-read':st[1]));
  for(const source of document.querySelectorAll('[data-map-source]'))if(source.dataset.mapSource===u.ip)source.setAttribute('class',st[1]);
  for(const label of document.querySelectorAll('[data-map-status]'))if(label.dataset.mapStatus===u.ip)label.textContent=st[0];
  if(r){online++;if(r.source===5)batteryCount++;else if(r.source===3)utilityCount++;else otherCount++;if(r.battery_status===4||r.battery_status===3)criticalCount++;}
  const box=document.createElement('article');box.className='tile ups-card '+st[1];live.appendChild(box);
  const head=document.createElement('div');head.className='panelhead';box.appendChild(head);
  const device=document.createElement('div');device.className='device-identity';head.appendChild(device);const brand=String(u.brand||'').toLowerCase();const mark=brand.includes('eaton')?'eaton':brand.includes('apc')?'apc':brand.includes('cyberpower')?'cyberpower':'generic';add(device,'span',mark==='generic'?'UPS':mark==='cyberpower'?'CP':mark.toUpperCase(),'manufacturer-mark '+mark);const identity=document.createElement('div');device.appendChild(identity);const deviceTitle=add(identity,'h3',u.name);if(u.brand)add(deviceTitle,'small',' · '+u.brand,'muted');add(identity,'small',[u.ip,u.location].filter(Boolean).join(' · '));
  add(head,'span',st[0],'state '+st[1]);
  const layout=document.createElement('div');layout.className='ups-metrics';box.appendChild(layout);const meter=document.createElement('div');meter.className='battery-meter';layout.appendChild(meter);const battery=document.createElement('div');battery.className='battery-line';meter.appendChild(battery);add(battery,'small','Battery charge');add(battery,'strong',value(r?.charge,'%'),'metric');
  const progress=document.createElement('progress');progress.max=100;if(Number.isFinite(r?.charge)&&r.charge>=0&&r.charge<=100)progress.value=r.charge;else{progress.hidden=true;progress.value=0;}progress.setAttribute('aria-label','Battery charge');meter.appendChild(progress);
  const stats=document.createElement('div');stats.className='stats';layout.appendChild(stats);
  for(const [label,v] of [['Runtime',value(r?.runtime,' min')],['Load',value(m.load,'%')],['Power',Number.isFinite(m.output_watts)&&m.output_watts>=0?value(m.output_watts,' W'):'—'],['Input',value(m.input_voltage,' V')],['Output',value(m.output_voltage,' V')]]){const x=document.createElement('div');stats.appendChild(x);add(x,'small',label);add(x,'strong',v);if(label==='Load'&&Number.isFinite(m.load)&&m.load>=0&&m.load<=100){const p=document.createElement('progress');p.className='load-bar';p.max=100;p.value=m.load;p.setAttribute('aria-label','UPS load');x.appendChild(p);}}
  const foot=document.createElement('div');foot.className='panelhead';box.appendChild(foot);add(foot,'small',(u.driver==='nut'?'NUT (monitoring only)':'SNMP v'+u.version)+' · Last poll: '+(fresh?timeText(t.at):'—'));
  const b=add(foot,'button','Details','secondary');b.type='button';b.dataset.dialog='details-'+u.ip;
  const row=document.getElementById('row-'+u.ip);
  if(row){for(const [key,v] of [['state',st[0]],['charge',value(r?.charge,'%')],['runtime',value(r?.runtime,' min')],['load',value(m.load,'%')],['watts',Number.isFinite(m.output_watts)&&m.output_watts>=0?value(m.output_watts,' W'):'—'],['input',value(m.input_voltage,' V')],['output',value(m.output_voltage,' V')]]){const cell=row.querySelector('[data-reading="'+key+'"]');if(cell){cell.textContent=v;if(key==='state')cell.className='state '+st[1]}}}
  for(const [k,v] of Object.entries({state:st[0],charge:value(r?.charge,'%'),runtime:value(r?.runtime,' min'),input:value(m.input_voltage,' V'),output:value(m.output_voltage,' V'),load:value(m.load,'%'),watts:Number.isFinite(m.output_watts)&&m.output_watts>=0?value(m.output_watts,' W'):'—',seconds:value(r?.seconds,' s'),query:r?timeText(t.at):'—'}))set('detail-'+u.ip+'-'+k,v);
  const detailState=document.getElementById('detail-'+u.ip+'-state');if(detailState)detailState.className='state '+st[1];
  for(const [key,v] of [['charge',r?.charge],['load',m.load]]){const meter=document.getElementById('detail-'+u.ip+'-'+key+'-meter');if(meter){meter.hidden=!(Number.isFinite(v)&&v>=0&&v<=100);if(!meter.hidden)meter.value=v;}}
 }
 const alert=document.getElementById('power-alert');
 if(alert){
  const unknown=d.ups.length-online;
  let title='Power status unknown',tone='muted';
  if(!d.ups.length)title='No UPS configured';
  else if(!d.monitor)title='UPS monitoring stopped';
  else if(batteryCount){title=batteryCount+' UPS '+(batteryCount===1?'is':'are')+' running on battery';tone=criticalCount?'critical':'warn';}
  else if(criticalCount){title='Battery warning detected';tone='warn';}
  else if(unknown||otherCount){title='Power status requires attention';tone='warn';}
  else if(utilityCount===d.ups.length){title='All UPS devices report utility power';tone='good';}
  alert.className='power-alert '+tone;set('power-alert-title',title);
  set('power-alert-detail',utilityCount+' utility · '+batteryCount+' on battery · '+otherCount+' other source · '+unknown+' unknown. Observed readings only.');
 }
 if(hadFocus&&focused){const b=Array.from(live.querySelectorAll('[data-dialog]')).find(x=>x.dataset.dialog===focused);if(b)b.focus({preventScroll:true});}
 if(!d.ups.length)add(live,'p','No UPS devices configured. Add one under UPS.','empty');
 if(typeof d.firewall==='boolean'){
  set('dashboard-firewall',d.firewall?'Active':'Inactive');
  document.getElementById('dashboard-firewall').className='metric '+(d.firewall?'good':'critical');
  set('dashboard-protection',d.protection?(d.monitor&&d.firewall?(t.incident_storage?.status==='critical'||t.incident_storage?.status==='unknown'?'Storage blocked':!t.incident_storage?'Status unknown':'Enabled'):'Unavailable'):'Off');
  const protectionText=document.getElementById('dashboard-protection').textContent;set('dashboard-protection-summary',protectionText);set('protection-button-state',protectionText);const pb=document.getElementById('protection-button');if(pb){pb.className='status-action '+(protectionText==='Enabled'?'good':protectionText==='Off'?'critical':'warn');pb.title='Protection: '+protectionText;}
 }
 const storage=t.incident_storage,storageEl=document.getElementById('incident-storage-health');
 if(storageEl){
  const kind=storage?.status;
  const label=kind==='critical'?'Insufficient incident storage — shutdown admission may be refused. Preserve evidence and free space now.':kind==='low'?'Low incident storage headroom — optional history may pause. Free space before an outage.':kind==='ready'?'Incident storage headroom available.':'Incident storage capacity unknown.';
  storageEl.textContent=kind==='ready'?'Storage: ready':kind==='low'?'Storage: running low':kind==='critical'?'Storage: critical':'Storage: unknown';set('storage-health-detail',label+(Number.isFinite(storage?.free_bytes)?' Available: '+(storage.free_bytes/1048576).toFixed(1)+' MiB'+(Number.isFinite(storage.free_inodes)?' · '+storage.free_inodes+' free inodes':''):'') );
  storageEl.className=kind==='critical'?'critical':kind==='low'?'warn':kind==='ready'?'good':'muted';
 }
 const disk=storage?.disk_usage,diskEl=document.getElementById('disk-capacity-warning');
 if(diskEl){
  const pct=disk?.used_percent,level=disk?.status;
  const known=Number.isInteger(pct)&&pct>=0&&pct<=100&&['normal','warning','high','critical'].includes(level);
  const label=level==='critical'?'Critical — expand the VM disk or free space now.':level==='high'?'High — expand or free space soon.':level==='warning'?'Warning — plan disk expansion or cleanup.':'Normal';
  diskEl.textContent=known?'Controller filesystem: '+pct+'% used · '+label:'Controller filesystem usage unknown.';
  diskEl.className=!known?'muted':level==='critical'?'critical':level==='high'||level==='warning'?'warn':'good';
 }
 const reserve=storage?.emergency_reserve,reserveEl=document.getElementById('emergency-reserve-status');
 if(reserveEl){
  const status=reserve?.status;
  const ready=status==='ready'&&Number.isFinite(reserve?.allocated_bytes)&&reserve.allocated_bytes>0;
  reserveEl.textContent=ready?'Emergency reserve: '+Math.floor(reserve.allocated_bytes/1048576)+' MiB allocated.':status==='missing'||status==='partial'?'Emergency reserve not ready — restore free space; automatic replenishment requires stable utility.':'Emergency reserve unavailable or unknown.';
  reserveEl.className=ready?'good':status==='missing'||status==='partial'?'warn':'muted';
 }
 const health=t.health, healthAge=health?d.server_time-health.at:Infinity;
 const healthValid=d.monitor&&health&&Number.isFinite(healthAge)&&healthAge>=0;
 set('receiver-health',!healthValid?'Receiver checks: awaiting verification':health.ok?'Receiver checks: ready':'Receiver checks: attention');
 set('receiver-health-detail',healthValid?Object.entries(health.nodes||{}).map(([a,v])=>a+': '+v).join(', ')+' · '+timeText(health.at):'No current scheduled verification result.');
 const nodeData=new Map((Array.isArray(d.nodes)?d.nodes:[]).map(n=>[n.ip,n]));
 for(const el of document.querySelectorAll('[data-node-status],[data-map-node]')){
  const ip=el.dataset.nodeStatus||el.dataset.mapNode,n=nodeData.get(ip);
  const observed=healthValid?health.nodes?.[ip]:null,pinned=n?n.pinned:el.dataset.enrolled==='yes',stored=n?n.receiver:el.dataset.receiver;
  const ready=pinned&&stored==='live'&&(!healthValid||observed==='live');
  const recovered=pinned&&stored!=='live'&&observed==='live';
  const label=!pinned?'Not connected':ready?'Ready':recovered?'Verification pending':(observed||stored)==='legacy'?'Legacy receiver':'Attention';
  const tone=!pinned?'muted':ready?'good':'warn';
  const detail=label+' · Secure receiver verification, not host power'+(healthValid&&observed?' · Checked '+timeText(health.at):' · No current scheduled result')+(recovered?' · Awaiting independent receiver verification.':'');
  if(el.hasAttribute('data-map-node')){el.setAttribute('class',tone);const title=el.querySelector('title');if(title)title.textContent=detail;}
  else{el.textContent=label;el.className='node-status '+tone;el.title=detail;}
 }
 const timing=document.getElementById('deadline-diagnostics');
 if(timing){
  timing.replaceChildren();const info=t.deadline_diagnostics;
  if(!d.monitor||!fresh||!info||info.status!=='retained_estimates'||!Object.keys(info.nodes||{}).length){
   add(timing,'p',!d.protection?'Automatic protection off':!fresh?'No fresh timing evidence':'No retained cutoff available','muted');
  }else{
   const secs=v=>{if(!Number.isFinite(v)||v<0)return '—';const s=Math.floor(v);return s>=3600?Math.floor(s/3600)+' h '+Math.floor(s%3600/60)+' min':s+' s';};
   for(const [a,n] of Object.entries(info.nodes)){
    const row=add(timing,'div','','settingsrow');
    const detail=add(row,'div','');add(detail,'strong',a+' · '+(n.policy==='all'?'ALL feeds':'ANY feed'));
    add(detail,'small','Battery estimate: '+secs(n.battery_seconds)+' · Positive limit: '+secs(n.positive_seconds)+' · Stage limit: '+secs(n.stage_seconds)+(n.retry_stage_seconds==null?'':' · Retry limit: '+secs(n.retry_stage_seconds)));
    if(n.emergency_estimate)add(detail,'small','Zero-runtime estimate; bounded emergency handling may apply.','muted');
    if(Object.keys(n.feeds||{}).length)add(detail,'small',Object.entries(n.feeds).map(([feed,v])=>feed+': '+secs(v)).join(' · '),'muted');
   }
  }
 }
 const startup=t.startup_reconciliation;
 set('startup-reconciliation',d.monitor&&startup&&Number.isFinite(startup.elapsed_ms)?'Last startup evidence reconciliation: '+(startup.elapsed_ms/1000).toFixed(3)+' s · '+timeText(startup.at):'Startup reconciliation timing unavailable.');
 const ops=document.getElementById('operation-progress');
 if(ops){
  ops.replaceChildren();
  const j=d.manual_job;
  if(j&&!['idle','disabled'].includes(j.state)){
   add(ops,'h3','Manual worker · '+String(j.state).replaceAll('_',' '));
   add(ops,'p',(j.target||'')+' · '+timeText(j.at)+' · completion is not physical verification','muted');
  }
  const labels=[['receiver request lock busy','Receiver request lock busy'],['receiver recorded an uncertain outcome','Receiver recorded an uncertain outcome'],['receiver rejected request','Receiver rejected request; inspect clock, ledger and policy'],['SSH transport failed or timed out','SSH transport failed or timed out'],['capability or SSH unavailable','Readiness check failed'],['shutdown request deadline expired','Request deadline expired'],['coordinated preflight failed','Coordinated preflight failed'],['guest shutdown incomplete','Guest verification incomplete'],['physical poweroff unverified','Accepted; physical poweroff unverified']];
  for(const [label,op] of [['Manual',t.manual_operation],['Automatic',t.automatic_operation]]){
   if(!op)continue;
   const card=add(ops,'div','','operation-card');
   add(card,'h3',label+' · '+(op.status==='running'?'Last reported running':String(op.status||'Latest incident').replaceAll('_',' '))+' · '+timeText(op.updated||op.at));
   const entries=Object.entries(op.nodes||{});
   const counts=Object.create(null);
   for(const [,n] of entries){const state=String(n.state||'unknown');counts[state]=(counts[state]||0)+1;}
   const summary=add(card,'div','','operation-counts');
   for(const [state,count] of Object.entries(counts))add(summary,'span',count+' '+state.replaceAll('_',' '));
   for(const [a,n] of entries){
    const row=add(card,'div','','settingsrow');
    const identity=add(row,'div','');
    add(identity,'span',(n.name||a)+' · '+a);
    const state=String(n.state||'unknown');
    const raw=typeof n.result==='string'?n.result:'';
    const diagnostic=labels.find(([key])=>raw.includes(key));
    if(diagnostic||state==='uncertain'){
     const details=add(identity,'p',diagnostic?diagnostic[1]:'Delivery outcome uncertain','muted small');
     if(state==='uncertain')add(details,'span',' — verify independently; no automatic retry.');
    }
    const color=state==='accepted'?'good':['uncertain','expired','readiness_failed','preflight_failed','guest_barrier_failed','not_sent'].includes(state)?'warn':'muted';
    add(row,'strong',state.replaceAll('_',' '),color);
   }
   if(!entries.length)add(card,'p','No target records available.','muted');
  }
  if(!ops.children.length)add(ops,'p','No recent shutdown activity.','muted');
 }
 set('online-count',online+' / '+d.ups.length);set('monitor-mode',d.monitor?'Active':'Stopped');const mb=document.getElementById('monitor-button');if(mb){mb.className='status-action '+(d.monitor?'good':'critical');mb.title=d.monitor?'Monitoring active':'Monitoring stopped';}
 refreshMs=fresh&&(batteryCount||criticalCount)?2000:5000;
 note.textContent=d.monitor?'Poll interval '+(t.poll_seconds??d.poll)+' s · Dashboard refresh '+(refreshMs/1000)+' s · Last poll '+(fresh?timeText(t.at):Number.isFinite(age)?'stale / clock anomaly ('+age.toFixed(1)+' s)':'waiting for valid telemetry'):'Monitoring stopped. Start UPS monitoring to see live data.';
}
async function refresh(force=false){
 if(refreshPending){
  if(!force)return;
  try{await refreshPending}catch{}
  return refresh(true);
 }
 clearTimeout(refreshTimer);
 const refreshStatus=document.getElementById('ups-refresh-status');
 const refreshButton=document.getElementById('ups-refresh');
 if(force&&refreshStatus)refreshStatus.textContent='Refreshing…';
 if(force&&refreshButton)refreshButton.disabled=true;
 try{
  if(!live||document.hidden||probeBusy){if(force&&refreshStatus)refreshStatus.textContent='Busy; try again.';return;}
  const dashboard=document.getElementById('dashboard'),ups=document.getElementById('ups');
  if(dashboard?.hidden&&ups?.hidden)return;
  refreshPending=fetch('/pveups-local-telemetry',{signal:AbortSignal.timeout(10000),cache:'no-store',credentials:'same-origin'}).then(async response=>{if(response.status===401){window.location.replace('/login');throw Error('Session expired')}if(!response.ok)throw Error('HTTP '+response.status);return response.json()});
  render(await refreshPending);
  if(force&&refreshStatus)refreshStatus.textContent='Latest monitor readings loaded';
 }catch{if(force&&refreshStatus)refreshStatus.textContent='Refresh failed';if(last)render({...last,telemetry:{}});for(const id of ['dashboard-firewall','dashboard-protection','dashboard-protection-summary','protection-button-state','monitor-mode'])set(id,'Unknown');for(const id of ['monitor-button','protection-button']){const el=document.getElementById(id);if(el)el.className='status-action warn'}for(const el of document.querySelectorAll('[data-node-status],[data-map-node]')){if(el.hasAttribute('data-map-node')){el.setAttribute('class','warn');const title=el.querySelector('title');if(title)title.textContent='Receiver status unavailable';}else if(el.dataset.enrolled==='yes'){el.textContent='Attention';el.className='node-status warn'}}if(note)note.textContent='Live refresh unavailable; retrying. Readings hidden.';set('online-count','—');if(live)for(const card of live.querySelectorAll('.ups-card')){card.className='tile ups-card muted';const state=card.querySelector('.state');if(state)state.textContent='Refresh unavailable — stale';}for(const cell of document.querySelectorAll('[data-reading="state"]')){cell.textContent='Refresh unavailable — stale';cell.className='state muted';}for(const cell of document.querySelectorAll('[id^="detail-"][id$="-state"]'))cell.textContent='Refresh unavailable — stale';}
 finally{refreshPending=null;if(refreshButton)refreshButton.disabled=false;if(live)refreshTimer=setTimeout(refresh,refreshMs);}
}
document.addEventListener('click',e=>{
 const jump=e.target.closest('[data-settings-jump]');
 if(jump){
  for(const tile of document.querySelectorAll('[data-settings-tile]'))tile.hidden=tile.dataset.settingsTile!==jump.dataset.settingsJump;
  for(const button of document.querySelectorAll('[data-settings-jump]'))button.setAttribute('aria-pressed',String(button===jump));
  const section=Array.from(document.querySelectorAll('[data-settings-tile]')).find(x=>x.dataset.settingsTile===jump.dataset.settingsJump)?.querySelector('section');
  if(section){section.tabIndex=-1;section.focus({preventScroll:true});}
 }
 const b=e.target.closest('#ups-refresh,[data-dialog^="details-"]');
 if(b)refresh(true);
 if(b?.id==='ups-refresh')loadHistoryPreviews(true);
});
const settingsDefault=document.querySelector('[data-settings-jump=network]');if(settingsDefault){for(const tile of document.querySelectorAll('[data-settings-tile]'))tile.hidden=tile.dataset.settingsTile!=='network';settingsDefault.setAttribute('aria-pressed','true');}
if(live)refresh();
document.addEventListener('ups-control-ups-open',()=>loadHistoryPreviews());
window.addEventListener('hashchange',()=>{if(!location.hash||['#dashboard','#ups'].includes(location.hash))refresh();if(location.hash==='#ups')setTimeout(()=>loadHistoryPreviews(),0)});
if(document.getElementById('ups')&&!document.getElementById('ups').hidden&&location.hash==='#ups')setTimeout(()=>loadHistoryPreviews(),0);
if(location.hash==='#history')setTimeout(()=>loadComparison(),0);
document.addEventListener('visibilitychange',()=>{if(document.hidden&&last)render({...last,telemetry:{}});else if(!document.hidden)refresh()});
for(const button of document.querySelectorAll('button[data-local-probe]')){
 const form=button.form;if(!form)continue;
 form.addEventListener('submit',async event=>{
  if(event.submitter!==button)return;
  event.preventDefault();if(probeBusy)return;
  const output=form.querySelector('.local-probe-result'),buttons=form.querySelectorAll('button');
  output.hidden=false;output.textContent='Testing read-only SNMP connection…';
  const body=new URLSearchParams(new FormData(form));body.set('probe','yes');
  probeBusy=true;for(const b of buttons)b.disabled=true;
  try{if(refreshPending){try{await refreshPending}catch{}}
   const response=await fetch('/probe',{method:'POST',body,credentials:'same-origin',cache:'no-store'});
   if(response.status===401){window.location.replace('/login');return;}
   output.textContent=(response.ok?'':'HTTP '+response.status+' — ')+await response.text();
  }catch{output.textContent='Connection test could not complete. No settings were saved.';}
  finally{probeBusy=false;for(const b of buttons)b.disabled=false;}
 });
}
})();"""

UI_THEME_JS = r"""(function(){
'use strict';
const root=document.documentElement;
function apply(theme){root.dataset.theme=theme==='light'?'light':'dark';try{localStorage.setItem('pveups-theme',root.dataset.theme)}catch{};const b=document.getElementById('theme-toggle');if(b){b.textContent=root.dataset.theme==='dark'?'☀ Light':'☾ Dark';b.setAttribute('aria-label','Switch to '+(root.dataset.theme==='dark'?'light':'dark')+' theme');}}
try{apply(localStorage.getItem('pveups-theme')||'dark')}catch{apply('dark')}
document.addEventListener('DOMContentLoaded',()=>{apply(root.dataset.theme||'dark');const b=document.getElementById('theme-toggle');if(b)b.addEventListener('click',()=>apply(root.dataset.theme==='dark'?'light':'dark'));});
})();"""
UI_HISTORY_JS = r"""(function(){
'use strict';
const sidebarToggle=document.getElementById('sidebar-toggle');
if(sidebarToggle){
 const apply=collapsed=>{document.body.classList.toggle('sidebar-collapsed',collapsed);sidebarToggle.setAttribute('aria-expanded',String(!collapsed));sidebarToggle.setAttribute('aria-label',collapsed?'Expand sidebar':'Collapse sidebar')};
 try{apply(localStorage.getItem('pveups-sidebar')==='collapsed')}catch{}
 sidebarToggle.addEventListener('click',()=>{const collapsed=!document.body.classList.contains('sidebar-collapsed');apply(collapsed);try{localStorage.setItem('pveups-sidebar',collapsed?'collapsed':'expanded')}catch{}});
}
const controls=document.getElementById('history-zoom'),scale=document.getElementById('history-scale'),pan=document.getElementById('history-pan'),reset=document.getElementById('history-reset'),status=document.getElementById('history-viewport');
if(!controls||!scale||!pan||!reset||!status)return;
const start=Number(controls.dataset.start),end=Number(controls.dataset.end),span=end-start;
if(!Number.isFinite(span)||span<=0||!Number.isFinite(start)||!Number.isFinite(end))return;
const plots=Array.from(document.querySelectorAll('.history-plot'));
if(!plots.length)return;
const utc=t=>new Date(t*1000).toISOString().slice(0,16).replace('T',' ')+' UTC';
function render(){
 const factor=[1,2,4,8].includes(Number(scale.value))?Number(scale.value):1;
 const pos=Math.max(0,Math.min(1,Number(pan.value)/1000));
 const fraction=(1-1/factor)*pos,first=start+span*fraction,last=first+span/factor;
 const left=56+648*fraction;
 for(const svg of plots){
  const plot=svg.querySelector('[data-history-plot]');
  if(!plot)continue;
  plot.setAttribute('transform','translate('+(56-factor*left)+' 0) scale('+factor+' 1)');
  for(const dot of plot.querySelectorAll('ellipse'))dot.setAttribute('rx',String(2.5/factor));
  const a=svg.querySelector('[data-history-edge="start"]'),b=svg.querySelector('[data-history-edge="end"]');
  if(a)a.textContent=utc(first);if(b)b.textContent=utc(last);
 }
 pan.disabled=factor===1;pan.setAttribute('aria-valuetext',utc(first)+' to '+utc(last));
 status.textContent='Visible range: '+utc(first)+' — '+utc(last);
}
scale.addEventListener('change',render);pan.addEventListener('input',render);
reset.addEventListener('click',()=>{scale.value='1';pan.value='1000';render()});
controls.hidden=false;render();
})();"""
UI_LOG_JS = r"""(function(){
'use strict';
const form=document.querySelector('#events form input[name="action"][value="logs"]')?.form;
const output=document.getElementById('event-log'),status=document.getElementById('event-log-status'),search=document.getElementById('event-search'),level=document.getElementById('event-level'),raw=document.getElementById('event-raw');
const category=document.getElementById('event-category'),incidents=document.getElementById('incident-cards'),incidentStatus=document.getElementById('incident-refresh-status');
if(!form||!output||!status||!search||!level||!category)return;
let lines=[],loaded=false,busy=false,queued=false;
function node(parent,tag,text,cls){const el=document.createElement(tag);el.textContent=text;if(cls)el.className=cls;parent.appendChild(el);return el;}
function parse(line,index){
 // short-iso has an explicit timestamp and journal prefix. Never infer an
 // error severity from arbitrary words within a message.
 const match=line.match(/^(\d{4}-\d\d-\d\dT\S+)\s+(.*)$/);
 const at=match?Date.parse(match[1]):NaN;
 let body=match?match[2].replace(/^[^\s]+\s+[^:]+:\s*/,''):line;
 const source=match?match[2].slice(0,match[2].length-body.length):'';
 // Python logging includes its own local timestamp without a zone. Keep
 // the offset-aware journal timestamp for display.
 body=body.replace(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3}\s+/,'');
 const severity=body.match(/^(DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL)\b\s*:?\s*/);
 const type=severity?severity[1]:'';
 const kind=['ERROR','CRITICAL'].includes(type)?'error':['WARN','WARNING'].includes(type)?'warning':type==='INFO'?'info':'unknown';
 const message=severity?body.slice(severity[0].length):body;
 const routine=kind==='info'&&/^UPS\s+\d{1,3}(?:\.\d{1,3}){3}\s+\{/.test(message)&&message.includes("'battery_status'")&&message.includes("'runtime'")&&message.includes("'source'");
 return {line,at,type,kind,message,routine,index,source};
}
function localTime(at){return Number.isFinite(at)?new Date(at).toLocaleString():'Time not recorded';}
function localize(){for(const el of document.querySelectorAll('[data-incident-epoch]')){const at=Number(el.dataset.incidentEpoch);if(Number.isFinite(at))el.textContent=localTime(at*1000);}}
function filter(){
 if(!loaded)return;
 const q=search.value.toLowerCase(),l=level.value,showRoutine=document.getElementById('event-routine')?.checked;
 const visible=lines.map(parse).filter(r=>(showRoutine||!r.routine)&&r.line.toLowerCase().includes(q));
 for(const kind of ['all','error','warning','info','unknown']){
  const el=document.getElementById('event-count-'+kind);if(el)el.textContent=String(kind==='all'?visible.length:visible.filter(r=>r.kind===kind).length);
 }
 for(const b of document.querySelectorAll('[data-event-level]'))b.setAttribute('aria-pressed',String(b.dataset.eventLevel===l));
 const matches=visible.filter(r=>l==='all'||r.kind===l);
 const groups=[];
 for(const r of matches){
  const prior=groups.at(-1);
  if(prior&&prior.entries.at(-1).index+1===r.index&&prior.source===r.source&&prior.kind===r.kind&&prior.message===r.message&&prior.type===r.type){prior.entries.push(r);continue;}
  groups.push({...r,entries:[r]});
 }
 output.replaceChildren();
 for(const group of groups){
  const row=node(output,'article','','event-row'),meta=node(row,'div',''),main=node(row,'div','');
  node(meta,'span',group.type||'Unclassified','state '+({error:'critical',warning:'warn',info:'good',unknown:'muted'}[group.kind]));
  node(meta,'small',localTime(group.at));
  node(main,'h3',group.message||'(Empty message)');
  if(group.entries.length>1)node(main,'small',group.entries.length+' matching entries · oldest '+localTime(group.entries.at(-1).at));
  const detail=node(main,'details','');node(detail,'summary','Recorded log '+(group.entries.length>1?'entries':'entry'));node(detail,'pre',group.entries.map(r=>r.line).join('\n'));
 }
 if(!groups.length)node(output,'p','No matching events.','muted');
 status.textContent=matches.length+' / '+lines.length+' log lines · '+groups.length+' displayed groups · newest first · routine readings hidden unless selected';
}
async function refreshIncidents(){
 if(!incidents)return;
 if(incidentStatus)incidentStatus.textContent='Refreshing…';
 try{
  const res=await fetch('/pveups-incident-summary',{credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(15000)});
  if(res.redirected||res.status===401){window.location.replace('/login');return;}
  if(!res.ok)throw Error('unavailable');
  const incoming=new DOMParser().parseFromString(await res.text(),'text/html');
  incidents.replaceChildren(...Array.from(incoming.body.childNodes));localize();
  if(incidentStatus)incidentStatus.textContent='Latest recorded evidence';
 }catch{if(incidentStatus)incidentStatus.textContent='Refresh unavailable · showing previous evidence';}
}
search.addEventListener('input',filter);level.addEventListener('change',filter);document.getElementById('event-routine')?.addEventListener('change',filter);
for(const b of document.querySelectorAll('[data-event-level]'))b.addEventListener('click',()=>{level.value=b.dataset.eventLevel;filter();});
document.addEventListener('click',async e=>{
 const b=e.target.closest('[data-event-copy]');if(!b)return;
 const el=document.getElementById(b.dataset.eventCopy);if(!el)return;
 try{await navigator.clipboard.writeText(el.textContent);b.textContent='Copied';}catch{b.textContent='Copy unavailable — select text';}
});
async function load(refresh=false){
 if(busy){queued=true;return;}
 const selected=category.value;
 const button=form.querySelector('button');busy=true;button.disabled=true;status.textContent='Loading logs…';
 try{
  const body=new URLSearchParams(new FormData(form));body.set('category',selected);
  const res=await fetch('/logs',{method:'POST',body,credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(15000)});
  if(res.status===401){window.location.replace('/login');return;}
  const text=await res.text();
  if(!res.ok){status.textContent='Log request failed (HTTP '+res.status+'). '+text;return;}
  if(category.value!==selected)return;
  lines=text.trim()?text.trimEnd().split('\n').reverse():[];loaded=true;if(raw)raw.textContent=text||'No logs recorded.';filter();output.scrollTop=0;
  if(refresh)await refreshIncidents();
 }catch{status.textContent='Could not load logs. Retry.';}
 finally{busy=false;button.disabled=false;if(queued){queued=false;load();}}
}
form.addEventListener('submit',e=>{e.preventDefault();load(true);});
category.addEventListener('change',()=>{loaded=false;lines=[];load();});
document.addEventListener('ups-control-events-open',()=>{localize();load(true);});
localize();
if(!document.getElementById('events').hidden)load(true);
})();"""
UI_LAYOUT_JS = r"""(function(){
'use strict';
document.documentElement.classList.add('js-ready');
const uiStatus=document.getElementById('ui-update-state');
const uiPending=uiStatus&&['queued','checking','downloading','verifying','backing_up','installing','validating','rolling_back'].includes(uiStatus.dataset.state);
if(uiPending){
 const captions={queued:'Queued…',checking:'Checking for updates…',downloading:'Downloading…',verifying:'Verifying…',backing_up:'Creating recovery backup…',installing:'Installing…',validating:'Validating installation…',rolling_back:'Restoring previous UI…'};
 const refreshUI=async()=>{
  try{
   const res=await fetch('/ui-theme-update-status',{credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(5000)});
   if(!res.ok||res.redirected)return;
   const d=await res.json();
   if(!Object.hasOwn(captions,d.state)){location.reload();return}
   const current=document.getElementById('ui-update-state');
   if(current)current.textContent=captions[d.state];
   const revision=document.getElementById('ui-available');
   if(revision&&typeof d.available==='string'&&/^[0-9a-f]{40}$/.test(d.available))revision.textContent=d.available.slice(0,12);
  }catch{}
  setTimeout(refreshUI,2000);
 };
 setTimeout(refreshUI,1000);
}
const pages=['dashboard','ups','protection','events','history','settings'];
const sub={nodes:'protection',policy:'protection',network:'settings',security:'settings',monitoring:'settings',notifications:'settings',backups:'settings',updates:'settings'};
const defaults={protection:'nodes'};
let selection='dashboard',initial=true;
const stickyHeader=document.querySelector('header');
function headerOffset(){
 if(stickyHeader)document.documentElement.style.setProperty('--sticky-offset',Math.ceil(stickyHeader.getBoundingClientRect().height+12)+'px');
}
headerOffset();
const sidebarToggle=document.getElementById('sidebar-toggle');
if(sidebarToggle){
 const applySidebar=(collapsed)=>{document.body.classList.toggle('sidebar-collapsed',collapsed);sidebarToggle.setAttribute('aria-expanded',String(!collapsed));sidebarToggle.setAttribute('aria-label',collapsed?'Expand sidebar':'Collapse sidebar');};
 try{applySidebar(localStorage.getItem('pveups-sidebar')==='collapsed')}catch{}
 sidebarToggle.addEventListener('click',()=>{const collapsed=!document.body.classList.contains('sidebar-collapsed');applySidebar(collapsed);try{localStorage.setItem('pveups-sidebar',collapsed?'collapsed':'expanded')}catch{}});
}
if(stickyHeader&&typeof ResizeObserver!=='undefined')new ResizeObserver(headerOffset).observe(stickyHeader);
function route(){
 headerOffset();
 let target=location.hash.slice(1);
 const result=document.querySelector('[data-result-route]');
 if(initial&&result){target=result.dataset.resultRoute;history.replaceState(null,'',location.pathname+location.search+'#'+target);}
 initial=false;
 if(!pages.includes(target)&&!sub[target]){try{target=sessionStorage.getItem('pveups-page')||'dashboard'}catch{target='dashboard'}}
 if(!pages.includes(target)&&!sub[target])target='dashboard';
 if(sub[target]==='settings'){document.querySelector('[data-settings-jump="'+target+'"]')?.click();target='settings';}
 selection=target;const page=sub[target]||target,tab=sub[target]?target:defaults[page];

 for(const p of document.querySelectorAll('[data-page]'))p.hidden=p.dataset.page!==page;
 for(const p of document.querySelectorAll('[data-subpage]'))p.hidden=p.dataset.subpage!==tab;
 const protectionHeading=document.getElementById('protection-page-title');if(protectionHeading)protectionHeading.textContent=tab==='nodes'?'Proxmox':'Shutdown protection';
 for(const a of document.querySelectorAll('nav a[data-nav]')){if(a.dataset.nav===(page==='protection'&&tab==='nodes'?'nodes':page))a.setAttribute('aria-current','page');else a.removeAttribute('aria-current')}
 for(const a of document.querySelectorAll('a[data-subnav]')){if(a.dataset.subnav===tab)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current')}
 window.scrollTo(0,0);
 try{sessionStorage.setItem('pveups-page',target)}catch{}
 if(page==='events')document.dispatchEvent(new Event('ups-control-events-open'));
 if(page==='ups')document.dispatchEvent(new Event('ups-control-ups-open'));
 if(page==='history')document.dispatchEvent(new Event('ups-control-history-open'));
}
window.addEventListener('hashchange',route);route();
const dismiss=document.getElementById('ui-dismiss-result');if(dismiss)dismiss.addEventListener('click',()=>{const result=document.getElementById('ui-action-result');if(result)result.remove();});
const modal=document.getElementById('ui-dialog'),slot=document.getElementById('ui-dialog-slot'),title=document.getElementById('ui-dialog-title');
document.querySelector('[data-protection-toggle]')?.addEventListener('click',()=>{
 const review=document.querySelector('#policy [data-dialog=protection-review]');
 if(review){review.click();return;}
 const enable=document.querySelector('#policy input[name=action][value=enable_protection]')?.form;
 if(enable)enable.requestSubmit();
});
let moved=null,placeholder=null,trigger=null;
let ghChecking=false;
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function refreshGithub(form=null){
 if(ghChecking)return;
 ghChecking=true;
 let card=document.querySelector('#software-update [data-gh-state]');
 try{
  if(form){
   if(!card)return;
   for(const button of card.querySelectorAll('button'))button.disabled=true;
   const message=card.querySelector('[data-gh-message]');if(message)message.textContent='Checking approved release…';
   const response=await fetch('/action',{method:'POST',credentials:'same-origin',headers:{'Accept':'text/plain'},body:new URLSearchParams(new FormData(form)),signal:AbortSignal.timeout(15000)});
   if(!response.ok)throw Error(await response.text());
  }
  for(let i=0;i<60;i++){
   if(!modal?.open||moved?.id!=='software-update')return;
   const response=await fetch('/pveups-update-status',{credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(5000)});
   if(response.redirected){window.location.replace('/login');return;}
   if(response.ok){
    const incoming=new DOMParser().parseFromString(await response.text(),'text/html').querySelector('[data-gh-state]');
    card=document.querySelector('#software-update [data-gh-state]');
    if(!incoming||!card)throw Error('Update status unavailable');
    card.replaceWith(incoming);card=incoming;
    if(!['queued','checking','installing'].includes(card.dataset.ghState))return;
   }
   await pause(2000);
  }
  throw Error('Check still pending. Reopen Update to review its status.');
 }catch(error){card=document.querySelector('#software-update [data-gh-state]');if(card){const message=card.querySelector('[data-gh-message]');if(message)message.textContent=error.message||'Update check unavailable';}}
 finally{ghChecking=false;if(card)for(const button of card.querySelectorAll('button'))button.disabled=false;}
}
document.addEventListener('submit',e=>{if(e.target.matches('form[data-gh-check]')&&modal?.open){e.preventDefault();refreshGithub(e.target);}});
function close(){if(!modal)return;if(modal.open)modal.close();restore();}
function restore(){if(moved&&placeholder){placeholder.replaceWith(moved);moved.open=false;for(const input of moved.querySelectorAll('input[type=password]'))input.value='';for(const result of moved.querySelectorAll('.local-probe-result')){result.textContent='';result.hidden=true;}}moved=null;placeholder=null;slot.replaceChildren();if(trigger&&trigger.isConnected)trigger.focus();trigger=null}
if(modal){modal.addEventListener('close',restore);document.getElementById('ui-dialog-close').addEventListener('click',close);}
document.querySelector('[data-update-backups]')?.addEventListener('click',()=>{close();});
document.addEventListener('click',e=>{
 const review=e.target.closest('[data-review-link],[data-review-node]');
 if(!review)return;
 if(review.hasAttribute('data-review-node')){
  e.preventDefault();const ip=review.dataset.reviewNode;close();location.hash='nodes';
  document.querySelector('#nodes [data-dialog="node-'+CSS.escape(ip)+'"]')?.click();
 }else{close();}
});
document.addEventListener('click',e=>{
 const b=e.target.closest('[data-dialog]');if(!b||!modal||typeof modal.showModal!=='function')return;
 const d=document.getElementById(b.dataset.dialog);if(!d)return;
 e.preventDefault();
 if(modal.open)return;
 placeholder=document.createComment('dialog position');d.before(placeholder);moved=d;trigger=b;title.textContent=d.querySelector('summary').textContent;slot.appendChild(d);d.open=true;modal.showModal();
 if(d.id==='software-update'){const card=d.querySelector('[data-gh-state]');if(card){const form=card.querySelector('form[data-gh-check]');if(form)refreshGithub(form);else if(['queued','checking','installing'].includes(card.dataset.ghState))refreshGithub();}}
});
// Reopen the same dialog after a successful update POST/refresh. The
// marker is only a presentation preference and never authorizes an action.
const themeForm=document.querySelector('#software-update form input[name=action][value=ui_theme_update]')?.form;
if(themeForm)themeForm.addEventListener('submit',()=>{try{sessionStorage.setItem('pveups-ui-update-dialog','1')}catch{}});
let resumeTheme=false;try{resumeTheme=sessionStorage.getItem('pveups-ui-update-dialog')==='1';if(!uiPending)sessionStorage.removeItem('pveups-ui-update-dialog')}catch{}
if(resumeTheme&&modal&&uiStatus)document.querySelector('header [data-dialog=software-update]')?.click();
const shutdownDialog=document.getElementById('shutdown-dialog');
if(shutdownDialog){
 const opener=document.getElementById('shutdown-open'), target=document.querySelector('[name=shutdown_target]'), cancel=document.getElementById('shutdown-cancel'), form=shutdownDialog.querySelector('form'), submit=form.querySelector('button[type=submit]'), next=document.getElementById('shutdown-next'), step=document.getElementById('shutdown-step');
 let sending=false,trigger=null,reviewedTarget=null;
 function reset(){
  sending=false;reviewedTarget=null;form.reset();form.elements.ip.value='';form.elements.review.value='';form.elements.confirm.value='';
  submit.hidden=true;submit.disabled=true;next.hidden=false;
  step.textContent='Step 1 of 2 — Review the target.';
 }
 function open(value,button){
  if(shutdownDialog.open||sending||!value||opener.disabled)return;
  const option=Array.from(target.options).find(o=>o.value===value);
  if(!option)return;
  reset();trigger=button;form.elements.ip.value=value;
  document.getElementById('shutdown-target-name').textContent=option.text;
  // Keep the dialog outside hidden navigation pages for direct node/group actions.
  if(shutdownDialog.parentElement!==document.body)document.body.appendChild(shutdownDialog);
  shutdownDialog.showModal();cancel.focus();
 }
 reset();
 opener.addEventListener('click',()=>open(target.value,opener));
 document.addEventListener('click',e=>{
  const button=e.target.closest('[data-shutdown-target],[data-dashboard-shutdown]');
  if(button&&!button.disabled)open(button.dataset.shutdownTarget||button.dataset.dashboardShutdown,button);
 });
 next.addEventListener('click',e=>{
  e.preventDefault();
  if(!shutdownDialog.open||sending||!form.elements.ip.value)return;
  reviewedTarget=form.elements.ip.value;
  form.elements.review.value='yes';next.hidden=true;
  submit.hidden=false;submit.disabled=false;
  step.textContent='Step 2 of 2 — Final confirmation: send actual shutdown requests now?';
  cancel.focus();
 });
 function cancelShutdown(e){
  e.preventDefault();
  if(sending)return;
  const previous=trigger;
  trigger=null;reset();shutdownDialog.close();
  if(previous?.isConnected)previous.focus();
 }
 cancel.addEventListener('click',cancelShutdown);
 shutdownDialog.addEventListener('cancel',cancelShutdown);
 shutdownDialog.addEventListener('close',()=>{
  if(shutdownDialog.open||sending)return;
  const previous=trigger;trigger=null;reset();
  if(previous?.isConnected)previous.focus();
 });
 form.addEventListener('submit',e=>{
  if(!shutdownDialog.open||sending||e.submitter!==submit||submit.disabled||submit.hidden||form.elements.review.value!=='yes'||!reviewedTarget||form.elements.ip.value!==reviewedTarget){e.preventDefault();return;}
  sending=true;form.elements.confirm.value='yes';submit.disabled=true;next.disabled=true;cancel.disabled=true;opener.disabled=true;
 });
}
function refreshUpsPicker(picker){
 const all=picker.querySelector('[name=all_ups]');
 const choices=Array.from(picker.querySelectorAll('[name^=assigned_ups_]'));
 for(const choice of choices){choice.disabled=all.checked;if(all.checked)choice.checked=true;}
 const summary=picker.closest('details.inline-ups')?.querySelector('summary');
 if(summary)summary.textContent=all.checked?'All UPS devices (ANY)':choices.filter(i=>i.checked).map(i=>i.closest('label').textContent.trim()).join(', ')||'Select UPS devices';
}
for(const picker of document.querySelectorAll('[data-ups-picker]')){
 refreshUpsPicker(picker);
 picker.addEventListener('change',()=>refreshUpsPicker(picker));
}
const assignmentForm=document.getElementById('assignment-form');
if(assignmentForm){
 assignmentForm.addEventListener('submit',event=>{
  const rows=[];
  for(const row of document.querySelectorAll('#assignment-table [data-assignment-node]')){
   const all=row.querySelector('[name=all_ups]').checked;
   const selected=Array.from(row.querySelectorAll('[name^=assigned_ups_]:checked')).map(i=>i.name.slice('assigned_ups_'.length));
   if(!all&&!selected.length){event.preventDefault();window.alert('Select at least one UPS for '+row.dataset.assignmentNode+' or choose All registered UPS devices.');return;}
   rows.push([row.dataset.assignmentNode,row.querySelector('[name=cluster]').value,all?'all':'selected',all?[]:selected]);
  }
  assignmentForm.elements.assignments.value=JSON.stringify(rows);
 });
}
const allowEditor=document.getElementById('allowlist-editor');
if(allowEditor){
 const form=allowEditor.closest('form'), raw=form.elements.clients, rows=document.getElementById('allowlist-rows'), add=document.getElementById('allowlist-add'), message=document.getElementById('allowlist-message');
 function values(){return Array.from(rows.querySelectorAll('input')).map(i=>i.value.trim());}
 function sync(){
  const all=values();raw.value=all.join(',');add.disabled=all.length>=16;
  for(const button of rows.querySelectorAll('button'))button.disabled=all.length<=1;
  message.textContent=all.length+' of 16 entries. Current browser access must remain allowed.';
 }
 function row(value,focus=false){
  const line=document.createElement('div');line.className='allowlist-row';
  const label=document.createElement('label');label.textContent='IPv4 address / CIDR';
  const input=document.createElement('input');input.type='text';input.required=true;input.value=value;input.placeholder='192.0.2.10 or 192.0.2.0/24';input.autocomplete='off';input.addEventListener('input',sync);
  const remove=document.createElement('button');remove.type='button';remove.className='danger';remove.textContent='Remove';remove.setAttribute('aria-label','Remove IP or network');
  remove.addEventListener('click',()=>{if(rows.children.length>1){line.remove();sync();}});
  label.appendChild(input);line.append(label,remove);rows.appendChild(line);sync();if(focus)input.focus();
 }
 const initial=raw.value.split(',').map(x=>x.trim()).filter(Boolean);
 raw.type='hidden';raw.closest('label').dataset.allowlistRaw='';raw.closest('label').hidden=true;raw.required=false;
 for(const value of initial)row(value);
 if(!initial.length)row('');
 add.addEventListener('click',()=>{if(rows.children.length<16)row('',true);});
 form.addEventListener('submit',event=>{
  sync();form.elements.remove_review.value='';form.elements.remove_confirm.value='';
  const removed=initial.filter(net=>!values().includes(net));
  if(removed.length){
   // Conservative review of edited or removed rows; the broker independently checks actual address coverage.
   if(!window.confirm('Review removed or changed allowlist entries:\n'+removed.join('\n')+'\nContinue?')){
    event.preventDefault();return;
   }
   form.elements.remove_review.value='yes';
   if(!window.confirm('Final confirmation: apply changes that may revoke management access?')){
    form.elements.remove_review.value='';event.preventDefault();return;
   }
   form.elements.remove_confirm.value='yes';
  }
 });allowEditor.hidden=false;
}
const removeDialog=document.getElementById('remove-node-dialog');
if(removeDialog){
 const removeForm=removeDialog.querySelector('form'), cancel=document.getElementById('remove-node-cancel'), submit=removeForm.querySelector('button[type=submit]');
 let removeTrigger=null, submitting=false;
 document.addEventListener('click',e=>{
  const b=e.target.closest('[data-remove-node]');
  if(!b||removeDialog.open||typeof removeDialog.showModal!=='function')return;
  removeTrigger=b;submitting=false;submit.disabled=false;
  removeForm.elements.ip.value=b.dataset.removeNode;
  removeForm.elements.enrollment_id.value=b.dataset.enrollmentId;
  removeForm.elements.confirm.value='';
  document.getElementById('remove-node-target').textContent=b.dataset.nodeName+' · '+b.dataset.removeNode;
  removeDialog.showModal();cancel.focus();
 });
 cancel.addEventListener('click',()=>removeDialog.close());
 removeDialog.addEventListener('close',()=>{
  if(!submitting){removeForm.reset();removeForm.elements.confirm.value='';if(removeTrigger?.isConnected)removeTrigger.focus();}
  removeTrigger=null;
 });
 removeForm.addEventListener('submit',e=>{
  if(!removeDialog.open||!removeTrigger||submitting||e.submitter!==submit){e.preventDefault();return;}
  submitting=true;removeForm.elements.confirm.value='yes';submit.disabled=true;
 });
}
for(const form of document.querySelectorAll('form'))form.addEventListener('submit',e=>{
 if(e.submitter&&e.submitter.hasAttribute('data-local-probe'))return;
 const source=form.querySelector('input[name="_ui_page"]')||document.createElement('input');
 source.type='hidden';source.name='_ui_page';source.value=selection;if(!source.isConnected)form.appendChild(source);
 try{sessionStorage.setItem('pveups-page',selection)}catch{}
});

async function copyCompleteScript(raw,preview,status){
 const full=raw.endsWith('\n')?raw:raw+'\n';
 if(navigator.clipboard?.writeText){
  try{await navigator.clipboard.writeText(full);status.textContent='Entire script copied. Paste once into the intended Proxmox console.';return}catch{}
 }
 // Self-signed TLS or browser policy may disable Clipboard API. Try
 // copying an unformatted textarea inside the active dialog.
 const field=document.createElement('textarea');
 field.value=full;field.readOnly=true;field.style.cssText='position:fixed;top:0;left:0;width:1px;height:1px;opacity:0';
 const parent=preview.closest('dialog')||document.body;
 const focused=document.activeElement;parent.append(field);
 try{field.focus();field.select();if(document.execCommand('copy')){status.textContent='Entire script copied. Paste once into the intended Proxmox console.';return}}
 catch{}finally{field.remove();focused?.focus()}
 preview.hidden=false;
 const range=document.createRange();range.selectNodeContents(preview);
 const sel=window.getSelection();sel.removeAllRanges();sel.addRange(range);
 status.textContent='Entire script selected. Press Ctrl+C, or download the .sh file.';
}
document.getElementById('copy-cleanup')?.addEventListener('click',()=>{
 const preview=document.getElementById('cleanup-code');
 copyCompleteScript(preview.textContent,preview,document.getElementById('cleanup-status'));
});
const code=document.getElementById('enroll-command'),copy=document.querySelector('[data-copy-enrollment]');
if(code){
 const raw=code.textContent;
 const token=/(#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b\d+\b|\b(?:bash|sudo|apt-get|systemctl|sshd|ssh-keygen|useradd|passwd|visudo|python3|import|from|def|if|else|elif|return|try|except|for|in|raise|run|capture|print|set|export|trap|cat|fi|then)\b)/g;
 const frag=document.createDocumentFragment();let pos=0;
 for(const m of raw.matchAll(token)){
  frag.append(document.createTextNode(raw.slice(pos,m.index)));
  const x=document.createElement('span'),v=m[0];x.className='syntax-'+(v.startsWith('#')?'comment':v.startsWith('"')||v.startsWith("'")?'string':/^\d/.test(v)?'number':'command');x.textContent=v;frag.append(x);pos=m.index+v.length;
 }
 frag.append(document.createTextNode(raw.slice(pos)));code.replaceChildren(frag);
 if(copy)copy.addEventListener('click',async()=>{
  const status=document.getElementById('enroll-copy-status');
  await copyCompleteScript(raw,code,status);
 });
}
const enrollment=document.querySelector('[data-enrollment-open]');
if(enrollment){if(typeof modal?.showModal==='function')enrollment.click();else{const d=document.getElementById(enrollment.dataset.dialog);if(d)d.open=true;}}
})();
;(()=>{
  const scenario=document.querySelector('#test-virtual-form select[name="scenario"]');
  if(!scenario)return;
  const custom=[...document.querySelectorAll('#test-virtual-form input[type="number"]')];
  const update=()=>{for(const el of custom)el.disabled=scenario.value!=='custom';};
  scenario.addEventListener('change',update);update();
  const copy=document.getElementById('test-copy-journal'),code=document.getElementById('test-journal-command'),note=document.getElementById('test-copy-note');
  if(copy&&code&&note)copy.addEventListener('click',async()=>{
    try{await navigator.clipboard.writeText(code.textContent);note.textContent='Command copied.';}
    catch{note.textContent='Clipboard unavailable. Select and copy the command manually.';}
  });
})();

for(const form of document.querySelectorAll('form[data-profile]')){
 const fields=form.elements;
 function update(){
  const v3=fields.version.value==='3',level=fields.level.value;
  const same=form.dataset.profile===fields.version.value&&form.dataset.address===fields.ip.value;
  const auth=v3&&level!=='noAuthNoPriv',priv=v3&&level==='authPriv';
  for(const [key,visible] of Object.entries({user:v3,level:v3,auth,authpass:auth,privacy:priv,privpass:priv,community:!v3})){
   const input=fields[key];
   input.closest('label').hidden=!visible;input.disabled=!visible;
   input.required=visible&&(!same||(key==='authpass'&&form.dataset.level==='noAuthNoPriv')||(key==='privpass'&&form.dataset.level!=='authPriv'));
  }
 }
 form.addEventListener('input',update);form.addEventListener('change',update);update();
}
"""


def telemetry_response():
    # Both times originate on this controller, not on the browser workstation.
    data = ui_rpc("telemetry", {})
    if not isinstance(data, dict):
        fail("Invalid telemetry response.")
    return dict(data, server_time=time.time())


def monitoring_admin_epoch(record):
    if setup_required(record):
        fail("Complete administrator setup first.")
    return hashlib.sha256(json.dumps(credential_identity(record)).encode()).hexdigest()


def read_monitoring_token(path, owner, gid):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
        st=os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=owner or st.st_gid!=gid
                or stat.S_IMODE(st.st_mode)!=0o640 or st.st_nlink!=1):
            fail("Unsafe monitoring token record.")
        raw=stream.read(1025)
    if len(raw)>1024:
        fail("Oversized monitoring token record.")
    data=json.loads(raw)
    if (not isinstance(data,dict) or set(data)!={"schema","digest","admin_epoch"}
            or type(data["schema"]) is not int or data["schema"]!=1
            or not all(isinstance(data[k],str) and re.fullmatch(r"[0-9a-f]{64}",data[k]) for k in ("digest","admin_epoch"))):
        fail("Invalid monitoring token record.")
    return data


def monitoring_token_record():
    return read_monitoring_token(WCFG/"monitoring-api.json",0,grp.getgrnam(WEB).gr_gid)


def monitoring_authorized(headers):
    if len(headers)!=1 or not re.fullmatch(r"Bearer [0-9a-f]{64}",headers[0]):
        return False
    try:
        record=monitoring_token_record()
        return (hmac.compare_digest(record["admin_epoch"],monitoring_admin_epoch(auth_record()))
                and hmac.compare_digest(record["digest"],hashlib.sha256(headers[0][7:].encode()).hexdigest()))
    except (OSError,ValueError,TypeError,KeyError):
        return False


def monitoring_api_view(data, now):
    """Closed read-only projection. Never include raw broker results or secrets."""
    if not isinstance(data,dict) or not isinstance(data.get("ups"),list) or len(data["ups"])>20:
        fail("Invalid telemetry response.")
    def bounded(v,maximum):
        return v if type(v) is int and 0<=v<=maximum else None
    def flag(v):
        return v if type(v) is bool else None
    t=data.get("telemetry")
    t=t if isinstance(t,dict) else {}
    at=t.get("at")
    poll=data.get("poll")
    fresh=(data.get("monitor") is True and type(at) in (int,float)
           and type(poll) is int and 5<=poll<=60 and 0<=now-at<max(25,poll*3+10))
    devices=[]
    seen=set()
    for u in data["ups"]:
        address=str(ipaddress.IPv4Address(u["ip"]))
        if address in seen:
            fail("Duplicate telemetry address.")
        seen.add(address)
        name=u.get("name")
        if not isinstance(name,str) or len(name)>80 or not name.isprintable():
            fail("Invalid telemetry name.")
        driver=u.get("driver","rfc1628")
        if driver not in ("rfc1628","apc-powernet","cyberpower","nut"):
            fail("Invalid telemetry driver.")
        reading=t.get("readings",{}).get(address) if fresh and isinstance(t.get("readings"),dict) else None
        metrics=t.get("metrics",{}).get(address) if fresh and isinstance(t.get("metrics"),dict) else None
        if not isinstance(reading,dict):
            reading=None
        elif driver=="nut":
            # Closed public telemetry projection; unknown duration remains null.
            fields={"transport","battery_status","seconds","runtime","runtime_seconds","charge","source"}
            selected={k:bounded(reading.get(k),maximum) for k,maximum in
                      (("battery_status",3),("runtime",10080),("runtime_seconds",604800),("charge",100),("source",5))}
            if (set(reading)!=fields or reading.get("transport")!="nut" or reading.get("seconds") is not None
                    or any(v is None for v in selected.values()) or selected["battery_status"] not in (2,3)
                    or selected["source"] not in (3,5) or selected["runtime"]!=selected["runtime_seconds"]//60
                    or selected["charge"]==0 and selected["battery_status"]!=3):
                reading=None
            else:
                reading=dict(selected,transport="nut",seconds=None)
        else:
            selected={k:bounded(reading.get(k),maximum) for k,maximum in
                      (("battery_status",4),("seconds",2**53-1),("runtime",10080),("charge",100),("source",7))}
            if (any(v is None for v in selected.values()) or selected["battery_status"] not in (2,3,4)
                    or selected["source"] not in (2,3,4,5,6,7)
                    or selected["source"]==3 and selected["seconds"]>0):
                reading=None
            else:
                reading=selected
        if reading is None or not isinstance(metrics,dict):
            metrics=None
        else:
            metrics={key:bounded(metrics.get(key),maximum) for key,maximum in
                     (("input_voltage",1000),("output_voltage",1000),("load",200))}
        devices.append(dict(ip=address,name=name,driver=driver,reading=reading,metrics=metrics))
    return dict(schema=1,server_time=now,observed_at=at if fresh else None,
                telemetry="fresh" if fresh else "stopped" if data.get("monitor") is False else "stale",
                monitoring=flag(data.get("monitor")),firewall=flag(data.get("firewall")),
                protection_authorized=flag(data.get("protection")),devices=devices)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "PVEUPS"
    sys_version = ""

    def log_message(self, *args):
        pass

    def send(self, body, status=200, cookie=None, attachment=None, plain=False, location=None, json_body=False):
        data = body.encode()
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header(
            "Content-Type",
            "application/json; charset=utf-8" if json_body else "text/plain; charset=utf-8" if attachment or plain else "text/html; charset=utf-8",
        )
        if attachment:
            self.send_header("Content-Disposition", 'attachment; filename="' + attachment + '"')
        self.close_connection = True
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        # no-referrer causes browser form POST Origin to become null.
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        )
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def valid_host(self):
        return self.headers.get_all("Host", []) == [self.server.config["bind"] + ":" + str(PORT)]

    def token(self):
        try:
            c = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
            return c["pveups_session"].value if "pveups_session" in c else ""
        except http.cookies.CookieError:
            return ""

    def cookie(self, token):
        return (
            "pveups_session="
            + token
            + "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age="
            + ("1800" if token else "0")
        )

    def session_context(self):
        # Bind sessions to the credential record so a concurrent password
        # change cannot turn an initial-password session into full access.
        try:
            record = auth_record()
            csrf = self.server.sessions.get(self.token(), record)
            return csrf, bool(csrf and setup_required(record))
        except (OSError, ValueError, KeyError, TypeError):
            return None, False

    def render_dashboard(self, csrf, msg="", error=False, result=None, cookie=None):
        try:
            self.send(
                dashboard(
                    csrf,
                    ui_rpc("status", {}),
                    msg,
                    error,
                    result,
                    page=getattr(self, "ui_result_page", "dashboard"),
                ),
                cookie=cookie,
            )
        except (ValueError, OSError, KeyError):
            self.send(
                wrap(
                    '<section class="error"><h2>Management temporarily unavailable</h2><p>Check the VM console or retry. A long operation may be running.</p><a href="/">Retry</a></section>',
                    csrf=csrf,
                ),
                503,
                cookie=cookie,
            )

    def monitoring_status(self):
        def reply(data,status=200):
            return self.send(json.dumps(data,allow_nan=False),status,json_body=True)
        if not self.valid_host():
            return reply({"error":"invalid_host"},400)
        if not monitoring_authorized(self.headers.get_all("Authorization",[])):
            return reply({"error":"unauthorized"},401)
        if not self.server.api_lock.acquire(False):
            return reply({"error":"rate_limited"},429)
        try:
            now=time.monotonic()
            if now<self.server.api_next:
                return reply({"error":"rate_limited"},429)
            self.server.api_next=now+5
            try:
                data=rpc("telemetry",{},timeout=15)
                return reply(monitoring_api_view(data,time.time()))
            except (OSError,ValueError,TypeError,KeyError):
                return reply({"error":"telemetry_unavailable"},503)
        finally:
            self.server.api_lock.release()

    def do_GET(self):
        if self.path == "/api/v1/status":
            return self.monitoring_status()
        if self.path == "/favicon.svg":
            if not self.valid_host():
                return self.send("Invalid Host", 400)
            payload = FAVICON_SVG.encode("utf-8")
            self.send_response(200)
            self.close_connection = True
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header("Content-Security-Policy", "default-src 'none'")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path in ("/appearance.js", "/layout.js", "/events.js", "/history.js"):
            if not self.valid_host():
                return self.send("Invalid Host", 400)
            if self.path != "/appearance.js":
                csrf, initial = self.session_context()
                if not csrf or initial:
                    return self.send("Unauthorized", 401)
            payload = (
                {"/appearance.js": UI_THEME_JS, "/layout.js": UI_LAYOUT_JS, "/events.js": UI_LOG_JS, "/history.js": UI_HISTORY_JS}[
                    self.path
                ]
            ).encode("utf-8")
            self.send_response(200)
            self.close_connection = True
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path in ("/pveups-local.js", "/pveups-local-telemetry"):
            if not self.valid_host():
                return self.send("Invalid Host", 400)
            csrf, initial = self.session_context()
            if not csrf or initial:
                return self.send("Unauthorized", 401)
            try:
                if self.path == "/pveups-local.js":
                    body = LOCAL_DASHBOARD_JS
                    mime = "application/javascript; charset=utf-8"
                else:
                    body = json.dumps(telemetry_response(), allow_nan=False)
                    mime = "application/json; charset=utf-8"
            except (ValueError, OSError):
                return self.send("Telemetry temporarily unavailable", 503)
            payload = body.encode("utf-8")
            self.send_response(200)
            self.close_connection = True
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
            return
        if not self.valid_host():
            return self.send("Invalid Host", 400)
        csrf, initial = self.session_context()
        path = urllib.parse.urlsplit(self.path).path
        if path == "/login":
            if csrf:
                return self.send("", 303, location="/")
            return self.send(login_page())
        if not csrf:
            if path == "/":
                return self.send(login_page())
            return self.send("", 303, cookie=self.cookie(""), location="/login")
        if initial:
            if path in ("/", "/action"):
                return self.send(initial_password_page(csrf))
            return self.send("Password change required", 403)
        if path == "/ui-theme-update-status" and self.path == path:
            return self.send(json.dumps(ui_update_status()), json_body=True)
        if path == "/pveups-update-status" and self.path == path:
            try:
                state = ui_rpc("github_update_status", {})
                return self.send(github_update_panel(csrf, state))
            except (ValueError, OSError, KeyError):
                return self.send("Update status temporarily unavailable", 503, plain=True)
        if path == "/pveups-history-preview":
            try:
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, max_num_fields=3, strict_parsing=True, keep_blank_values=True)
                if set(query) not in ({"ip","hours"},{"ip","hours","end"}) or len(query.get("end",[""]))!=1 or len(query["hours"]) != 1 or query["hours"][0] not in {"1","6","24","168","336"} or len(query["ip"]) != 1:
                    return self.send("Invalid history preview", 400, plain=True)
                address = addr(query["ip"][0])
                data = checked_history(ui_rpc("history", {k:v[0] for k,v in query.items()}), address)
                return self.send(json.dumps(data, allow_nan=False), json_body=True)
            except (ValueError, OSError, KeyError, TypeError):
                return self.send("History preview unavailable", 503, plain=True)
        if path in ("/pveups-history", "/pveups-history-view", "/pveups-history-events"):
            try:
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, max_num_fields=3, strict_parsing=True)
                power_export = path == "/pveups-history" and query.get("format") == ["power"]
                expected_fields = {"ip","hours","format"} if power_export else {"ip","hours"}
                if set(query) != expected_fields or any(len(v) != 1 for v in query.values()):
                    return self.send("Invalid history request", 400)
                fields = {k: query[k][0] for k in ("ip","hours")}
                if path == "/pveups-history":
                    data = checked_history(ui_rpc("history", fields), addr(fields["ip"]))
                    if power_export:
                        if "power" not in data:
                            return self.send("Measured power history unavailable", 503, plain=True)
                        return self.send(history_power_csv(data), attachment="ups-power-history.csv", plain=True)
                    return self.send(history_csv(data), attachment="ups-history.csv", plain=True)
                status = ui_rpc("status", {})
                ups = status.get("ups", [])
                if path == "/pveups-history-events":
                    data = checked_history_events(ui_rpc("history_events", fields), addr(fields["ip"]))
                    return self.send(history_events_page(data,int(fields["hours"]),csrf,ups))
                data = checked_history(ui_rpc("history", fields), addr(fields["ip"]))
                return self.send(history_page(data,int(fields["hours"]),csrf,ups))
            except (ValueError, OSError, KeyError, TypeError):
                if path == "/pveups-history":
                    return self.send("History unavailable or request invalid", 503, plain=True)
                return self.send(history_workspace('<div class="toolbar"><h1>UPS history</h1><a href="/#history">Back to history</a></div><section class="history-empty"><h2>History temporarily unavailable</h2><p>The selected history could not be loaded. Check that the UPS is configured and history recording is enabled, then retry from History.</p><a href="/#history">Choose a UPS or time range</a></section>',"UPS history",csrf),503)
        if path == "/pveups-incident-summary" and self.path == path:
            try:
                return self.send(incident_cards(ui_rpc("incident_summary", {})))
            except (ValueError, OSError, KeyError, TypeError):
                return self.send("Incident summary unavailable", 503, plain=True)
        if path == "/pveups-incident-view":
            try:
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, max_num_fields=1, strict_parsing=True)
                if set(query) != {"id"} or len(query["id"]) != 1 or not re.fullmatch(r"[0-9a-f]{32}", query["id"][0]):
                    return self.send("Invalid incident request", 400)
                return self.send(incident_detail_page(ui_rpc("incident_detail", {"id": query["id"][0]})))
            except (ValueError, OSError, KeyError, TypeError):
                return self.send("Incident detail unavailable", 503)
        if path == "/manual-result":
            query=urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query,max_num_fields=1)
            keys=query.get("id",[])
            if set(query)!={"id"} or len(keys)!=1 or not re.fullmatch(r"[A-Za-z0-9_-]{32}",keys[0]):
                return self.send("Invalid shutdown result reference",400)
            outcome=self.server.sessions.take_manual_result(self.token(),keys[0])
            if outcome is None:
                return self.send("",303,location="/")
            self.ui_result_page,message,error=outcome
            return self.render_dashboard(csrf,message,error,result=message)
        if path == "/action":
            return self.send("", 303, location="/")
        if path != "/":
            return self.send("Not found", 404)
        self.render_dashboard(csrf)

    def do_POST(self):
        # Read only a bounded body before rejecting an otherwise well-framed
        # request, so clients receive a clean 403 rather than a TCP reset.
        if (
            self.headers.get_all("Transfer-Encoding", [])
            or len(self.headers.get_all("Content-Length", [])) != 1
        ):
            return self.send("Unsupported request framing", 400)
        try:
            n = int(self.headers.get("Content-Length", "-1"))
            if not 0 <= n <= LIMIT:
                return self.send("Request too large", 413)
            raw = self.rfile.read(n)
            if len(raw) != n:
                raise ValueError()
        except (ValueError, OSError):
            return self.send("Invalid request body", 400)
        if not self.valid_host() or self.headers.get_all("Origin", []) != [
            "https://" + self.server.config["bind"] + ":" + str(PORT)
        ]:
            return self.send("Invalid origin", 403)
        if self.headers.get("Content-Type", "").split(";")[0] != "application/x-www-form-urlencoded":
            return self.send("Unsupported form encoding", 415)
        try:
            f = parse_action_form(raw, self.path)
        except (ValueError, UnicodeError):
            return self.send("Invalid form", 400)
        if self.path == "/login":
            if not self.server.login_attempts.attempt(self.client_address[0]):
                return self.send(login_page("Too many attempts. Try again in one minute."), 429)
            record = auth_record()
            valid = check_password(f.get("password", ""), record)
            if not valid or f.get("username") != "admin":
                return self.send(login_page("Incorrect username or password."), 401)
            self.server.sessions.remove(self.token())
            token, csrf = self.server.sessions.create(record)
            if setup_required(record):
                return self.send(initial_password_page(csrf), cookie=self.cookie(token))
            return self.render_dashboard(csrf, cookie=self.cookie(token))
        token = self.token()
        csrf, initial = self.session_context()
        if not csrf:
            if self.path in ("/probe", "/logs"):
                return self.send("Session expired", 401, plain=True)
            return self.send("", 303, cookie=self.cookie(""), location="/login")
        if self.path not in ("/action", "/probe", "/logs"):
            return self.send("Not found", 404)
        if not hmac.compare_digest(csrf.encode(), f.pop("csrf", "").encode()):
            return self.send("Invalid or expired session / CSRF token", 403)
        action = f.pop("action", "")
        if initial:
            if self.path != "/action" or action not in ("password", "logout"):
                return self.send("Password change required", 403)
            if action == "password":
                # The initial session already proved knowledge of this password.
                # The broker checks it again under its serialization lock.
                f = {"current": INITIAL_PASSWORD, "new": f.get("new", ""), "repeat": f.get("repeat", "")}
        self.ui_result_page = ui_action_route(action, f.pop("_ui_page", ""))
        if action == "save_management":
            f["client"] = self.client_address[0]
        if self.path == "/logs":
            if action != "logs":
                return self.send("Invalid log action.", 400, plain=True)
            try:
                return self.send(str(ui_rpc("logs", {"category": f.get("category", "monitor")})), plain=True)
            except (ValueError, OSError, KeyError) as e:
                return self.send(
                    str(e) if isinstance(e, ValueError) else "Log service unavailable.", 422, plain=True
                )
        # A probe endpoint is read-only; never dispatch an arbitrary form action.
        if self.path == "/probe" or (action == "save_ups" and f.get("probe") == "yes"):
            if action != "save_ups":
                return self.send("Invalid UPS test action.", 400)
            f["probe"] = "yes"
            try:
                result = local_probe_rpc(f)
                return self.send(str(result), plain=True)
            except (ValueError, OSError, KeyError) as e:
                # Only broker-defined validation/diagnostic messages are returned.
                message = (
                    str(e) if isinstance(e, ValueError) else "Local maintenance service unavailable."
                )
                return self.send(message, 422, plain=True)
        release_lookup = action == "github_update" and f.get("operation") == "check"
        if release_lookup:
            # Match only the check-only contract. Reject malformed requests
            # before the worker can receive them; never classify install as check.
            if set(f) != {"operation", "revision"}:
                return self.send("Invalid update check fields.", 400, plain=True)
            if not self.server.release_checks.attempt(self.client_address[0]):
                return self.send("Update checks rate limited. Retry in one minute.", 429, plain=True)
        elif action in ("manual_shutdown", "enable_protection", "disable_protection"):
            if not self.server.power_attempts.attempt(self.client_address[0]):
                return self.send("Power operation rate limited. Wait one minute.", 429)
        elif action in ("password", "save_ssh", "github_update", "browser_update", "ui_theme_update"):
            if not self.server.admin_attempts.attempt(self.client_address[0]):
                return self.send("Authorization rate limited. Wait one minute.", 429)
        if action == "logout":
            self.server.sessions.remove(token)
            return self.send(login_page(), cookie=self.cookie(""))
        try:
            if action == "download_cleanup":
                return self.send(CLEANUP, attachment="pveups-host-cleanup.sh")
            if action == "download":
                result = rpc("enroll", f)
                name = "pveups-enroll-" + str(ipaddress.IPv4Address(result["ip"])) + ".sh"
                return self.send(result["script"], attachment=name)
            result = ui_rpc(action, f)
            if action == "github_update" and f.get("operation") == "check" and self.headers.get("Accept") == "text/plain":
                return self.send(str(result), plain=True)
            if action == "password":
                self.server.sessions.clear()
                return self.send(login_page("Password updated. Sign in again."), cookie=self.cookie(""))
            if action == "ui_theme_update":
                return self.send("",303,location="/#dashboard")
            if action == "manual_shutdown":
                key=self.server.sessions.remember_manual_result(token,self.ui_result_page,result,False)
                return self.send("",303,location="/manual-result?id="+key)
            return self.render_dashboard(csrf, result if isinstance(result, str) else "", result=result)
        except (ValueError, OSError, KeyError) as e:
            message = (
                str(e) if isinstance(e, ValueError) else "Management operation failed or timed out."
            )
            if initial:
                return self.send(initial_password_page(csrf, message), 422)
            if action == "github_update" and f.get("operation") == "check" and self.headers.get("Accept") == "text/plain":
                return self.send(message, 422, plain=True)
            if action == "manual_shutdown":
                message += " Check the host independently before sending another request."
                key=self.server.sessions.remember_manual_result(token,self.ui_result_page,message,True)
                return self.send("",303,location="/manual-result?id="+key)
            return self.render_dashboard(csrf, message, True)


def receiver_recovery_loop():
    # Independent of browser sessions. Only a fixed, parameterless broker RPC.
    while True:
        time.sleep(60)
        try:
            rpc("recover_receivers", timeout=115)
        except (OSError, ValueError, RuntimeError):
            continue


def serve():
    s = settings()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(WCFG / "tls.crt", WCFG / "tls.key")
    with Server((s["bind"], PORT), Handler, ctx, s) as server:
        server.live_settings = True
        threading.Thread(target=receiver_recovery_loop, daemon=True).start()
        server.serve_forever()


def backup_files(b=Path("/var/backups/pveups")):
    # Root-only local archives contain credentials. Refuse unsafe ancestors,
    # directories, symlinks, hardlinks and broadened archive permissions.
    for parent in (b.parent, *b.parent.parents):
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            fail("Unsafe backup parent directory.")
    b.mkdir(mode=0o700, exist_ok=True)
    st = b.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o700:
        fail("Unsafe backup directory or permissions.")
    files = sorted(b.glob("pveups-*.tar.gz"))
    for path in files:
        st = path.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1
                or stat.S_IMODE(st.st_mode) != 0o600):
            fail("Unsafe existing backup. Review permissions and links from the VM console.")
    return b, files


def backup():
    b, files = backup_files()
    if len(files) >= 10:
        fail("Ten local backups already exist. Archive or remove old backups from the VM console.")
    import tarfile

    name = (
        "pveups-"
        + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        + "-"
        + secrets.token_hex(4)
        + ".tar.gz"
    )
    fd, tmp = tempfile.mkstemp(dir=b, prefix=".backup-")
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            with tarfile.open(fileobj=f, mode="w:gz") as archive:
                for p in (core().CFG, WCFG):
                    archive.add(p, arcname=str(p).lstrip("/"))
            f.flush()
            os.fsync(f.fileno())
        # Never replace an existing archive, even in the event of a collision.
        os.link(tmp, b / name, follow_symlinks=False)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return (
        "Private backup created: "
        + str(b / name)
        + "\nContains sensitive keys and credentials; root-only access, not encrypted."
    )


def selftest():
    import unittest
    from unittest.mock import patch

    class Tests(unittest.TestCase):
        def test_password(self):
            rec = password_record("test password 12345")
            self.assertTrue(check_password("test password 12345", rec))
            self.assertFalse(check_password("wrong", rec))
            self.assertNotIn("test password", json.dumps(rec))
            self.assertFalse(setup_required(rec))
            self.assertFalse(setup_required({"salt": rec["salt"], "digest": rec["digest"]}))
            initial = password_record(INITIAL_PASSWORD, initial=True)
            self.assertTrue(setup_required(initial))
            self.assertTrue(check_password(INITIAL_PASSWORD, initial))
            with self.assertRaises(ValueError):
                password_record(INITIAL_PASSWORD)
            sessions = Sessions()
            token, csrf = sessions.create(initial)
            self.assertEqual(sessions.get(token, initial), csrf)
            self.assertIsNone(sessions.get(token, rec))

        def test_sessions(self):
            s = Sessions()
            t, c = s.create()
            self.assertEqual(s.get(t), c)
            self.assertTrue(all(s.attempt("192.0.2.1") for _ in range(5)))
            self.assertFalse(s.attempt("192.0.2.1"))
            s.remove(t)
            self.assertIsNone(s.get(t))

        def test_credential_validation(self):
            self.assertEqual(credential("A pass!$%&*()", 8), "A pass!$%&*()")
            for x in (" badpass123 ", "pass#word", "pass\\word", 'pass"word'):
                self.assertEqual(credential(x, 8), x)
            for x in ("short", "a\ninjection", "a\tinjection", "pässword"):
                with self.assertRaises(ValueError):
                    credential(x, 8)

        def test_sanitized(self):
            d = default_config()
            d["ups"] = [
                {
                    "ip": "192.0.2.1",
                    "name": "A",
                    "version": "3",
                    "auth": "SHA",
                    "user": "SECRET",
                    "authpass": "SECRET",
                    "privpass": "SECRET",
                }
            ]
            d["nodes"] = [{"ip": "192.0.2.2", "name": "B", "local": True, "hostkey": "SECRET"}]
            self.assertNotIn("SECRET", json.dumps(sanitized(d)))

        def test_html_escape(self):
            self.assertNotIn("<script>", field("name", "<script>", '"><script>'))
            self.assertIn('name="csrf"', form("test", "start", "", "Start"))

        def test_no_live_action(self):
            with patch("__main__.core"), patch("__main__.draft", return_value=default_config()), patch(
                "__main__.auth_record", return_value={}
            ):
                with self.assertRaises(ValueError):
                    perform("shutdown-live", {})

        def test_dashboard(self):
            d = sanitized(default_config())
            d.update(
                monitor=False,
                firewall=True,
                settings={"bind": "192.0.2.1", "interface": "eth0", "clients": "192.0.2.0/24"},
            )
            p = dashboard("TOKEN", d, "<script>", True)
            for t in (
                "UPS management",
                "Proxmox management",
                "Shutdown policy",
                "Manual shutdown",
                "TOKEN",
            ):
                self.assertIn(t, p)
            self.assertNotIn("<script>", p)
            self.assertNotIn('data-nav="testing"', p)
            self.assertNotIn('data-page="testing"', p)
            self.assertNotIn("Configured shutdown sequence", p)
            self.assertNotIn("Manual test history", p)
            self.assertIn('data-dialog="software-update"', p)

        def test_https_login_and_csrf(self):
            import http.client
            from unittest.mock import patch

            with tempfile.TemporaryDirectory() as d:
                cert = Path(d) / "cert.pem"
                key = Path(d) / "key.pem"
                cmd(
                    [
                        "openssl",
                        "req",
                        "-x509",
                        "-newkey",
                        "rsa:2048",
                        "-nodes",
                        "-days",
                        "1",
                        "-subj",
                        "/CN=localhost",
                        "-keyout",
                        str(key),
                        "-out",
                        str(cert),
                    ]
                )
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(cert, key)
                s = {"bind": "127.0.0.1", "clients": "127.0.0.1/32", "interface": "lo"}
                record = password_record("test password 12345")
                status = sanitized(default_config())
                status.update(monitor=False, firewall=True, settings=s)
                calls = []

                def fake_rpc(action, fields=None):
                    calls.append(action)
                    if action == "password":
                        if not check_password(fields["current"], record):
                            fail("Current password is incorrect.")
                        if fields["new"] != fields["repeat"]:
                            fail("New passwords do not match.")
                        new = password_record(fields["new"])
                        record.clear()
                        record.update(new)
                        return "Password updated. Sign in again."
                    return status if action == "status" else "test action accepted"

                with Server(("127.0.0.1", 0), Handler, ctx, s) as server:
                    port = server.server_address[1]
                    origin = "https://127.0.0.1:" + str(port)
                    t = threading.Thread(target=server.serve_forever, daemon=True)
                    t.start()

                    def request(method, path, body=None, cookie=None, source=origin):
                        conn = http.client.HTTPSConnection(
                            "127.0.0.1", port, context=ssl._create_unverified_context(), timeout=8
                        )
                        headers = {"Host": "127.0.0.1:" + str(port)}
                        if body is not None:
                            headers.update(
                                {"Content-Type": "application/x-www-form-urlencoded", "Origin": source}
                            )
                        if cookie:
                            headers["Cookie"] = cookie
                        conn.request(
                            method,
                            path,
                            urllib.parse.urlencode(body) if body is not None else None,
                            headers,
                        )
                        response = conn.getresponse()
                        if response.status == 303:
                            self.assertIn(response.getheader("Location"), ("/login", "/"))
                        ans = (
                            response.status,
                            response.read().decode(),
                            response.getheader("Set-Cookie"),
                        )
                        (
                            self.assertEqual(response.getheader("Referrer-Policy"), "same-origin")
                            if path != "/appearance.js"
                            else self.assertEqual(response.status, 200)
                        )
                        conn.close()
                        return ans

                    try:
                        with patch("__main__.PORT", port), patch(
                            "__main__.auth_record", return_value=record
                        ), patch("__main__.rpc", side_effect=fake_rpc):
                            self.assertIn("Sign in", request("GET", "/")[1])
                            self.assertIn("Sign in", request("GET", "/login")[1])
                            for path in ("/action", "/missing", "/action?old=1"):
                                self.assertEqual(request("GET", path)[0], 303)
                            self.assertEqual(request("GET", "/pveups-local-telemetry")[0], 401)
                            self.assertEqual(request("GET", "/layout.js")[0], 401)
                            self.assertEqual(request("GET", "/appearance.js")[0], 200)
                            icon = request("GET", "/favicon.svg")
                            self.assertEqual(icon[0], 200)
                            self.assertEqual(icon[1], FAVICON_SVG)
                            self.assertIn('href="/favicon.svg"', request("GET", "/login")[1])
                            self.assertEqual(
                                request("POST", "/action", {"action": "start", "csrf": "bad"})[0], 303
                            )
                            self.assertEqual(
                                request("POST", "/probe", {"action": "save_ups", "csrf": "bad"})[0], 401
                            )
                            self.assertEqual(
                                request("POST", "/logs", {"action": "logs", "csrf": "bad"})[0], 401
                            )
                            self.assertEqual(
                                request(
                                    "POST",
                                    "/login",
                                    {"username": "admin", "password": "test password 12345"},
                                    source="null",
                                )[0],
                                403,
                            )
                            self.assertEqual(
                                request("POST", "/login", {"username": "admin", "password": "wrong"})[0],
                                401,
                            )
                            code, body, cookie = request(
                                "POST",
                                "/login",
                                {"username": "admin", "password": "test password 12345"},
                            )
                            self.assertEqual(code, 200)
                            self.assertIn("Dashboard", body)
                            self.assertIn("Secure; HttpOnly; SameSite=Strict", cookie)
                            cookie = cookie.split(";")[0]
                            token = cookie.split("=", 1)[1]
                            csrf = server.sessions.get(token)
                            self.assertEqual(request("GET", "/login", cookie=cookie)[0], 303)
                            self.assertEqual(request("GET", "/action", cookie=cookie)[0], 303)
                            self.assertEqual(request("GET", "/missing", cookie=cookie)[0], 404)
                            self.assertEqual(
                                request("POST", "/action", {"action": "start", "csrf": "bad"}, cookie)[
                                    0
                                ],
                                403,
                            )
                            self.assertEqual(
                                request(
                                    "POST",
                                    "/action",
                                    {"action": "start", "csrf": csrf},
                                    cookie,
                                    "https://wrong.example",
                                )[0],
                                403,
                            )
                            self.assertNotIn("start", calls)
                            self.assertIn(
                                "test action accepted",
                                request("POST", "/action", {"action": "start", "csrf": csrf}, cookie)[1],
                            )
                            self.assertIn("start", calls)
                            # Exhaust the unauthenticated global login budget
                            # across allowlisted source fixtures, including the
                            # current browser's address. The existing session
                            # must retain its own power and administrator limits.
                            server.login_attempts.failures.clear()
                            for address in ("127.0.0.1", "192.0.2.1", "192.0.2.2", "192.0.2.3"):
                                self.assertTrue(all(server.login_attempts.attempt(address) for _ in range(5)))
                            self.assertEqual(request("POST", "/login", {"username":"admin","password":"test password 12345"})[0], 429)
                            self.assertEqual(request("POST", "/action", {"action":"enable_protection","csrf":"bad"}, cookie)[0], 403)
                            self.assertEqual(request("POST", "/action", {"action":"enable_protection","csrf":csrf}, cookie)[0], 200)
                            self.assertIn("enable_protection", calls)
                            self.assertEqual(request("POST", "/action", {"action":"save_ssh","csrf":csrf}, cookie)[0], 200)
                            for _ in range(4):
                                self.assertTrue(server.admin_attempts.attempt("127.0.0.1"))
                            self.assertEqual(request("POST", "/action", {"action":"save_ssh","csrf":csrf}, cookie)[0], 429)
                            self.assertEqual(request("POST", "/action", {"action":"disable_protection","csrf":csrf}, cookie)[0], 200)
                            self.assertIn("disable_protection", calls)
                            for _ in range(3):
                                self.assertTrue(server.power_attempts.attempt("127.0.0.1"))
                            self.assertEqual(request("POST", "/action", {"action":"enable_protection","csrf":csrf}, cookie)[0], 429)
                            server.admin_attempts.failures.clear()
                            self.assertEqual(
                                request("POST", "/action", {"action": "logout", "csrf": csrf}, cookie)[
                                    0
                                ],
                                200,
                            )
                            self.assertEqual(
                                request("POST", "/action", {"action": "start", "csrf": csrf}, cookie)[0],
                                303,
                            )
                            self.assertEqual(request("GET", "/action", cookie=cookie)[0], 303)
                            self.assertEqual(
                                request("GET", "/pveups-local-telemetry", cookie=cookie)[0], 401
                            )
                            record.clear()
                            record.update(password_record(INITIAL_PASSWORD, initial=True))
                            calls.clear()
                            server.login_attempts.failures.clear()
                            code, body, cookie = request("POST", "/login", {"username":"admin","password":INITIAL_PASSWORD})
                            self.assertEqual(code, 200)
                            self.assertIn("Set your administrator password", body)
                            self.assertNotIn("Primary navigation", body)
                            cookie = cookie.split(";")[0]
                            token = cookie.split("=", 1)[1]
                            csrf = server.sessions.get(token)
                            for path in ("/pveups-local-telemetry", "/layout.js", "/events.js", "/pveups-local.js"):
                                self.assertEqual(request("GET", path, cookie=cookie)[0], 401)
                            self.assertIn("Set your administrator password", request("GET", "/", cookie=cookie)[1])
                            for path, action in (("/action","manual_shutdown"),("/action","download_cleanup"),("/action","save_ssh"),("/probe","save_ups"),("/logs","logs")):
                                self.assertEqual(request("POST", path, {"action":action,"csrf":csrf}, cookie)[0], 403)
                            self.assertEqual(calls, [])
                            self.assertEqual(request("POST", "/action", {"action":"password","csrf":"bad","new":"new secure password","repeat":"new secure password"}, cookie)[0], 403)
                            code, body, _ = request("POST", "/action", {"action":"password","csrf":csrf,"new":"password","repeat":"password"}, cookie)
                            self.assertEqual(code, 422)
                            self.assertIn("Set your administrator password", body)
                            self.assertTrue(setup_required(record))
                            code, body, _ = request("POST", "/action", {"action":"password","csrf":csrf,"new":"new secure password","repeat":"new secure password"}, cookie)
                            self.assertEqual(code, 200)
                            self.assertIn("Sign in again", body)
                            self.assertFalse(setup_required(record))
                            self.assertEqual(request("GET", "/pveups-local-telemetry", cookie=cookie)[0], 401)
                            self.assertEqual(request("POST", "/login", {"username":"admin","password":INITIAL_PASSWORD})[0], 401)
                            code, body, _ = request("POST", "/login", {"username":"admin","password":"new secure password"})
                            self.assertEqual(code, 200)
                            self.assertIn("Dashboard", body)
                    finally:
                        server.shutdown()
                        t.join(5)

        def test_broker_output_isolation(self):
            # Exercise the actual broker with a socketpair; mock UID/core and
            # operation so this test never needs root or modifies the system.
            import subprocess

            a, b = socket.socketpair()
            program = """
import importlib.util, os, sys, tempfile
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('web',sys.argv[1])
w=importlib.util.module_from_spec(spec); spec.loader.exec_module(w)
class User: pw_uid=os.getuid()
def operation(*args):
    print('unstructured Python output',flush=True)
    import subprocess
    subprocess.run(['/bin/echo','unstructured child output'],check=True)
    return 'saved'
with tempfile.TemporaryFile() as lock:
    from unittest.mock import mock_open
    original_open=open
    def open_test(path,*args,**kwargs):
        if path=='/run/pveups-web-broker.lock': return original_open(lock.fileno(),'a',closefd=False)
        return original_open(path,*args,**kwargs)
    with patch.object(w,'core'),patch.object(w.pwd,'getpwnam',return_value=User()),patch.object(w,'perform',side_effect=operation),patch.object(w,'open',side_effect=open_test,create=True):
        w.broker()
"""
            try:
                with subprocess.Popen(
                    [sys.executable, "-c", program, __file__], stdin=b, stdout=b, stderr=subprocess.PIPE
                ) as child:
                    b.close()
                    a.settimeout(5)
                    a.sendall(b'{"action":"save_ups","fields":{}}\n')
                    with a.makefile("rb") as reader:
                        reply = json.loads(reader.readline())
                    self.assertEqual(reply, {"ok": True, "result": "saved"})
                    _, err = child.communicate(timeout=5)
                    self.assertEqual(child.returncode, 0)
                    self.assertIn(b"unstructured child output", err)
            finally:
                a.close()
                b.close()

        def test_units(self):
            self.assertIn("User=pveups-web", WEB_UNIT)
            self.assertIn("NoNewPrivileges=yes", WEB_UNIT)
            self.assertIn("SocketMode=0660", SOCKET_UNIT)
            self.assertNotIn("sudo", WEB_UNIT)

    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    )
    if not result.wasSuccessful():
        sys.exit(1)


if __name__ == "__main__":
    try:
        mode = sys.argv[1]
        if mode == "serve":
            serve()
        elif mode == "broker":
            broker()
        elif mode == "manual-worker":
            run_manual_worker()
        elif mode == "provision-github-update":
            provision_github_update()
        elif mode == "github-update-worker":
            run_github_update()
        elif mode == "provision-ui-update":
            provision_ui_update()
        elif mode == "ui-theme-worker":
            run_ui_update()
        elif mode == "ui-theme-cleanup":
            finish_ui_update()
        elif mode == "install":
            install(__file__)
        elif mode == "reset-password":
            reset_password()
        elif mode == "self-test":
            selftest()
        else:
            fail("Unknown command.")
    except (ValueError, RuntimeError, KeyError, IndexError, OSError, sp.SubprocessError) as e:
        if "mode" in locals() and mode == "serve" and isinstance(e, OSError):
            print(
                "PVEUPS web startup: "
                + type(e).__name__
                + "; errno="
                + str(e.errno)
                + "; "
                + str(e.strerror or "TLS or socket initialization failed"),
                file=sys.stderr,
            )
        else:
            print(
                "PVEUPS web: "
                + (str(e) if type(e) is ValueError else "Operation failed; inspect VM service status."),
                file=sys.stderr,
            )
        sys.exit(1)
