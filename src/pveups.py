#!/usr/bin/python3
"""PVEUPS monitoring engine and restricted enrollment."""

import concurrent.futures as cf
import grp
import ipaddress
import inspect
import json
import logging
import os
from pathlib import Path
import pwd
import re
import shlex
import subprocess as sp
import sys
import tempfile
import time

# BEGIN MODULE runtime_clock.py
"""One controller clock provider for decision, transport and durable evidence.

Production uses system time dynamically. Test injection is process-local and
not a configuration or web input. Monotonic values never cross machines;
wall time is used for persisted timestamps and receiver wire expiry.
"""
import time


class RuntimeClock:
    def __init__(self, *, wall=None, monotonic=None, sleep=None):
        self._wall = wall
        self._mono = monotonic
        self._sleep = sleep

    def wall(self):
        return (self._wall if self._wall is not None else time.time)()

    def monotonic(self):
        return (self._mono if self._mono is not None else time.monotonic)()

    def sleep(self, seconds):
        return (self._sleep if self._sleep is not None else time.sleep)(seconds)


RUNTIME_CLOCK = RuntimeClock()


def runtime_wall():
    return RUNTIME_CLOCK.wall()


def runtime_monotonic():
    return RUNTIME_CLOCK.monotonic()


def runtime_sleep(seconds):
    return RUNTIME_CLOCK.sleep(seconds)
# END MODULE runtime_clock.py


VERSION = "1.0.11"
APP = Path("/usr/local/libexec/pveups.py")
CFG = Path("/etc/pveups")
STATE = Path("/var/lib/pveups")
RUN = Path("/run/pveups-live")
MON = "pveups-monitor"
HOST = "pveups"
HB = Path("/var/lib/pveups-host")
SHELL = Path("/usr/local/libexec/pveups-receiver")
RULE = Path("/etc/sudoers.d/pveups")
MATCH = Path("/etc/ssh/sshd_config.d/00-pveups.conf")
KEYDIR = HB / ".ssh"
AUTHKEY = KEYDIR / "authorized_keys"
ARM = Path("/run/pveups-host-armed")
UNIT = Path("/etc/systemd/system/pveups.service")
FWUNIT = Path("/etc/systemd/system/pveups-firewall.service")
LOG = logging.getLogger("pveups")
OIDS = {"battery_status": "2.1", "seconds": "2.2", "runtime": "2.3", "charge": "2.4", "source": "4.1"}
PREFIX = ".1.3.6.1.2.1.33.1."
RECEIVER_V1_SHA = "9d0b1098014c5d9ce19b8d1c79b49ae127d6c8e6359230c422e1f35abe3b365c"
SUDO_COMMANDS = ["/usr/bin/systemctl poweroff","/usr/bin/systemd-run --unit=pveups-guest-stop.service --collect --no-block /usr/bin/pvenode stopall --force-stop 0 --timeout 120","/usr/bin/pvesh get /nodes/localhost/qemu --output-format json","/usr/bin/pvesh get /nodes/localhost/lxc --output-format json","/usr/bin/pvesh get /cluster/status --output-format json","/usr/bin/pvesh get /cluster/ha/resources --output-format json"]
SUDO_RULE = "pveups ALL=(root) NOPASSWD: /usr/bin/systemctl poweroff, /usr/bin/systemd-run --unit=pveups-guest-stop.service --collect --no-block /usr/bin/pvenode stopall --force-stop 0 --timeout 120, /usr/bin/pvesh get /nodes/localhost/qemu --output-format json, /usr/bin/pvesh get /nodes/localhost/lxc --output-format json, /usr/bin/pvesh get /cluster/status --output-format json, /usr/bin/pvesh get /cluster/ha/resources --output-format json\n"
LEGACY_RULE = "pveups ALL=(root) NOPASSWD: /usr/bin/systemctl poweroff\n"
RECEIVER = "#!/bin/sh\n# Forced login shell. Legacy requests always remain inert.\nPATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH\nreject() { /usr/bin/logger -t pveups -- 'Rejected unauthorized SSH request'; printf 'PVEUPS_REJECTED\n'; exit 126; }\n[ \"$#\" -eq 2 ] && [ \"$1\" = '-c' ] && [ \"$2\" = 'pveups-receiver' ] || reject\ncase \"${SSH_ORIGINAL_COMMAND-}\" in check|capabilities-v1|pveups-poweroff-v1|cluster-capabilities-v1|cluster-info-v1|guest-status-v1|guest-stop-v1) ;; *) reject;; esac\n/usr/bin/sudo -n -l -- /usr/bin/systemctl poweroff >/dev/null 2>&1 || { printf 'PVEUPS_SUDO_DENIED\n'; exit 1; }\nif [ \"$SSH_ORIGINAL_COMMAND\" = check ]; then\n    /usr/bin/logger -t pveups -- 'Authenticated check; sudo policy matched' || exit 1\n    printf 'PVEUPS_CHECK_SAFE\n'\nelif [ \"$SSH_ORIGINAL_COMMAND\" = capabilities-v1 ]; then\n    printf 'PVEUPS_CAP_GRACEFUL_V1\n'\nelif [ \"$SSH_ORIGINAL_COMMAND\" = cluster-capabilities-v1 ]; then\n    /usr/bin/sudo -n -l -- /usr/bin/systemd-run --unit=pveups-guest-stop.service --collect --no-block /usr/bin/pvenode stopall --force-stop 0 --timeout 120 >/dev/null 2>&1 || exit 1\n    /usr/bin/sudo -n -l -- /usr/bin/pvesh get /nodes/localhost/qemu --output-format json >/dev/null 2>&1 || exit 1\n    /usr/bin/sudo -n -l -- /usr/bin/pvesh get /nodes/localhost/lxc --output-format json >/dev/null 2>&1 || exit 1\n    /usr/bin/sudo -n -l -- /usr/bin/pvesh get /cluster/status --output-format json >/dev/null 2>&1 || exit 1\n    /usr/bin/sudo -n -l -- /usr/bin/pvesh get /cluster/ha/resources --output-format json >/dev/null 2>&1 || exit 1\n    printf 'PVEUPS_CAP_COORDINATED_V1\\n'\nelif [ \"$SSH_ORIGINAL_COMMAND\" = cluster-info-v1 ]; then\n    /usr/bin/sudo -n -- /usr/bin/pvesh get /cluster/status --output-format json </dev/null || exit 1\n    printf '\\nPVEUPS_SPLIT\\n'\n    /usr/bin/sudo -n -- /usr/bin/pvesh get /cluster/ha/resources --output-format json </dev/null || exit 1\nelif [ \"$SSH_ORIGINAL_COMMAND\" = guest-status-v1 ]; then\n    /usr/bin/sudo -n -- /usr/bin/pvesh get /nodes/localhost/qemu --output-format json </dev/null || exit 1\n    printf '\\nPVEUPS_SPLIT\\n'\n    /usr/bin/sudo -n -- /usr/bin/pvesh get /nodes/localhost/lxc --output-format json </dev/null || exit 1\nelif [ \"$SSH_ORIGINAL_COMMAND\" = guest-stop-v1 ]; then\n    /usr/bin/logger -t pveups -- 'Authorized non-forced guest shutdown requested' || exit 1\n    /usr/bin/sudo -n -- /usr/bin/systemd-run --unit=pveups-guest-stop.service --collect --no-block /usr/bin/pvenode stopall --force-stop 0 --timeout 120 </dev/null >/dev/null 2>&1 || exit 1\n    printf 'PVEUPS_GUEST_STOP_ACCEPTED_V1\\n'\nelif [ \"$SSH_ORIGINAL_COMMAND\" = pveups-poweroff-v1 ]; then\n    /usr/bin/logger -t pveups -- 'Authorized graceful poweroff requested' || exit 1\n    /usr/bin/sudo -n -- /usr/bin/systemctl poweroff </dev/null >/dev/null 2>&1 || exit 1\n    printf 'PVEUPS_ACCEPTED_V1\n'\nfi\n"
SERVICE = """[Unit]
Description=PVEUPS isolated UPS monitor
Wants=network-online.target
BindsTo=pveups-firewall.service
After=network-online.target pveups-firewall.service
[Service]
Type=simple
User=pveups-monitor
Group=pveups-monitor
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups.py monitor
Restart=on-failure
RestartSec=5
UMask=0077
StateDirectory=pveups
StateDirectoryMode=0700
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
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
[Install]
WantedBy=multi-user.target
"""
FW_SERVICE = """[Unit]
Description=PVEUPS dedicated VM network allowlist
After=nftables.service
Before=pveups.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups.py firewall-apply
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
"""


def run(args, **kw):
    return sp.run([str(x) for x in args], check=True, text=True, **kw)


def capture(args, **kw):
    return run(args, stdout=sp.PIPE, stderr=sp.PIPE, **kw).stdout.strip()


def say(s):
    print(s, flush=True)


def fail(s):
    raise RuntimeError(s)


def root():
    if os.geteuid() != 0:
        fail("Run as root (sudo).")


def administrator():
    root()
    try:
        uid = int(os.environ.get("SUDO_UID", ""))
        user = pwd.getpwuid(uid)
    except (ValueError, KeyError):
        fail("Invoke the installer from a normal administrator account.")
    if uid <= 0 or user.pw_name != os.environ.get("SUDO_USER") or user.pw_name in (MON, HOST):
        fail("Invalid invoking administrator.")
    if not Path(user.pw_dir).is_absolute() or user.pw_dir == "/root":
        fail("Administrator must have an absolute non-root home directory.")
    return user


SAVE_ENROLL = r"""
import os, sys, tempfile
from pathlib import Path
directory=Path(sys.argv[1])/'pveups-enrollment'
os.umask(0o077)
directory.mkdir(mode=0o700,exist_ok=True)
if directory.is_symlink() or directory.stat().st_uid!=os.getuid() or directory.stat().st_mode & 0o077:
    raise SystemExit('Enrollment directory must be owned by you, mode 0700, and not a symlink.')
target=directory/sys.argv[2]
data=sys.stdin.read()
if target.is_symlink():
    raise SystemExit('Refusing symlink enrollment file.')
if target.exists():
    if not target.is_file() or target.stat().st_uid!=os.getuid() or target.stat().st_mode & 0o077 or target.read_text()!=data:
        raise SystemExit('Existing enrollment differs or is unsafe; archive it privately before retrying.')
else:
    fd,tmp=tempfile.mkstemp(prefix='.enroll-',dir=directory)
    try:
        with os.fdopen(fd,'w') as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp,0o700)
        os.link(tmp,target)
    finally:
        os.unlink(tmp)
print(target)
"""


def save_enrollment(admin, addr, payload):
    return capture(
        [
            "runuser",
            "-u",
            admin.pw_name,
            "--",
            "/usr/bin/python3",
            "-I",
            "-c",
            SAVE_ENROLL,
            admin.pw_dir,
            "pveups-enroll-" + addr + ".sh",
        ],
        input=payload,
    )


FORWARD_CONF = Path("/etc/sysctl.d/90-pveups-forwarding.conf")
FORWARD_TEXT = "# Managed by PVEUPS; dedicated VM only.\nnet.ipv4.ip_forward = 0\nnet.ipv6.conf.all.forwarding = 0\n"


def disable_forwarding():
    root()
    vm_only()
    if FORWARD_CONF.is_symlink() or (FORWARD_CONF.exists() and FORWARD_CONF.read_text() != FORWARD_TEXT):
        fail("Unmanaged forwarding configuration; inspect before continuing.")
    put(FORWARD_CONF, FORWARD_TEXT)
    run(["sysctl", "-p", FORWARD_CONF])
    for name in ("net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"):
        if capture(["sysctl", "-n", name]) != "0":
            fail("IP forwarding remains enabled.")


def vm_only():
    if Path("/usr/bin/pveversion").exists() or Path("/etc/pve").exists():
        fail("Use the dedicated Debian controller, not a PVE host.")
    release = Path("/etc/os-release").read_text().splitlines()
    if 'ID=debian' not in release or 'VERSION_ID="13"' not in release:
        fail("Expected Debian 13.")
    if sp.run(["systemd-detect-virt", "--container", "--quiet"], check=False).returncode == 0:
        fail("Containers are not supported; use a dedicated VM or physical PC.")


def host_only():
    if not Path("/usr/bin/pveversion").is_file():
        fail("Run on a Proxmox VE host.")


def prompt(s, default=None):
    v = input(s + (f" [{default}]" if default is not None else "") + ": ").strip()
    if not v and default is not None:
        return str(default)
    if not v:
        fail("Empty input.")
    return v


def yes(s, default=False):
    a = input(s + (" [Y/n]: " if default else " [y/N]: ")).strip().lower()
    return a in ("y", "yes") or (not a and default)


def ip(s):
    a = ipaddress.IPv4Address(s)
    if a.is_unspecified or a.is_multicast or a.is_loopback or a.is_link_local or int(a) == 0xFFFFFFFF:
        fail("Expected a unicast management IPv4 address.")
    return str(a)


def number(s, lo, hi):
    n = int(s)
    if not lo <= n <= hi:
        fail(f"Expected {lo}–{hi}.")
    return n


def keyline(s):
    a = s.split()
    if len(a) < 2 or a[0] != "ssh-ed25519" or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", a[1]):
        fail("Expected an Ed25519 public key.")
    k = " ".join(a[:2])
    capture(["ssh-keygen", "-lf", "/dev/stdin"], input=k + "\n")
    return k


def group():
    return grp.getgrnam(MON).gr_gid


def mkdir_mode(p, mode):
    p.mkdir(mode=mode)
    p.chmod(mode)  # Explicitly restore intended mode despite umask 077.


def put(p, data, mode=0o644, gid=0):
    p = Path(p)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix="." + p.name + ".", dir=p.parent)
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), mode)
            os.fchown(f.fileno(), 0, gid)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, p)
        dirfd = os.open(p.parent, os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def load():
    c = json.loads((CFG / "config.json").read_text())
    validate(c)
    return c


# BEGIN MODULE configuration.py
import re

# Two bounded read-only SSH queries for each membership preflight, two
# guest groups (request + status), late and final membership checks, final
# verification, and a twelve-second scheduling allowance. Poweroff has a
# separate reserved window and is not included in the guest deadline.
COORDINATED_SSH_WINDOW = 8
COORDINATED_MIN_DEADLINE = 11 * COORDINATED_SSH_WINDOW + 12


def _configuration_number(value, low, high):
    result = int(value)
    if not low <= result <= high:
        raise RuntimeError(f"Value must be between {low} and {high}.")
    return result


def cluster_settings(c, name):
    value = c.get("clusters", {}).get(name, "independent")
    if value == "independent":
        return dict(mode="independent", deadline=180, reserve=60, fallback="hold", outside=False)
    return value


def cluster_mode(c, name):
    return cluster_settings(c, name)["mode"]


def valid_cluster_name(name):
    return isinstance(name, str) and name == name.strip() and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}", name))


UPS_THRESHOLD_FIELDS = {"charge": (1,100), "runtime": (1,120), "max_battery_seconds": (0,86400)}


def validate_ups_thresholds(u):
    values = u.get("thresholds", {})
    if not isinstance(values, dict) or not set(values) <= set(UPS_THRESHOLD_FIELDS):
        raise RuntimeError("Invalid per-UPS thresholds.")
    for key,value in values.items():
        low,high = UPS_THRESHOLD_FIELDS[key]
        if type(value) is not int or not low <= value <= high:
            raise RuntimeError("Invalid per-UPS " + key + " threshold.")
    return values


def validate_scopes(c):
    clusters = c.get("clusters", {})
    if not isinstance(clusters, dict) or len(clusters) > 32:
        raise RuntimeError("Invalid cluster inventory.")
    for name, mode in clusters.items():
        if not valid_cluster_name(name):
            raise RuntimeError("Cluster ID/name must be 1–40 letters, digits, spaces, dots, hyphens or underscores; start with a letter or digit.")
        spec = cluster_settings(c, name)
        if not isinstance(spec, dict) or spec.get("mode") not in ("independent", "coordinated"):
            raise RuntimeError("Unsupported cluster mode.")
        minimum = COORDINATED_MIN_DEADLINE if spec["mode"] == "coordinated" else 30
        _configuration_number(spec.get("deadline", 180), minimum, 240)
        _configuration_number(spec.get("reserve", 60), 30, 300)
        if type(spec.get("stage", 1)) is not int or not 1 <= spec.get("stage", 1) <= 8:
            raise RuntimeError("Invalid coordinated cluster shutdown stage.")
        if spec.get("fallback", "hold") not in ("hold", "native") or type(spec.get("outside", False)) is not bool:
            raise RuntimeError("Invalid cluster deadline policy.")
    for u in c["ups"]:
        validate_ups_thresholds(u)
    ups = {u["ip"] for u in c["ups"]}
    for n in c["nodes"]:
        protocol = n.get("receiver_protocol", 1)
        if type(protocol) is not int or protocol not in (1, 2):
            raise RuntimeError("Invalid receiver protocol.")
        cluster = n.get("cluster", "")
        if not isinstance(cluster, str) or (cluster and cluster not in clusters):
            raise RuntimeError("Unknown cluster.")
        if type(n.get("late_guests", False)) is not bool:
            raise RuntimeError("Invalid guest dependency setting.")
        if cluster and cluster_mode(c, cluster) == "coordinated" and n.get("local"):
            raise RuntimeError("Coordinated mode requires the active controller outside the protected cluster.")
        if type(n.get("stage", 1)) is not int or not 1 <= n.get("stage", 1) <= 8:
            raise RuntimeError("Invalid node shutdown stage.")
        if n.get("ups_policy", "any") not in ("any", "all"):
            raise RuntimeError("Invalid UPS dependency policy.")
        mode = n.get("policy_mode", "global")
        if mode not in ("global", "custom", "disabled"):
            raise RuntimeError("Invalid node policy mode.")
        selected = n.get("ups_ips", [])
        if not isinstance(selected, list) or any(not isinstance(a, str) for a in selected):
            raise RuntimeError("Invalid UPS assignment.")
        if len(set(selected)) != len(selected) or not set(selected) <= ups:
            raise RuntimeError("Node UPS assignments must refer to configured UPS units.")
        if mode == "custom":
            _configuration_number(n["charge"], 1, 100)
            _configuration_number(n["runtime"], 1, 120)
    return c


def protection_targets(c):
    enabled_groups = {n.get("cluster") for n in c["nodes"]
                      if n.get("policy_mode", "global") != "disabled"
                      and cluster_mode(c, n.get("cluster", "")) == "coordinated"}
    return [n for n in c["nodes"] if n.get("policy_mode", "global") != "disabled"
            or n.get("cluster") in enabled_groups]


def scoped_config(c):
    return bool(c.get("clusters")) or any(
        n.get("policy_mode", "global") != "global" or n.get("ups_ips") or n.get("ups_policy", "any") != "any"
        for n in c["nodes"]
    )


def node_policy(c, n):
    selected = set(n.get("ups_ips", []))
    policy = dict(c, ups_policy=n.get("ups_policy", "any"))
    if n.get("policy_mode") == "custom":
        policy.update(charge=n["charge"], runtime=n["runtime"], _node_threshold_override=True)
    return policy, selected
# END MODULE configuration.py



def validate(c):
    if not c["ups"] or not c["nodes"]:
        fail("At least one UPS and one node required.")
    if len(c["ups"]) > 20 or len(c["nodes"]) > 32:
        fail("Limit: 20 UPS / 32 nodes.")
    for xs in (c["ups"], c["nodes"]):
        ids = [ip(x["ip"]) for x in xs]
        if len(set(ids)) != len(ids):
            fail("Duplicate endpoint.")
    if sum(bool(n["local"]) for n in c["nodes"]) > 1:
        fail("Only one VM-hosting node allowed.")
    if set(x["ip"] for x in c["ups"]) & set(x["ip"] for x in c["nodes"]):
        fail("UPS and host IPs overlap.")
    number(c["poll"], 5, 60)
    number(c["charge"], 1, 100)
    number(c["runtime"], 1, 120)
    number(c["confirm"], 2, 10)
    number(c["loss_timeout"], 0, 3600)
    number(c.get("recovery_seconds", 0), 0, 3600)
    number(c.get("max_battery_seconds", 0), 0, 86400)
    number(c.get("health_interval", 3600), 0, 86400)
    number(c.get("history_days", 0), 0, 90)
    if 0 < c.get("health_interval", 3600) < 900:
        fail("Health interval must be zero or at least 900 seconds.")
    if 0 < c["loss_timeout"] < 30:
        fail("Loss timeout must be zero or at least 30 s.")
    if c.get("protection") or c.get("authorization"):
        require_snmp_protection(c)
    for u in c["ups"]:
        validate_ups_endpoint(u)
    return validate_scopes(c)


def install_dependencies():
    packages = ("python3", "openssh-client", "snmp", "nftables", "openssl")
    say("\n===== INSTALLING REQUIRED DEPENDENCIES =====")
    say("  python3        - application runtime")
    say("  openssh-client - secure Proxmox communication")
    say("  snmp           - UPS monitoring")
    say("  nftables       - VM firewall")
    say("  openssl        - HTTPS certificate generation")
    say("Temporary access to Debian package repositories is required.")
    say("Updating package lists...")
    run(["apt-get", "update"])
    say("Installing required packages...")
    run(["apt-get", "install", "-y", "--no-install-recommends", *packages])
    say("Dependencies ready.\n")


def vm_init(source):
    root()
    vm_only()
    administrator()
    if RUN.exists():
        fail("Disarm the VM before installing or updating.")
    if sp.run(["systemctl", "is-active", "--quiet", "pveups-firewall.service"]).returncode == 0:
        fail("Disable the PVEUPS firewall for maintenance before reinstalling.")
    if any(p.is_symlink() for p in (CFG, STATE, APP, UNIT, FWUNIT, CFG / ".managed")):
        fail("Unexpected symlink in managed paths.")
    if not (CFG / ".managed").is_file() and any(p.exists() for p in (APP, UNIT, FWUNIT)):
        fail("Existing unmanaged application or units; inspect before installing.")
    if CFG.exists() or STATE.exists():
        fail("Existing PVEUPS directories. Refusing reinstallation.")
    try:
        pwd.getpwnam(MON)
        fail("Existing unmanaged service account.")
    except KeyError:
        pass
    run(
        [
            "useradd",
            "--system",
            "--user-group",
            "--no-create-home",
            "--home-dir",
            str(STATE),
            "--shell",
            "/usr/sbin/nologin",
            MON,
        ]
    )
    mkdir_mode(CFG, 0o750)
    os.chown(CFG, 0, group())
    mkdir_mode(CFG / "keys", 0o750)
    os.chown(CFG / "keys", 0, group())
    STATE.mkdir(mode=0o700)
    os.chown(STATE, pwd.getpwnam(MON).pw_uid, group())
    disable_forwarding()
    if not APP.parent.exists():
        mkdir_mode(APP.parent, 0o755)
    put(APP, Path(source).read_text(), 0o755)
    put(UNIT, SERVICE)
    put(FWUNIT, FW_SERVICE)
    put(CFG / ".managed", VERSION + "\n", 0o600)
    run(["systemctl", "daemon-reload"])
    say("Monitoring engine installed. Preparing web management.")
    return True


def keypath(addr):
    return CFG / "keys" / ip(addr)


def vm_key(addr):
    root()
    vm_only()
    addr = ip(addr)
    p = keypath(addr)
    if not p.exists():
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "pveups-" + addr, "-f", p])
        os.chown(p, 0, group())
        p.chmod(0o440)
    say(capture(["runuser", "-u", MON, "--", "ssh-keygen", "-y", "-f", p]))
    say("\nVM source IP for this host:")
    run(["ip", "-4", "route", "get", addr])


def verify_ssh_policy(lines):
    effective = dict(line.split(" ", 1) for line in lines if " " in line)
    required = {
        "pubkeyauthentication": "yes",
        "kbdinteractiveauthentication": "no",
        "hostbasedauthentication": "no",
        "gssapiauthentication": "no",
        "authorizedkeyscommand": "none",
        "trustedusercakeys": "none",
        "forcecommand": "none",
        "permituserenvironment": "no",
        "strictmodes": "yes",
        "usepam": "yes",
        "permittunnel": "no",
    }
    for k, v in required.items():
        if effective.get(k) != v:
            fail(f"Existing SSH policy incompatible: {k} (requires {v}). No SSH changes will be made.")
    if effective.get("authenticationmethods") not in ("any", "publickey"):
        fail("Existing SSH authentication methods require review.")
    keys = effective.get("authorizedkeysfile", "").split()
    if (
        not keys
        or ".ssh/authorized_keys" not in keys
        or not set(keys) <= {".ssh/authorized_keys", ".ssh/authorized_keys2"}
    ):
        fail("Existing SSH authorized-key paths are not the expected local per-user paths.")
    if not set(word for line in lines if line.startswith("acceptenv ") for word in line.split()[1:]) <= {
        "LANG",
        "LC_*",
        "COLORTERM",
        "NO_COLOR",
    }:
        fail("Custom SSH AcceptEnv policy requires review.")


def sudo_listing_matches(listing):
    # sudo -l may escape '=' when rendering command arguments. Accept only
    # the known alternate spelling, not general unescaping or wider grants.
    commands = listing.split("may run the following commands", 1)
    if len(commands) != 2:
        return False
    body = commands[1].split(":", 1)[-1].strip()
    if not body.startswith("(root) NOPASSWD:"):
        return False
    actual = [re.sub(r"^\(root\)\s+NOPASSWD:\s*", "", x.strip())
              for x in re.split(r",\s*|\n\s*", body)]
    escaped = SUDO_COMMANDS.copy()
    escaped[1] = escaped[1].replace("=", r"\=")
    return actual == SUDO_COMMANDS or actual == escaped


def host_verify(src):
    run(["sshd", "-t"])
    verify_ssh_policy(capture(["sshd", "-T", "-C", f"user={HOST},host={src},addr={src}"]).splitlines())
    account = pwd.getpwnam(HOST)
    if (
        account.pw_shell != str(SHELL)
        or account.pw_dir != str(HB)
        or len(os.getgrouplist(HOST, account.pw_gid)) != 1
    ):
        fail("Unexpected account home, shell or supplemental groups.")
    shadow = [
        line.split(":")[1]
        for line in Path("/etc/shadow").read_text().splitlines()
        if line.split(":", 1)[0] == HOST
    ]
    if len(shadow) != 1 or not shadow[0].startswith("!"):
        fail("Local password is not locked.")
    for p in (HB, KEYDIR, AUTHKEY, SHELL, RULE, HB / ".managed"):
        st = p.lstat()
        if p.is_symlink() or st.st_uid != 0 or st.st_mode & 0o022:
            fail(f"Unsafe ownership or permissions: {p}")
    if not AUTHKEY.read_text().startswith(
        f'from="{src}",restrict,command="pveups-receiver" ssh-ed25519 '
    ):
        fail("Unexpected authorized key policy.")
    if len(AUTHKEY.read_text().splitlines()) != 1 or (KEYDIR / "authorized_keys2").exists():
        fail("Unexpected additional authorized keys.")
    run(["visudo", "-c"])
    listing = capture(["sudo", "-l", "-U", HOST])
    say(listing)
    if not sudo_listing_matches(listing):
        fail("Unexpected effective sudo permissions; refusing setup.")
    for command in SUDO_COMMANDS:
        capture(["sudo", "-l", "-U", HOST, "--", *command.split()])
    for cmd in (
        ["/usr/bin/systemctl", "reboot"],
        ["/usr/bin/systemctl", "poweroff", "--force"],
        ["/bin/sh"],
        ["/usr/bin/pvecm", "expected", "1"],
        ["/usr/bin/pvenode", "stopall", "--force-stop", "1"],
        ["/usr/bin/pvesh", "create", "/nodes/localhost/stopall"],
    ):
        if (
            sp.run(
                ["sudo", "-l", "-U", HOST, "--", *cmd], stdout=sp.DEVNULL, stderr=sp.DEVNULL
            ).returncode
            == 0
        ):
            fail("Unexpected sudo authorization.")


def ensure_host_sudo():
    import shutil

    if shutil.which("sudo") and shutil.which("visudo"):
        say("[OK] sudo already installed.")
        return
    if shutil.which("sudo") or shutil.which("visudo"):
        fail("Incomplete sudo installation; repair the package before enrollment.")
    if not shutil.which("apt-get"):
        fail("APT unavailable; cannot install the required sudo package.")
    say("[DEPENDENCY] sudo is missing; installing from configured APT repositories.")
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    try:
        run(["apt-get", "-o", "APT::Update::Error-Mode=any", "update"], env=env)
        run(
            [
                "apt-get",
                "-o",
                "DPkg::Lock::Timeout=30",
                "install",
                "-y",
                "--no-install-recommends",
                "--no-remove",
                "sudo",
            ],
            env=env,
        )
    except sp.CalledProcessError:
        fail(
            "sudo installation failed. Check the host APT repositories, subscription, connectivity and package locks. No repository changes were made."
        )
    if not shutil.which("sudo") or not shutil.which("visudo"):
        fail("sudo package did not provide the required executables.")
    say("[OK] sudo installed.")


def show_host_identity(hostkey):
    import base64
    import hashlib

    fingerprint = "SHA256:" + base64.b64encode(
        hashlib.sha256(base64.b64decode(hostkey.split()[1])).digest()
    ).decode().rstrip("=")
    say("")
    say("===== 1. HOST ED25519 PUBLIC KEY =====")
    say("Copy only the next line into the HOST public key field.")
    say("")
    say(hostkey)
    say("")
    say("===== 2. HOST SHA256 FINGERPRINT =====")
    say("Copy only the next line into the HOST fingerprint field.")
    say("")
    say(fingerprint)
    say("")
    say("===== ENROLLMENT COMPLETE =====")
    say("Compare the fingerprint on this trusted console, then choose Pin & verify in PVEUPS.")


def host_setup(src=None, key=None, target=None):
    root()
    host_only()
    os.environ["LC_ALL"] = "C"
    import shutil

    say("[1/4] Detecting Proxmox host and prerequisites")
    for c in ("sshd", "ssh-keygen", "systemctl", "ip", "ss", "useradd", "userdel", "passwd", "logger"):
        if not shutil.which(c):
            fail("Missing host prerequisite: " + c + ". No SSH or cluster settings changed.")
    src = ip(src or prompt("PVEUPS VM management source IPv4"))
    key = keyline(key or prompt("Paste VM public key"))
    say("Host: " + capture(["hostname"]) + " | " + capture(["pveversion"]))
    say("Controller source: " + src)
    if target is not None:
        target = ip(target)
        addresses = [
            line.split()[3].split("/")[0]
            for line in capture(["ip", "-4", "-o", "addr", "show"]).splitlines()
            if len(line.split()) >= 4
        ]
        if target not in addresses:
            fail("Wrong Proxmox node: target IP not assigned locally.")
        say("Target: " + target + " | TCP 22")
    say("Return route: " + capture(["ip", "-4", "route", "get", src]))
    run(["sshd", "-t"])
    sockets = capture(["ss", "-H", "-lnt"]).splitlines()
    listeners = {line.split()[3] for line in sockets if len(line.split()) > 3}
    if not ({"0.0.0.0:22", "*:22", "[::]:22"} & listeners or (target and target + ":22" in listeners)):
        fail("No compatible SSH listener on TCP 22. Check the host SSH configuration; no changes made.")
    hostkey = keyline(Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text())
    say("[2/4] Checking sudo dependency")
    ensure_host_sudo()
    run(["visudo", "-c"])
    if (HB / ".managed").is_file() and not MATCH.exists() and not MATCH.is_symlink():
        # A repeated enrollment is accepted only if it is precisely the existing managed installation.
        if (
            (HB / ".managed").read_text().strip() != src
            or AUTHKEY.read_text() != f'from="{src}",restrict,command="pveups-receiver" {key}\n'
            or SHELL.read_text() != RECEIVER
            or RULE.read_text() != SUDO_RULE
        ):
            fail(
                "Existing enrollment differs. Run Host cleanup from Protection → Nodes before enrolling again."
            )
        host_verify(src)
        say("Existing matching enrollment verified.")
        show_host_identity(hostkey)
        return
    for p in (HB, SHELL, RULE, MATCH):
        if p.exists() or p.is_symlink():
            fail(f"Existing {p}; refusing to overwrite. Use Host cleanup under Protection → Nodes.")
    try:
        pwd.getpwnam(HOST)
        fail("Existing account; refusing to modify it.")
    except KeyError:
        pass
    # Preflight checks again after account creation to account for Match User/Group rules.
    say("[3/4] Creating restricted local enrollment (no SSH reload or cluster edits)")
    made_user = False
    made_home = False
    try:
        ARM.unlink(missing_ok=True)
        HB.mkdir(mode=0o755)
        made_home = True
        HB.chmod(0o755)
        KEYDIR.mkdir(mode=0o755)
        KEYDIR.chmod(0o755)
        put(HB / ".managed", src + "\n", 0o600)
        if not SHELL.parent.exists():
            SHELL.parent.mkdir(mode=0o755, parents=True)
            SHELL.parent.chmod(0o755)
        if (
            SHELL.parent.is_symlink()
            or SHELL.parent.stat().st_uid != 0
            or SHELL.parent.stat().st_mode & 0o022
        ):
            fail("Unsafe receiver directory; inspect " + str(SHELL.parent))
        put(SHELL, RECEIVER, 0o755)
        run(
            [
                "useradd",
                "--system",
                "--user-group",
                "--no-create-home",
                "--home-dir",
                HB,
                "--shell",
                SHELL,
                HOST,
            ]
        )
        made_user = True
        run(["passwd", "-l", HOST])
        put(AUTHKEY, f'from="{src}",restrict,command="pveups-receiver" {key}\n', 0o644)
        verify_ssh_policy(
            capture(["sshd", "-T", "-C", f"user={HOST},host={src},addr={src}"]).splitlines()
        )
        put(RULE, SUDO_RULE, 0o440)
        run(["sudo", "-n", "-u", HOST, "--", "/usr/bin/test", "-x", str(SHELL)])
        run(["sudo", "-n", "-u", HOST, "--", "/usr/bin/test", "-r", str(AUTHKEY)])
        say("[4/4] Verifying restricted account and sudo policy")
        host_verify(src)
    except BaseException:
        for p in (RULE, SHELL, AUTHKEY, HB / ".managed"):
            p.unlink(missing_ok=True)
        if made_user:
            sp.run(["userdel", HOST], check=False)
        if made_home:
            if KEYDIR.exists():
                KEYDIR.rmdir()
            HB.rmdir()
        raise
    say(
        "LIVE RECEIVER: authorized requests initiate graceful shutdown. SSH daemon configuration unchanged."
    )
    show_host_identity(hostkey)


def managed_receiver():
    import hashlib

    return (
        SHELL.read_text() == RECEIVER
        or hashlib.sha256(SHELL.read_bytes()).hexdigest()
        in (RECEIVER_V1_SHA, "b2129674a12b155ce4cd6c89bd60f3bddd686afe448cd7100aa41a5256e102c4")
    )


def host_remove():
    root()
    host_only()
    import shutil

    if MATCH.exists() or MATCH.is_symlink() or (HB / "authorized_keys").exists():
        fail("Old host installation detected. Use Host cleanup under Protection → Nodes.")
    expected = {HB, KEYDIR, AUTHKEY, SHELL, RULE, HB / ".managed"}
    for p in expected:
        if p.is_symlink() or not p.exists() or p.lstat().st_uid != 0 or p.lstat().st_mode & 0o022:
            fail("Enrollment file missing or unsafe; refusing automatic removal: " + str(p))
    if (
        not HB.is_dir()
        or not KEYDIR.is_dir()
        or set(HB.iterdir()) != {KEYDIR, HB / ".managed"}
        or set(KEYDIR.iterdir()) != {AUTHKEY}
    ):
        fail("Unexpected contents in the managed enrollment directory; inspect before removal.")
    if (
        not SHELL.is_file()
        or not managed_receiver()
        or not RULE.is_file()
        or RULE.read_text() not in (LEGACY_RULE, SUDO_RULE)
    ):
        fail(
            "Receiver or sudo rule differs from this managed version; refusing to overwrite or delete it."
        )
    account = pwd.getpwnam(HOST)
    if (
        account.pw_dir != str(HB)
        or account.pw_shell != str(SHELL)
        or len(os.getgrouplist(HOST, account.pw_gid)) != 1
    ):
        fail("Unexpected account properties; inspect before removal.")
    for name in ("visudo", "userdel"):
        if not shutil.which(name):
            fail("Missing removal prerequisite: " + name)
    run(["visudo", "-c"])
    say("===== PVEUPS ENROLLMENT ROLLBACK =====")
    say(
        "Remove the dedicated account, public key, receiver and exact sudo rule. Keep shared packages and existing SSH configuration."
    )
    if not yes("Remove dedicated PVEUPS account and rules?", False):
        say("Cancelled; no changes made.")
        return
    AUTHKEY.unlink()
    RULE.unlink()
    run(["visudo", "-c"])
    run(["userdel", HOST])
    ARM.unlink(missing_ok=True)
    SHELL.unlink()
    (HB / ".managed").unlink()
    KEYDIR.rmdir()
    HB.rmdir()
    say("[OK] PVEUPS enrollment removed. No SSH daemon restart or cluster changes.")
    say("Remove the node from the controller after confirming this result.")


def enrollment_text(target, src, key):
    # Embed only the host-side prerequisites, setup, validation and removal.
    header = """import os, pwd, re, ipaddress, subprocess as sp, sys, tempfile
from pathlib import Path
HOST='pveups'
HB=Path('/var/lib/pveups-host')
SHELL=Path('/usr/local/libexec/pveups-receiver')
RULE=Path('/etc/sudoers.d/pveups')
MATCH=Path('/etc/ssh/sshd_config.d/00-pveups.conf')
KEYDIR=HB/'.ssh'
AUTHKEY=KEYDIR/'authorized_keys'
ARM=Path('/run/pveups-host-armed')
"""
    for key_name in ("RECEIVER", "RECEIVER_V1_SHA", "SUDO_COMMANDS", "SUDO_RULE", "LEGACY_RULE"):
        header += key_name + "=" + repr(globals()[key_name]) + "\n"
    header += "TARGET, SOURCE, PUBLIC_KEY = " + repr((target, src, key)) + "\n"
    for fn in (
        run,
        capture,
        say,
        fail,
        root,
        host_only,
        prompt,
        yes,
        ip,
        keyline,
        put,
        verify_ssh_policy,
        sudo_listing_matches,
        host_verify,
        ensure_host_sudo,
        show_host_identity,
        host_setup,
        managed_receiver,
        host_remove,
    ):
        header += "\n" + inspect.getsource(fn) + "\n"
    header += "\ndef say(s):\n    color=''\n    if sys.stdout.isatty() and os.environ.get('TERM')!='dumb' and 'NO_COLOR' not in os.environ:\n        if s.startswith(('[1/4]','[2/4]','[3/4]','[4/4]')): color='36'\n        elif s.startswith(('[OK]','Existing matching')): color='32'\n        elif s.startswith(('[DEPENDENCY]','LIVE RECEIVER:')): color='33'\n        elif s.startswith(('Host:','Controller source:','Target:','Return route:')): color='94'\n    print(('\\033['+color+'m'+s+'\\033[0m') if color else s,flush=True)\n"
    header += """
if __name__=='__main__':
    try:
        root(); host_only()
        addresses=[line.split()[3].split('/')[0] for line in capture(['ip','-4','-o','addr','show']).splitlines() if len(line.split())>=4]
        if TARGET not in addresses: fail('Wrong Proxmox node: target IP not assigned locally.')
        if sys.argv[1:]==['--remove']:
            paths=(HB,SHELL,RULE,MATCH)
            if not any(p.exists() or p.is_symlink() for p in paths):
                try: pwd.getpwnam(HOST)
                except KeyError:
                    say('[OK] No PVEUPS enrollment found; nothing to remove.'); sys.exit(0)
                fail('Unexpected existing account; refusing removal.')
            if not (HB/'.managed').is_file() or (HB/'.managed').read_text().strip()!=SOURCE or AUTHKEY.read_text()!=f'from="{SOURCE}",restrict,command="pveups-receiver" {PUBLIC_KEY}\\n':
                fail('Enrollment does not match this script; refusing removal.')
            host_remove()
        elif not sys.argv[1:]:
            say('PVEUPS graceful shutdown enrollment: '+TARGET+' from '+SOURCE)
            if not yes('Authorize this controller key to request real poweroff?',True): fail('Cancelled.')
            host_setup(SOURCE,PUBLIC_KEY,TARGET)
        else: fail('Usage: enrollment script [--remove]')
    except (RuntimeError,ValueError,KeyError,OSError,sp.SubprocessError) as e:
        print('ERROR:',str(e),file=sys.stderr); sys.exit(1)
"""
    return (
        "#!/bin/bash\nset -Eeuo pipefail\numask 077\nexport PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C\nclear 2>/dev/null || true\nif [[ $EUID != 0 ]]; then\n  command -v sudo >/dev/null || { echo 'sudo missing: use the Proxmox root console; the script will install sudo automatically'; exit 1; }\n  sudo -v\nfi\ncommand -v python3 >/dev/null || { echo 'Python 3 required; no packages installed'; exit 1; }\nwork=$(mktemp -d)\ntrap 'rm -rf -- \"$work\"' EXIT\ncat > \"$work/enroll.py\" <<'PVEUPS_HOST_PY'\n"
        + header
        + 'PVEUPS_HOST_PY\nif [[ $EUID == 0 ]]; then\n  /usr/bin/python3 -I "$work/enroll.py" "$@" </dev/tty\nelse\n  sudo -- /usr/bin/python3 -I "$work/enroll.py" "$@" </dev/tty\nfi\n'
    )


def vm_enroll(addr):
    root()
    vm_only()
    admin = administrator()
    addr = ip(addr)
    if not (CFG / ".managed").is_file():
        fail("Run vm-init first.")
    vm_key(addr)
    route = json.loads(capture(["ip", "-j", "-4", "route", "get", addr]))
    if len(route) != 1:
        fail("Ambiguous route to node.")
    src = ip(route[0].get("prefsrc") or route[0].get("src") or "")
    key = keyline(capture(["runuser", "-u", MON, "--", "ssh-keygen", "-y", "-f", keypath(addr)]))
    payload = enrollment_text(addr, src, key)
    dest = save_enrollment(admin, addr, payload)
    say("Enrollment script saved: " + dest)
    say(
        "Copy the entire block below to the intended Proxmox console (root or sudo administrator). Host cleanup is available under Protection → Nodes."
    )
    say("bash <<'PVEUPS_HOST_SCRIPT'\n" + payload + "PVEUPS_HOST_SCRIPT")


def snmp_token(v):
    if not isinstance(v, str) or not 1 <= len(v) <= 255 or not all(32 <= ord(c) < 127 for c in v):
        fail("Invalid SNMP credential; use printable ASCII without control characters.")
    # Net-SNMP double-quoted config strings support escaping quotes and backslashes.
    return json.dumps(v, ensure_ascii=True)


def validate_ups_endpoint(u):
    if u.get("driver") == "nut":
        return nut_candidate_endpoint(u)
    return profile(u)


def profile(u):
    ups_driver(u)
    number(u.get("port", 161), 1, 65535)
    if u["version"] == "2c":
        return {"defVersion": "2c", "defCommunity": snmp_token(u["community"])}
    if u["version"] != "3":
        fail("Invalid SNMP version.")
    level = u.get("level", "authPriv")
    if level not in ("authPriv", "authNoPriv", "noAuthNoPriv"):
        fail("Invalid security level.")
    lines = {"defVersion": "3", "defSecurityName": snmp_token(u["user"]), "defSecurityLevel": level}
    if level != "noAuthNoPriv":
        if u["auth"] not in ("SHA", "SHA-256", "MD5") or len(u["authpass"]) < 8:
            fail("Invalid authentication profile.")
        lines.update(defAuthType=u["auth"], defAuthPassphrase=snmp_token(u["authpass"]))
    if level == "authPriv":
        if u.get("privacy", "AES") not in ("AES", "DES") or len(u["privpass"]) < 8:
            fail("Invalid privacy profile.")
        lines.update(defPrivType=u.get("privacy", "AES"), defPrivPassphrase=snmp_token(u["privpass"]))
    return lines


def snmp(u, oids, numeric=True, raw_ticks=False):
    with tempfile.TemporaryDirectory(prefix="pveups-snmp-") as d:
        conf = Path(d) / "snmp.conf"
        lines = profile(u)
        conf.write_text("".join(k + " " + v + "\n" for k, v in lines.items()))
        conf.chmod(0o600)
        env = {
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "HOME": d,
            "SNMPCONFPATH": d,
            "SNMP_PERSISTENT_DIR": d,
            "MIBS": "",
        }
        security = []
        for key, flag in [("defSecurityLevel", "-l"), ("defAuthType", "-a"), ("defPrivType", "-x")]:
            if key in lines:
                security.extend([flag, lines[key]])
        result = sp.run(
            [
                "/usr/bin/snmpget",
                "-v",
                u["version"],
                *security,
                "-Oqve",
                *(["-Ot"] if raw_ticks else []),
                "-t",
                "2",
                "-r",
                "1",
                "udp:" + ip(u["ip"]) + ":" + str(number(u.get("port", 161), 1, 65535)),
                *oids,
            ],
            text=True,
            capture_output=True,
            timeout=8,
            env=env,
        )
        if result.returncode:
            fail("SNMP request failed (check credentials, ACL, routing and MIB support).")
        out = result.stdout.strip().splitlines()
        if len(out) != len(oids) or any("No Such" in x for x in out):
            fail("Incomplete UPS MIB response.")
        if numeric:
            if not all(re.fullmatch(r"[0-9]+", x.strip()) for x in out):
                fail("Unexpected non-integer UPS value.")
            return [int(x) for x in out]
        return out


# BEGIN MODULE ups_drivers.py
"""Explicit read-only vendor UPS adapters; no automatic fallback or power command.

PowerNet-MIB (APC) and CPS-MIB (CyberPower), read-only scalar objects.
TimeTicks are centiseconds. Only unambiguous online/on-battery states
and known normal/low battery statuses are translated.
"""

UPS_DRIVERS = ("rfc1628", "apc-powernet", "cyberpower")
VENDOR_PREFIXES = {"apc-powernet": ".1.3.6.1.4.1.318.1.1.1.",
                   "cyberpower": ".1.3.6.1.4.1.3808.1.1.1."}


def ups_driver(ups):
    name=ups.get("driver","rfc1628")
    if name not in UPS_DRIVERS:
        raise RuntimeError("Unsupported UPS telemetry driver.")
    return name


def vendor_oids(driver):
    prefix=VENDOR_PREFIXES[driver]
    runtime="2.2.3" if driver=="apc-powernet" else "2.2.4"
    return [prefix+oid+".0" for oid in ("2.1.1","2.1.2",runtime,"2.2.1","4.1.1")]


def vendor_reading(driver,values,validate):
    if driver not in VENDOR_PREFIXES or not isinstance(values,(tuple,list)) or len(values)!=5:
        raise RuntimeError("Incomplete vendor UPS reading.")
    if any(type(v) is not int or not 0<=v<4294967295 for v in values):
        raise RuntimeError("Invalid or sentinel vendor UPS value.")
    status,elapsed,runtime,charge,output=values
    # APC fault and absent-battery, and CyberPower absent-battery, are
    # NOT the RFC1628 depleted enum. Do not silently translate them.
    if status not in (2,3) or output not in (2,3):
        raise RuntimeError("Vendor UPS state is ambiguous or unsupported.")
    if status==2 and charge==0:
        raise RuntimeError("Zero capacity with normal status may be unsupported.")
    if output==2 and elapsed:
        raise RuntimeError("Vendor utility state contradicts battery elapsed time.")
    return validate(dict(battery_status=status,seconds=elapsed//100,
                         runtime=runtime//6000,charge=charge,source=3 if output==2 else 5))


def vendor_metric_specs(driver):
    prefix=VENDOR_PREFIXES[driver]
    scale=1 if driver=="apc-powernet" else 10
    return [(name,prefix+oid+".0",factor,maximum) for name,oid,factor,maximum in
            (("input_voltage","3.2.1",scale,1000),("output_voltage","4.2.1",scale,1000),
             ("load","4.2.3",1,200))]
# END MODULE ups_drivers.py

# BEGIN MODULE nut_transport.py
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
# END MODULE nut_transport.py


def read_ups(u):
    if u.get("driver") == "nut":
        return read_nut_candidate(u)
    driver=ups_driver(u)
    if driver!="rfc1628":
        return vendor_reading(driver,snmp(u,vendor_oids(driver),raw_ticks=True),validate_reading)
    r = dict(zip(OIDS, snmp(u, [PREFIX + s + ".0" for s in OIDS.values()])))
    return validate_reading(r)


def discover_ups_drivers(u, reader=None):
    """Explicit read-only probe of supported scalar contracts, no selection."""
    reader=read_ups if reader is None else reader
    result={}
    if u.get("driver") == "nut":
        try:
            result["nut"]=dict(status="readable",reading=reader(u))
        except Exception:
            result["nut"]=dict(status="unavailable")
        return dict(selected="nut",profiles=result,configuration_changed=False,physical_acceptance=False)
    for driver in UPS_DRIVERS:
        try:
            reading=reader(dict(u,driver=driver))
            result[driver]=dict(status="readable",reading=reading)
        except Exception:
            result[driver]=dict(status="unavailable")
    return dict(selected=ups_driver(u),profiles=result,configuration_changed=False,
                physical_acceptance=False)




def ssh(n, command):
    if not allowed_receiver_command(n, command):
        fail("Invalid SSH request for selected receiver protocol.")
    a = ip(n["ip"])
    args = [
        "/usr/bin/ssh",
        "-F",
        "/dev/null",
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "IdentityAgent=none",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        f"UserKnownHostsFile={CFG}/known_hosts",
        "-o",
        "HostKeyAlgorithms=ssh-ed25519",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ConnectTimeout=4",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "LogLevel=ERROR",
        "-i",
        str(keypath(a)),
        HOST + "@" + a,
        command,
    ]
    try:
        p = sp.run(args, text=True, capture_output=True, timeout=8)
        return p.returncode, p.stdout.removesuffix("\n")
    except (sp.TimeoutExpired, OSError, UnicodeError):
        return 255, ""


def parallel(items, fn):
    if not items:
        return []
    with cf.ThreadPoolExecutor(max_workers=len(items)) as ex:
        return list(ex.map(fn, items))


# BEGIN MODULE receiver_client.py
"""Explicit v2 receiver client; no fallback to the old power commands."""
import math
import re
import secrets
import time

V2_CLOCK_SKEW = 5
V2_TTL = 15


def receiver_protocol(node):
    value=node.get("receiver_protocol",1)
    if type(value) is not int or value not in (1,2):
        raise ValueError("Invalid receiver protocol.")
    return value


def allowed_receiver_command(node, command):
    """Closed transport vocabulary. V2 never sends the legacy power verbs."""
    version = receiver_protocol(node)
    if not isinstance(command, str):
        return False
    if command in ("check", "capabilities-v1", "pveups-denial-check", "",
                   "cluster-capabilities-v1", "cluster-info-v1", "guest-status-v1"):
        return True
    if version == 1:
        return command in ("pveups-poweroff-v1", "guest-stop-v1")
    if command == "capabilities-v2":
        return True
    match = re.fullmatch(r"pveups-v2 (poweroff|guest-stop) [0-9a-f]{32} ([0-9]{1,12}) ([0-9]{1,12})", command)
    return bool(match and 1 <= int(match[3])-int(match[2]) <= 30)


def v2_capability(node, transport, clock=None):
    clock=time.time if clock is None else clock
    start=clock()
    try:
        result=transport(node,"capabilities-v2")
    except Exception:
        return False
    end=clock()
    if not isinstance(result,tuple) or len(result)!=2 or result[0]!=0 or not isinstance(result[1],str):
        return False
    match=re.fullmatch(r"PVEUPS_CAP_GRACEFUL_V2 ([0-9]{1,12})",result[1])
    return bool(match and 0<=end-start<=10 and start-V2_CLOCK_SKEW<=int(match[1])<=end+V2_CLOCK_SKEW)


def power_wire(node,command,deadline=None,*,clock=None,monotonic=None,token=secrets.token_hex):
    clock=time.time if clock is None else clock
    monotonic=time.monotonic if monotonic is None else monotonic
    if receiver_protocol(node)==1 or command not in ("pveups-poweroff-v1","guest-stop-v1"):
        return command
    ttl=V2_TTL
    if deadline is not None:
        # Allow for clock uncertainty before a remote execution cutoff.
        ttl=min(ttl,math.floor(deadline-monotonic()-V2_CLOCK_SKEW))
    if ttl<1:
        return None
    issued=int(clock())
    if not 0<=issued<10**12-30:
        return None
    ident=token(16)
    if not re.fullmatch(r"[0-9a-f]{32}",ident):
        raise ValueError("Invalid request identity.")
    verb="poweroff" if command=="pveups-poweroff-v1" else "guest-stop"
    return f"pveups-v2 {verb} {ident} {issued} {issued+ttl}"


def accepted_power(node,result,guest=False):
    if receiver_protocol(node)==2:
        return result==(0,"PVEUPS_V2_ACCEPTED")
    return result==(0,"PVEUPS_GUEST_STOP_ACCEPTED_V1" if guest else "PVEUPS_ACCEPTED_V1")
# END MODULE receiver_client.py


POWER = "pveups-poweroff-v1"
CAPABILITY = "PVEUPS_CAP_GRACEFUL_V1"


def verify_node(n):
    # No reboot, shutdown, quorum or other potentially destructive probes.
    if not n.get("hostkey"):
        return "unverified"
    if ssh(n, "check") != (0, "PVEUPS_CHECK_SAFE"):
        return "unverified"
    denied = (126, "PVEUPS_REJECTED")
    if receiver_protocol(n) == 2:
        if not v2_capability(n, ssh, clock=runtime_wall) or ssh(n, "capabilities-v1") != denied:
            return "unverified"
        return "live" if all(ssh(n, probe) == denied for probe in ("pveups-denial-check", "")) else "unverified"
    result = ssh(n, "capabilities-v1")
    if result not in ((0, CAPABILITY), denied):
        return "unverified"
    for probe in ("pveups-denial-check", ""):
        if ssh(n, probe) != denied:
            return "unverified"
    return "legacy" if result == denied else "live"


def guarded_request(n, authorization, command, *, deadline=None):
    import fcntl

    if receiver_maintenance_active():
        return None
    # Hold the enrollment inode through the single bounded POWER call.
    if not keypath(n["ip"]).exists():
        return None
    with keypath(n["ip"]).open("rb") as key:
        try:
            fcntl.flock(key, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            # Enrollment removal or replacement owns the inode. Do not wait
            # indefinitely or dispatch against an operation in progress.
            return None
        current = json.loads((CFG / "config.json").read_text())
        if (
            receiver_maintenance_active()
            or (CFG / ".removal").exists()
            or n not in current["nodes"]
            or not os.path.samestat(os.fstat(key.fileno()), keypath(n["ip"]).stat())
            or (
                authorization is not None
                and (not current.get("protection") or current.get("authorization") != authorization)
            )
        ):
            return None
        if deadline is not None and not time_for_request(deadline, runtime_monotonic()):
            return None
        wire = power_wire(n, command, deadline, clock=runtime_wall, monotonic=runtime_monotonic)
        if wire is None:
            return None
        return ssh(n, wire)


def guarded_power(n, authorization, *, deadline=None):
    if deadline is None:
        return guarded_request(n, authorization, POWER)
    if not time_for_request(deadline, runtime_monotonic()):
        return "deadline"
    result = guarded_request(n, authorization, POWER, deadline=deadline)
    if result is None and not time_for_request(deadline, runtime_monotonic()):
        return "deadline"
    return result


# BEGIN MODULE delivery.py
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
# END MODULE delivery.py


def receiver_ready(n, attempts=3, *, deadline=None):
    def can_probe():
        # Preserve room for the final bounded power request, not merely the probe.
        return deadline is None or time_for_request(deadline, runtime_monotonic(), 2 * SSH_WINDOW)
    if receiver_protocol(n) == 2:
        if n.get("receiver") != "live" or not n.get("hostkey"):
            return False
        for attempt in range(attempts):
            if not can_probe():
                return False
            if v2_capability(n, ssh, clock=runtime_wall):
                return True
            if attempt + 1 < attempts:
                if not can_probe():
                    return False
                runtime_sleep(2)
        return False
    return check_receiver(n, ssh, CAPABILITY, runtime_sleep, attempts, can_probe=can_probe)


def bounded_delivery(n, authorization, deadline, progress=None, refresh=None, override=False):
    """Tighten the final request limit after readiness, never extend it."""
    def current():
        nonlocal deadline
        if refresh is not None:
            deadline = min(deadline, refresh())
        return deadline
    if not time_for_request(current(), runtime_monotonic(), 2 * SSH_WINDOW):
        return "NOT SENT — shutdown request deadline expired"
    def ready(node):
        return override or receiver_ready(node, deadline=current())
    def power(node, auth):
        final = current()
        if not time_for_request(final, runtime_monotonic()):
            return "deadline"
        return guarded_power(node, auth, deadline=final)
    result = deliver_once(n, authorization, ready, power, progress)
    if result.startswith("NOT SENT — capability") and not time_for_request(current(), runtime_monotonic(), 2 * SSH_WINDOW):
        return "NOT SENT — shutdown request deadline expired"
    return result


def deliver(n, authorization=None, *, deadline=None, refresh=None):
    if deadline is None:
        return deliver_once(n, authorization, receiver_ready, guarded_power)
    return bounded_delivery(n, authorization, deadline, refresh=refresh)


def journal_delivery(n, authorization, journal, override=False, *, deadline=None, refresh=None):
    if override and (not n.get("hostkey") or n.get("receiver") != "live" or receiver_protocol(n) == 2):
        result = "NOT SENT — inventory changed"
    elif deadline is not None:
        result = bounded_delivery(n, authorization, deadline, journal.update, refresh, override)
    else:
        ready = (lambda node: True) if override else receiver_ready
        result = deliver_once(n, authorization, ready, guarded_power, journal.update)
    journal.update(n["ip"], delivery_status(result), result)
    return result


def native_runtime_deadline(c, n, stage_end):
    """Zero-minute UPS telemetry permits best effort, not renewed authority.

    Only a fresh valid zero estimate can omit that estimate as a hard bound.
    The stage cap and all previously established positive limits still apply.
    Missing/stale telemetry never creates a new emergency window.
    """
    address = n["ip"]
    deadline = stage_end
    for cutoff in (c.get("_retained_stage_cutoffs", {}).get(address),
                   c.get("_retained_positive_cutoffs", {}).get(address)):
        if cutoff is not None:
            deadline = min(deadline, cutoff)
    started = c.get("_sample_started")
    initial = battery_cutoff(c, [n], c.get("_initial_readings", ()), started, 0)
    zero = (initial is not None and initial == started
            and 0 <= runtime_monotonic() - started <= max(25, c["poll"] * 3 + 10))
    retained = c.get("_retained_battery_cutoffs", {}).get(address)
    if not zero:
        for cutoff in (initial, retained):
            if cutoff is not None:
                deadline = min(deadline, cutoff)
    else:
        LOG.warning("Native shutdown %s: fresh zero-minute runtime, bounded emergency opportunity", address)
    def refresh():
        nonlocal deadline
        readings, sampled = latest_runtime_sample(c)
        cutoff = battery_cutoff(c, [n], readings, sampled, 0)
        if cutoff is not None:
            if cutoff == sampled:
                # Zero is minute-resolution evidence, not permission to reset
                # any earlier hard limit or dispatch beyond the stage cap.
                pass
            else:
                deadline = min(deadline, cutoff)
        return deadline
    return refresh(), refresh


def live_dispatch(c, deliver_one=deliver):
    def target(n):
        journal = c.get("_journal")
        deadline = c.get("_poweroff_deadline")
        refresh = c.get("_poweroff_refresh")
        if c.get("_native_battery_limit") and deadline is not None:
            deadline, refresh = native_runtime_deadline(c, n, deadline)
        if deliver_one is not deliver:
            outcome = deliver_one(n)
        elif deadline is None:
            outcome = journal_delivery(n, c.get("authorization"), journal) if journal else deliver(n, c.get("authorization"))
        else:
            outcome = journal_delivery(n, c.get("authorization"), journal, deadline=deadline, refresh=refresh) if journal else deliver(n, c.get("authorization"), deadline=deadline, refresh=refresh)
        if deliver_one is deliver:
            LOG.warning("Shutdown %s %s", n["ip"], outcome)
        return n["ip"], outcome

    results = []
    for local in (False, True):
        results.extend(parallel([n for n in c["nodes"] if n["local"] == local], target))
    return results


def json_pair(result):
    if not result or result[0] != 0:
        return None
    try:
        left, right = result[1].split("\nPVEUPS_SPLIT\n")
        a, b = json.loads(left), json.loads(right)
        return (a, b) if isinstance(a, list) and isinstance(b, list) else None
    except (ValueError, TypeError, AttributeError):
        return None


def cluster_identity(n):
    if ssh(n, "cluster-capabilities-v1") != (0, "PVEUPS_CAP_COORDINATED_V1"):
        return None
    info = json_pair(ssh(n, "cluster-info-v1"))
    if not info or info[1]:
        return None
    try:
        clusters = [x for x in info[0] if x["type"] == "cluster"]
        hosts = [x for x in info[0] if x["type"] == "node"]
        local = [x["name"] for x in hosts if x.get("local") == 1]
        names = tuple(sorted(x["name"] for x in hosts))
        if (len(clusters) != 1 or clusters[0]["quorate"] != 1 or len(local) != 1
                or not names or len(set(names)) != len(names) or any(x.get("online") != 1 for x in hosts)):
            return None
        return clusters[0]["name"], names, local[0]
    except (TypeError, KeyError, ValueError):
        return None


# BEGIN MODULE cluster.py
def cluster_snapshot(c, name, nodes, settings, identify, parallel):
    """Return the verified cluster identity and enrolled address-to-name mapping."""
    spec = settings(c, name)
    if not spec.get("outside") or any(n.get("local") for n in nodes) or len(nodes) < 2:
        return None
    identities = parallel(nodes, identify)
    if len(identities) != len(nodes) or any(x is None for x in identities):
        return None
    cluster, names, _ = identities[0]
    if (len(names) != len(nodes) or not all(x[:2] == (cluster, names) for x in identities)
            or set(x[2] for x in identities) != set(names)):
        return None
    return cluster, names, tuple(sorted((n["ip"], x[2]) for n, x in zip(nodes, identities)))


def cluster_ready(c, name, nodes, settings, identify, parallel):
    return cluster_snapshot(c, name, nodes, settings, identify, parallel) is not None


def cluster_budget(c, nodes, readings, reserve, policy, validate):
    """Earliest affected node limit; ALL means any surviving feed can power it.

    Missing or invalid feeds never supply a new runtime estimate. Utility on
    an ALL-policy feed means battery exhaustion on another feed does not yet
    establish a power-loss deadline. ANY remains conservative.
    """
    readings = list(readings)
    limits = []
    for node in nodes:
        rules, selected = policy(c, node)
        known = []
        utility = False
        for address, reading in readings:
            if selected and address not in selected:
                continue
            try:
                r = validate(reading)
            except RuntimeError:
                continue
            if r["source"] == 5:
                known.append(r["runtime"] * 60)
            elif r["source"] == 3:
                utility = True
        redundant = rules.get("ups_policy", "any") == "all"
        if known and not (redundant and utility):
            limits.append(max(known) if redundant else min(known))
    return max(0, min(limits) - reserve) if limits else None
# END MODULE cluster.py


def cluster_preflight(c, name, nodes, *, snapshot=False):
    identity = cluster_snapshot(c, name, nodes, cluster_settings, cluster_identity, parallel)
    return identity if snapshot else identity is not None



def guests_stopped(n):
    data = json_pair(ssh(n, "guest-status-v1"))
    return bool(data is not None and all(isinstance(x, dict) and x.get("status") == "stopped" for rows in data for x in rows))


def runtime_budget(c, nodes, readings, reserve):
    return cluster_budget(c, nodes, readings, reserve, node_policy, validate_reading)


def latest_runtime_sample(c):
    try:
        data = json.loads((STATE / "telemetry.json").read_text())
        age = runtime_wall() - data["at"]
        max_age = max(25, c["poll"] * 3 + 10)
        if data.get("generation") == c.get("generation") and 0 <= age <= max_age:
            started = data.get("sample_started")
            completed = data.get("sample_completed")
            now = runtime_monotonic()
            if (data.get("boot_id") == coordinator_boot() and type(started) in (int, float)
                    and type(completed) in (int, float)
                    and 0 <= started <= completed <= now
                    and now - started <= max_age):
                return list(data["readings"].items()), started
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        pass
    return [], None


# BEGIN MODULE deadlines.py
# SSH has an eight-second subprocess timeout. Three readiness checks, two
# two-second pauses and a single poweroff request can consume 36 seconds.
SSH_WINDOW = globals().get("COORDINATED_SSH_WINDOW", 8)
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


def battery_cutoff(c, nodes, readings, sampled_at, reserve):
    """Absolute monotonic limit; missing estimates never create extra time."""
    if sampled_at is None:
        return None
    budget = runtime_budget(c, nodes, readings, reserve)
    return None if budget is None else sampled_at + budget


def latest_battery_cutoff(c, nodes, reserve):
    readings, sampled_at = latest_runtime_sample(c)
    return battery_cutoff(c, nodes, readings, sampled_at, reserve)


def checkpoint_battery_clock(c, state, boot, clock, wall):
    """Rebase persisted limits without granting a new outage budget on reboot.

    A wall clock cannot prove downtime; use it only as a conservative deduction
    from the last monotonic remainder. Missing/backwards/inconsistent time
    expires old timing authority. Durable operation latches are independent.
    """
    records = state.setdefault("battery_cutoffs", {})
    old_boot = state.get("battery_cutoff_boot")
    prior = state.get("battery_cutoff_checkpoint", {})
    def finite(value):
        return type(value) in (int, float) and math.isfinite(value)
    valid = (isinstance(prior, dict) and prior.get("boot") == old_boot
             and prior.get("reliable") is True
             and all(finite(x) for x in (prior.get("mono"), prior.get("wall"), clock, wall)))
    reliable = finite(clock) and finite(wall)
    if old_boot and old_boot != boot:
        elapsed = wall - prior["wall"] if valid else -1
        def translated(value):
            if not finite(value) or not valid or elapsed < 0:
                return clock
            return clock + value - prior["mono"] - elapsed
        for rec in records.values():
            for key in ("cutoff", "positive_cutoff", "stage_cutoff", "retry_stage_cutoff"):
                if rec.get(key) is not None:
                    rec[key] = translated(rec[key])
            for estimate in rec.get("feed_cutoffs", {}).values():
                estimate["cutoff"] = translated(estimate["cutoff"])
                estimate.update(recovery=0, recovery_since=None, recovery_last=None)
            rec.update(recovery=0, recovery_since=None, recovery_last=None)
    elif old_boot == boot and records and prior:
        reliable = (valid and wall >= prior["wall"] and clock >= prior["mono"]
                    and abs((wall-prior["wall"])-(clock-prior["mono"])) <= max(10, c["poll"]*2))
    state["battery_cutoff_boot"] = boot
    state["battery_cutoff_checkpoint"] = dict(boot=boot, mono=clock, wall=wall, reliable=reliable)


def update_battery_record(c, rules, rec, assigned, feeds, by_address, clock, sample_started, blocked, epoch):
    """Pure per-node battery retention; caller has already rebased the clock."""
    valid = {}
    for feed in assigned:
        try:
            valid[feed] = validate_reading(by_address.get(feed))
        except RuntimeError:
            pass
    battery = {feed: r for feed, r in valid.items() if r["source"] == 5}
    if rec is None:
        if not battery:
            return None
        rec = dict(cutoff=None, feeds=sorted(feeds), recovery=0)
    previous = rec.get("cutoff")
    eligible = "stage_cutoff" in rec
    previous_positive = rec.get("positive_estimate") is not False or rec.get("positive_cutoff") is not None
    # Old scalar records lack per-feed provenance. Keep an already
    # allocated limit; before first ALL eligibility a scalar from a
    # partial outage cannot establish the redundant target's cutoff.
    legacy = "feed_cutoffs" not in rec
    if legacy and eligible and previous is not None:
        rec.setdefault("positive_cutoff", previous)
    estimates = rec.setdefault("feed_cutoffs", {})
    for feed in assigned:
        estimate = estimates.get(feed)
        r = battery.get(feed)
        if r is not None:
            cutoff = sample_started + r["runtime"] * 60
            if estimate is None:
                estimate = estimates[feed] = dict(cutoff=cutoff, recovery=0,
                                                 zero_only=r["runtime"] == 0)
            elif r["runtime"] > 0:
                if estimate.get("zero_only") is True:
                    # No positive authority existed; a quantized zero is
                    # not a hard bound on the first positive observation.
                    estimate.update(cutoff=cutoff, zero_only=False)
                else:
                    estimate["cutoff"] = min(estimate["cutoff"], cutoff)
                    estimate["zero_only"] = False
            # A later zero never erases or tightens an established
            # positive deadline. Legacy records without provenance are
            # conservatively treated as hard bounds.
        if estimate is None:
            continue
        if estimate.get("recovery_epoch") != epoch:
            estimate.update(recovery=0, recovery_since=None, recovery_last=None,
                            recovery_epoch=epoch)
        if recovery_step(c, estimate, utility_reading(valid.get(feed))
                         and not blocked, clock):
            del estimates[feed]
    redundant = rules.get("ups_policy", "any") == "all"
    utility = redundant and any(utility_reading(r) for r in valid.values())
    selected_estimates = [estimates[feed] for feed in (battery if redundant else assigned)
                          if feed in estimates]
    hard = [e["cutoff"] for e in selected_estimates if e.get("zero_only") is not True]
    zero = [e["cutoff"] for e in selected_estimates if e.get("zero_only") is True]
    candidates = hard or zero
    candidate = (max(candidates) if redundant else min(candidates)) if candidates and not utility else None
    if not eligible and utility:
        rec["cutoff"] = None
    elif candidate is not None:
        # An allocated stage is never renewed. A retained zero-only
        # observation can be replaced by the first actual positive bound,
        # but a previously established hard bound cannot be extended.
        retain_previous = (eligible and previous_positive) or (legacy and not redundant)
        rec["cutoff"] = min(previous, candidate) if previous is not None and retain_previous else candidate
    positive = candidate is not None and bool(hard)
    rec["positive_estimate"] = positive
    if eligible and positive:
        current = rec.get("positive_cutoff")
        rec["positive_cutoff"] = candidate if current is None else min(current, candidate)
    rec["feeds"] = sorted(feeds)
    restored = bool(feeds) and all(utility_reading(by_address.get(feed)) for feed in feeds)
    if rec.get("recovery_epoch") != epoch:
        rec.update(recovery=0, recovery_since=None, recovery_last=None, recovery_epoch=epoch)
    if recovery_step(c, rec, restored and not blocked, clock):
        return None
    return rec


def retain_battery_cutoffs(c, state, readings, clock, sample_started, blocked, replay_capture=None, clock_capture=None):
    """Keep per-feed estimates and a nonrenewable limit after eligibility.

    ALL-policy targets can use the last confirmed surviving battery path;
    an exhausted earlier feed cannot consume a different feed's runtime.
    Historical dependencies are still required for outage recovery.
    """
    boot = state.get("clock_boot_id")
    if not boot:
        return {}
    wall = runtime_wall()
    clock_snapshot = None
    old_boot = state.get("battery_cutoff_boot")
    if clock_capture is not None:
        try:
            clock_snapshot = clock_replay_input(c, state, boot, clock, wall)
        except Exception:
            pass
    checkpoint_battery_clock(c, state, boot, clock, wall)
    if clock_snapshot is not None:
        try:
            clock_capture.update(input=clock_snapshot,
                expected=clock_state_projection(state, boot, old_boot, state.get("coordinator_epoch")))
        except Exception:
            clock_capture.clear()
    records = state["battery_cutoffs"]
    if (sample_started is None or not 0 <= sample_started <= clock
            or clock - sample_started > max(25, c["poll"] * 3 + 10)):
        return {a: r["cutoff"] for a, r in records.items()
                if r.get("cutoff") is not None}
    by_address = dict(readings)
    result = {}
    active = {n["ip"] for n in c["nodes"]}
    for address in list(records):
        if address not in active:
            del records[address]
    for n in c["nodes"]:
        address = n["ip"]
        rules, selected = node_policy(c, n)
        assigned = selected or {u["ip"] for u in c["ups"]}
        feeds = set(coordinator_feeds(c, n))
        rec = records.get(address)
        if rec is not None:
            feeds.update(rec["feeds"])
        epoch = state.get("coordinator_epoch")
        snapshot = None
        if replay_capture is not None:
            try:
                snapshot = battery_replay_input(c, rules, rec, assigned, feeds, by_address,
                                                clock, sample_started, address in blocked, epoch)
            except Exception:
                pass
        rec = update_battery_record(c, rules, rec, assigned, feeds, by_address, clock,
                                    sample_started, address in blocked, epoch)
        if rec is None:
            records.pop(address, None)
        else:
            records[address] = rec
            if rec.get("cutoff") is not None:
                result[address] = rec["cutoff"]
        if snapshot is not None:
            try:
                replay_capture[address] = dict(input=snapshot, expected=battery_record_projection(rec, epoch))
            except Exception:
                pass
    return result


def allocate_stage_record(rec, clock, allocated, own_window, attempt):
    """Pure allocation step shared by historical replay and the monitor."""
    rec.setdefault("stage_cutoff", clock + allocated + own_window)
    if rec.get("positive_estimate") and rec.get("cutoff") is not None:
        rec.setdefault("positive_cutoff", rec["cutoff"])
    if attempt == 2 and own_window == POWEROFF_WINDOW:
        rec.setdefault("retry_stage_cutoff", clock + allocated + POWEROFF_WINDOW)
    return rec.get("retry_stage_cutoff", rec["stage_cutoff"]) if attempt == 2 else rec["stage_cutoff"]


def retain_stage_cutoffs(c, state, targets, clock, sample_started, attempts=None, replay_capture=None):
    """Allocate once per eligible target/outage, before nonblocking admission.

    Stage windows are cumulative within the initial eligible batch. A later
    independent target gets its own first eligibility time, not a deadline
    inherited from unrelated incidents. Recovery uses the same feed evidence
    and boot identity as retained battery estimates.
    """
    if sample_started is None or not state.get("clock_boot_id"):
        return {}
    if state.get("battery_cutoff_boot") != state["clock_boot_id"]:
        return {}
    records = state["battery_cutoffs"]
    attempts = attempts or {}
    allocated = 0
    for stage, members in stage_batches(c, targets):
        window = stage_window(c, members, cluster_mode, cluster_settings)
        for n in members:
            address = n["ip"]
            name = n.get("cluster", "")
            own_window = window if name and cluster_mode(c, name) == "coordinated" else POWEROFF_WINDOW
            rec = records.setdefault(address, dict(cutoff=None, feeds=coordinator_feeds(c, n), recovery=0))
            # The initial stage allocation never renews. The planner may
            # separately authorize exactly one native readiness retry, with
            # matching enrollment, definite non-send and fresh battery evidence.
            before = None
            if replay_capture is not None:
                try:
                    before = stage_record_projection(rec)
                except Exception:
                    replay_capture["invalid"] = True
            result = allocate_stage_record(rec, clock, allocated, own_window, attempts.get(address, 1))
            if before is not None:
                record_stage_trace(replay_capture, address, stage, window, allocated, own_window,
                                   attempts.get(address, 1), clock, before, rec, result)
        allocated += window
    return {n["ip"]: records[n["ip"]].get(
                "retry_stage_cutoff", records[n["ip"]]["stage_cutoff"])
            if attempts.get(n["ip"]) == 2 else records[n["ip"]]["stage_cutoff"]
            for n in targets}


def deadline_diagnostics(config, state, telemetry, clock, boot):
    """Bounded display-only projection of retained decision limits.

    Never used for admission, power authority or a promise of remaining battery
    runtime. Refuse a mixed telemetry/decision generation, boot or stale poll.
    """
    def finite(v):
        return type(v) in (int,float) and math.isfinite(v)
    if config.get("protection") is not True or not config.get("authorization"):
        return {"status":"disarmed","nodes":{}}
    prior=state.get("battery_cutoff_checkpoint",{})
    sampled=telemetry.get("sample_started")
    tick=prior.get("mono")
    if (telemetry.get("generation")!=config.get("generation") or telemetry.get("boot_id")!=boot
            or state.get("battery_cutoff_boot")!=boot or prior.get("boot")!=boot
            or prior.get("reliable") is not True or not all(finite(v) for v in (clock,sampled,tick))
            or not 0<=sampled<=tick<=clock or clock-sampled>max(25,config["poll"]*3+10)):
        return {"status":"unavailable","nodes":{}}
    records=state.get("battery_cutoffs",{})
    nodes={}
    def seconds(value):
        if value is None:
            return None
        if not finite(value):
            raise ValueError("Invalid retained cutoff.")
        return min(10080 * 60,max(0,math.floor(value-clock)))
    for node in config["nodes"]:
        address=node["ip"]
        scope=state.get("node_scopes",{}).get(address,{})
        if scope.get("authorization")!=config["authorization"]:
            continue
        rec=records.get(address)
        if not isinstance(rec,dict):
            continue
        policy,selected=node_policy(config,node)
        feeds=rec.get("feed_cutoffs",{})
        if not isinstance(feeds,dict):
            continue
        assigned=selected or {u["ip"] for u in config["ups"]}
        estimate=rec.get("cutoff")
        stage=rec.get("stage_cutoff")
        positive=rec.get("positive_cutoff")
        retry=rec.get("retry_stage_cutoff")
        nodes[address]=dict(policy=policy.get("ups_policy","any"), battery_seconds=seconds(estimate),
                            positive_seconds=seconds(positive),stage_seconds=seconds(stage),
                            retry_stage_seconds=seconds(retry),
                            feeds={a:seconds(feeds[a]["cutoff"]) for a in sorted(assigned) if a in feeds},
                            emergency_estimate=estimate is not None and estimate<=sampled and
                                positive is None and rec.get("positive_estimate") is False)
    return {"status":"retained_estimates","nodes":nodes}
# END MODULE deadlines.py


def coordinated_dispatch(c, name, nodes, readings=()):
    spec = cluster_settings(c, name)
    auth = c.get("authorization")
    def outcome(msg):
        return [(n["ip"], msg) for n in nodes]
    start = runtime_monotonic()
    reserve = spec.get("reserve", 60)
    limit = spec.get("deadline", 180)
    # Explicit readings without a batch timestamp retain the direct-call contract.
    sampled_at = c.get("_sample_started", c.get("_batch_started", start))
    initial = battery_cutoff(c, nodes, readings, sampled_at, reserve)
    end = start + limit
    retained = [c.get("_retained_battery_cutoffs", {}).get(n["ip"]) for n in nodes]
    for cutoff in (initial, *(value - reserve for value in retained if value is not None)):
        if cutoff is not None:
            end = min(end, cutoff - POWEROFF_WINDOW)
    stage_end = c.get("_stage_deadline")
    for n in nodes:
        retained_stage = c.get("_retained_stage_cutoffs", {}).get(n["ip"])
        if retained_stage is not None:
            stage_end = retained_stage if stage_end is None else min(stage_end, retained_stage)
    if stage_end is not None:
        end = min(end, stage_end - POWEROFF_WINDOW)
        if not time_for_request(stage_end, start, 2 * SSH_WINDOW):
            return outcome("NOT SENT — shutdown request deadline expired")
    journal = c.get("_journal")
    if journal:
        for n in nodes:
            journal.update(n["ip"], "cluster_preflight")
    identity = cluster_preflight(c, name, nodes, snapshot=True)
    if not identity:
        LOG.warning("Cluster %s coordinated shutdown preflight failed; no shutdown sent", name)
        return outcome("NOT SENT — coordinated preflight failed: receiver, membership, HA, quorum or controller placement")
    def refresh_deadline():
        nonlocal end
        cutoff = latest_battery_cutoff(c, nodes, reserve)
        if cutoff is not None:
            end = min(end, cutoff - POWEROFF_WINDOW)
    refresh_deadline()
    # Two bounded read-only SSH queries per enrolled member in parallel.
    recheck_window = 2 * SSH_WINDOW
    def revalidate():
        refresh_deadline()
        if not time_for_request(end, runtime_monotonic(), recheck_window):
            return False
        try:
            current = cluster_preflight(c, name, nodes, snapshot=True)
        except Exception:
            current = None
        refresh_deadline()
        if current != identity or not current or runtime_monotonic() > end:
            LOG.warning("Cluster %s late membership/quorum/HA revalidation failed", name)
            return False
        return True
    def request(n):
        if journal:
            journal.update(n["ip"], "guest_shutdown_requested")
        try:
            result = guarded_request(n, auth, "guest-stop-v1", deadline=end - FINAL_BARRIER_WINDOW)
            LOG.warning("Cluster %s guest shutdown %s: %s", name, n["ip"],
                        "accepted" if accepted_power(n, result, guest=True) else "unconfirmed; no retry")
        except Exception:
            LOG.warning("Cluster %s guest shutdown %s delivery unconfirmed; no retry", name, n["ip"])
    complete = True
    for late in (False, True):
        group = [n for n in nodes if n.get("late_guests", False) == late]
        if not group:
            continue
        refresh_deadline()
        if late and not revalidate():
            complete = False
            break
        if not time_for_request(end, runtime_monotonic(), SSH_WINDOW + FINAL_BARRIER_WINDOW + recheck_window):
            complete = False
            break
        parallel(group, request)
        while True:
            refresh_deadline()
            if not time_for_request(end, runtime_monotonic(), SSH_WINDOW + FINAL_BARRIER_WINDOW + recheck_window):
                complete = False
                break
            try:
                stopped = parallel(group, guests_stopped)
            except Exception:
                LOG.warning("Cluster %s guest verification unavailable; treating as incomplete", name)
                stopped = []
            refresh_deadline()
            if len(stopped) != len(group):
                stopped = [False] * len(group)
            if runtime_monotonic() > end - FINAL_BARRIER_WINDOW:
                complete = False
                break
            if journal:
                for n, done in zip(group, stopped):
                    journal.update(n["ip"], "guests_stopped" if done else "waiting_for_guests")
            if all(v is True for v in stopped):
                break
            refresh_deadline()
            if not time_for_request(end, runtime_monotonic(), SSH_WINDOW + FINAL_BARRIER_WINDOW + recheck_window):
                complete = False
                break
            runtime_sleep(min(2, max(0, end - runtime_monotonic() - SSH_WINDOW - FINAL_BARRIER_WINDOW - recheck_window)))
        if not complete:
            break
    if complete:
        refresh_deadline()
        if journal:
            for n in nodes:
                journal.update(n["ip"], "final_barrier_check")
        verified = []
        if time_for_request(end, runtime_monotonic(), FINAL_BARRIER_WINDOW + recheck_window):
            try:
                verified = parallel(nodes, guests_stopped)
            except Exception:
                LOG.warning("Cluster %s final barrier verification unavailable",name)
        # A new battery estimate may invalidate otherwise successful responses.
        refresh_deadline()
        complete = (len(verified)==len(nodes) and all(v is True for v in verified)
                    and runtime_monotonic() <= end and revalidate())
        if journal:
            for n in nodes:
                journal.update(n["ip"], "final_barrier_verified" if complete else "final_barrier_failed")
    if not complete and spec.get("fallback", "hold") != "native":
        LOG.warning("Cluster %s guest shutdown incomplete at deadline; host poweroff held", name)
        return outcome("HOST POWEROFF NOT SENT — guest shutdown incomplete or insufficient effective deadline for all verification phases; inspect before retry")
    if not complete:
        LOG.warning("Cluster %s deadline reached — explicitly authorized native fallback; guests may be forced by Proxmox", name)
    else:
        LOG.warning("Cluster %s all guests verified stopped; requesting parallel physical poweroff", name)
    power_end = final_dispatch_deadline(start, end, runtime_monotonic(), emergency=not complete)
    if stage_end is not None:
        power_end = min(power_end, stage_end)
    final_config = dict(c, nodes=nodes, _poweroff_deadline=power_end)
    if complete and auth is not None:
        # Final readiness can consume up to three SSH probes. A newer
        # group-wide battery estimate must still constrain the final send.
        # The earliest observed group cutoff is shared across all parallel
        # workers. An estimate rebound or missing sample cannot renew it.
        # Preserve the separate expressly authorized emergency fallback.
        from threading import Lock
        cutoff_lock = Lock()
        minimum = power_end
        def refresh_poweroff_deadline():
            nonlocal minimum
            with cutoff_lock:
                cutoff = latest_battery_cutoff(c, nodes, reserve)
                if cutoff is not None:
                    minimum = min(minimum, cutoff)
                return minimum
        final_config["_poweroff_refresh"] = refresh_poweroff_deadline
    results = live_dispatch(final_config)
    if not complete:
        results = [(a, "NATIVE DEADLINE FALLBACK — " + result) for a, result in results]
    return results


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


def dispatch_scopes(c, nodes, readings):
    # Initial runtime samples belong to the batch start, not each later stage.
    c = dict(c, _batch_started=c.get("_batch_started", runtime_monotonic()))
    results = []
    allocated = 0
    for stage, members in stage_batches(c, nodes):
        start = runtime_monotonic()
        window = stage_window(c, members, cluster_mode, cluster_settings)
        end = stage_cutoff(c["_batch_started"], allocated, start, window)
        allocated += window
        journal = c.get("_journal")
        if journal:
            for n in members:
                journal.update(n["ip"], "stage_" + str(stage) + "_starting")
        if not time_for_request(end, runtime_monotonic(), 2 * SSH_WINDOW):
            results.extend((n["ip"], "NOT SENT — shutdown request deadline expired") for n in members)
            continue
        results.extend(dispatch_stage(dict(c, _stage_deadline=end, _stage_started=start), members, readings))
    return results


def dispatch_stage(c, nodes, readings):
    groups = {}
    native, local = [], []
    for n in nodes:
        name = n.get("cluster", "")
        if name and cluster_mode(c, name) == "coordinated":
            groups.setdefault(name, []).append(n)
        elif n.get("local"):
            local.append(n)
        else:
            native.append(n)
    # Native members have their own bounded window even if a parallel
    # coordinated group is allocated longer. No new window after a wait.
    now = runtime_monotonic()
    native_end = min(c.get("_stage_deadline", now + POWEROFF_WINDOW),
                     c.get("_stage_started", now) + POWEROFF_WINDOW)
    native_config = dict(c, _poweroff_deadline=native_end,
                         _native_battery_limit=c.get("authorization") is not None,
                         _initial_readings=readings)
    if not groups:
        return live_dispatch(dict(native_config, nodes=nodes))
    jobs = [(name, members) for name, members in groups.items()]
    if native:
        jobs.append(("", native))
    def run_group(job):
        name, members = job
        return coordinated_dispatch(c, name, members, readings) if name else live_dispatch(dict(native_config, nodes=members))
    results = [result for batch in parallel(jobs, run_group) for result in batch]
    if local:
        results.extend(live_dispatch(dict(native_config, nodes=local)))
    return results


# BEGIN MODULE controller_maintenance.py
"""Persistent receiver maintenance fence and exclusive lease foundation.

The runtime checks the fence even after a process restart. The writer is a
candidate console integration primitive, not a deployed migration command.
All callers must hold management then controller shutdown locks in that order.
Never remove the fence automatically after a timeout or crash.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import tempfile


MAINTENANCE_NAME = ".receiver-maintenance.json"


def maintenance_blocked(directory, name=MAINTENANCE_NAME):
    # Presence alone blocks dispatch, including corrupt records and dangling
    # symlinks. A permission/I/O error is also a closed gate.
    try:
        (Path(directory) / name).lstat()
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def receiver_maintenance_active():
    return any(maintenance_blocked(CFG, name) for name in
               (MAINTENANCE_NAME, ".update-recovery.json", ".update-write-in-progress"))


class MaintenanceRefused(ValueError):
    pass


def maintenance_record(revision, enrollment, identity):
    if not all(isinstance(value, str) and re.fullmatch(pattern, value)
               for value, pattern in ((revision, r"[0-9a-f]{32}"),
                                      (enrollment, r"[0-9a-f]{32}"),
                                      (identity, r"[0-9a-f]{64}"))):
        raise MaintenanceRefused("Invalid reviewed maintenance identity.")
    return dict(schema=1, revision=revision, enrollment=enrollment, identity=identity)


def maintenance_sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class MaintenanceLease:
    """Existing lock inodes only. No live CLI; tests use private fixtures.

    The eventual root console adapter must establish the actual lock paths,
    owners, disarmed revision, idle journal/queue and host verification.
    A failed guard or interrupted operation never clears a persistent fence.
    """
    def __init__(self, directory, broker_lock, shutdown_lock, *, owner=0, shutdown_owner=None):
        self.directory = Path(directory)
        self.path = self.directory / MAINTENANCE_NAME
        self.owner = owner
        self.paths = [(Path(broker_lock), owner),
                      (Path(shutdown_lock), owner if shutdown_owner is None else shutdown_owner)]
        self.held = False
        st = self.directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022 or os.geteuid() != owner:
            raise MaintenanceRefused("Unsafe maintenance directory or caller.")

    @contextmanager
    def exclusive(self):
        if self.held:
            raise MaintenanceRefused("Nested maintenance lease.")
        streams = []
        try:
            for path, owner in self.paths:
                stream = os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")
                streams.append(stream)
                st = os.fstat(stream.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_nlink != 1 or st.st_mode & 0o022:
                    raise MaintenanceRefused("Unsafe maintenance lock.")
                try:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as exc:
                    raise MaintenanceRefused("Controller operation still active.") from exc
                if not os.path.samestat(st, path.lstat()):
                    raise MaintenanceRefused("Maintenance lock inode changed.")
            self.held = True
            yield self
        finally:
            self.held = False
            for stream in reversed(streams):
                stream.close()

    def _require(self):
        if not self.held:
            raise MaintenanceRefused("Exclusive controller lease required.")

    def read(self):
        self._require()
        with os.fdopen(os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != self.owner or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
                raise MaintenanceRefused("Unsafe maintenance record.")
            raw = stream.read(4097)
        if len(raw) > 4096:
            raise MaintenanceRefused("Oversized maintenance record.")
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise MaintenanceRefused("Duplicate maintenance record field.")
                result[key] = value
            return result
        record = json.loads(raw, object_pairs_hook=unique)
        if not isinstance(record, dict) or set(record) != {"schema", "revision", "enrollment", "identity"} or type(record["schema"]) is not int or record["schema"] != 1:
            raise MaintenanceRefused("Invalid maintenance record.")
        return maintenance_record(record["revision"], record["enrollment"], record["identity"])

    def begin(self, revision, enrollment, identity, guard):
        self._require()
        record = maintenance_record(revision, enrollment, identity)
        if maintenance_blocked(self.directory) or guard(record) is not True:
            raise MaintenanceRefused("Existing fence or controller not disarmed and idle.")
        fd, name = tempfile.mkstemp(prefix=".maintenance-", dir=self.directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(json.dumps(record, sort_keys=True).encode())
                stream.flush()
                os.fsync(stream.fileno())
            # Publish only if absent; never overwrite unresolved maintenance.
            os.link(name, self.path)
            os.unlink(name)
            maintenance_sync(self.directory)
        finally:
            if os.path.exists(name):
                os.unlink(name)
        return record

    def release(self, revision, enrollment, identity, guard):
        self._require()
        record = maintenance_record(revision, enrollment, identity)
        if self.read() != record or guard(record) is not True:
            raise MaintenanceRefused("Maintenance identity or explicit recovery verification failed.")
        self.path.unlink()
        maintenance_sync(self.directory)
# END MODULE controller_maintenance.py


# BEGIN MODULE incident_storage.py
"""Shared durable per-target dispatch reservation and outage recovery.

Every writer must own the existing controller and target leases. There is
no global state write shared between monitor and manual processes. A crash
between reservation and delivery is conservatively ambiguous; never replay
on the strength of a missing journal or acknowledgement.
"""
import math
import stat


COORDINATOR_STATES = frozenset(("dispatching", "accepted", "uncertain", "readiness_failed",
                                "not_sent", "expired", "preflight_failed", "guest_barrier_failed"))
COORDINATOR_DEFINITE = frozenset(("readiness_failed", "not_sent", "expired", "preflight_failed"))


def coordinator_path(address):
    return STATE / ("target-delivery-" + ip(address) + ".json")


def coordinator_read(address):
    path = coordinator_path(address)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
            fail("Unsafe shared incident record.")
        raw = stream.read(16385)
    if len(raw) > 16384:
        fail("Oversized shared incident record.")
    def unique(pairs):
        data = {}
        for k, v in pairs:
            if k in data:
                fail("Duplicate incident record field.")
            data[k] = v
        return data
    r = json.loads(raw, object_pairs_hook=unique)
    if (not isinstance(r, dict) or r.get("schema") != 1 or r.get("address") != address
            or not isinstance(r.get("operation_id"), str) or not re.fullmatch("[0-9a-f]{32}", r["operation_id"])
            or r.get("mode") not in ("automatic", "manual")
            or r.get("state") not in COORDINATOR_STATES
            or type(r.get("recovered")) is not bool
            or not isinstance(r.get("feeds"), list) or any(not isinstance(x, str) or ip(x) != x for x in r["feeds"])
            or not isinstance(r.get("recovery_seconds"), int) or not 0 <= r["recovery_seconds"] <= 3600
            or type(r.get("coordinated")) is not bool
            or not isinstance(r.get("boot_id"), str)
            or not isinstance(r.get("completed_at"), (int, float)) or not math.isfinite(r["completed_at"])
            or not isinstance(r.get("completed_mono"), (int, float)) or not math.isfinite(r["completed_mono"])):
        fail("Invalid shared incident record; inspect before dispatch.")
    return r


def coordinator_blocked(node):
    r = coordinator_read(node["ip"])
    if r is None:
        return False
    receipt=evidence_receipt(CFG,coordinator_path(node["ip"]).name,r)
    if receipt is not None and receipt["release"] and receipt.get("release_enrollment")==node.get("enrollment_id"):
        return False
    # Utility recovery of the former enrollment cannot authorize a replacement.
    if r.get("enrollment_id") != node.get("enrollment_id"):
        return True
    return not r["recovered"] and r["state"] not in COORDINATOR_DEFINITE


def coordinator_feeds(config, node):
    members = [node]
    name = node.get("cluster", "")
    if name and cluster_mode(config, name) == "coordinated":
        members = [n for n in config["nodes"] if n.get("cluster") == name]
    selected = set()
    all_feeds = {u["ip"] for u in config.get("ups", [])}
    for n in members:
        selected.update(n.get("ups_ips") or all_feeds)
    return sorted(selected)


def coordinator_boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def coordinator_busy_scopes(config, worker=None):
    """Snapshot affected leases without waiting or acquiring power authority.

    Include manual work even if no automatic worker exists. Coordinated
    memberships share recovery eligibility; a local host depends on the
    controller-wide exclusive lease. Never block unrelated remote scopes
    solely because another automatic future exists.
    """
    busy=set()
    if worker:
        for _, record, local in worker.pending:
            busy.update(record.get("delivery",{}))
            if local:
                return {n["ip"] for n in config["nodes"]}
    for n in config["nodes"]:
        if n["ip"] in busy:
            continue
        locks=acquire_targets([n])
        if locks is None:
            busy.add(n["ip"])
        else:
            release_targets(locks)
    groups={n.get("cluster") for n in config["nodes"] if n["ip"] in busy
            and n.get("cluster") and cluster_mode(config,n["cluster"])=="coordinated"}
    return busy | {n["ip"] for n in config["nodes"] if n.get("cluster") in groups}


def coordinator_archive_previous(node, record):
    """Preserve exact superseded evidence before replacing a target reservation.

    Target lease serializes this file. Never overwrite an existing different
    archive or evict unresolved evidence to make room. Resolved archival and
    capacity administration belong to the explicit reconciliation workflow.
    """
    if record is None:
        return
    filename="target-evidence-"+ip(node["ip"])+"-"+record["operation_id"]+".json"
    path=STATE/filename
    if os.path.lexists(path):
        st=path.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1
                or stat.S_IMODE(st.st_mode)!=0o600 or st.st_size>16384
                or json.loads(path.read_text())!=record):
            fail("Existing incident evidence archive differs; inspect before dispatch.")
    else:
        persist_json(STATE,record,filename)


def incident_storage_health(nodes):
    """Read-only capacity estimate, not a reservation or a delivery guarantee."""
    minimum_bytes = 4*1024*1024 + len(nodes)*256*1024
    minimum_inodes = 64 + len(nodes)*8
    try:
        v = os.statvfs(STATE)
        free = v.f_bavail*v.f_frsize
        inodes = None if v.f_files == 0 else v.f_favail
        if free < 0 or (inodes is not None and inodes < 0):
            raise ValueError("Invalid filesystem capacity.")
    except (OSError, ValueError):
        return dict(status="unknown", free_bytes=None, free_inodes=None,
                    required_bytes=minimum_bytes, required_inodes=minimum_inodes)
    critical = free < minimum_bytes or (inodes is not None and inodes < minimum_inodes)
    low = free < HISTORY_MIN_FREE_BYTES or (inodes is not None and inodes < HISTORY_MIN_FREE_INODES)
    return dict(status="critical" if critical else "low" if low else "ready",
                free_bytes=free, free_inodes=inodes, required_bytes=minimum_bytes,
                required_inodes=minimum_inodes)


def incident_disk_usage():
    """Advisory filesystem utilization, separate from dispatch admission.

    Use occupied blocks plus blocks available to the unprivileged monitor;
    root-only reserved blocks are not usable headroom. Match df's convention.
    """
    unknown = dict(status="unknown", used_percent=None, used_bytes=None, usable_bytes=None)
    try:
        v = os.statvfs(STATE)
        fields = (v.f_blocks, v.f_bfree, v.f_bavail, v.f_frsize)
        if (any(type(n) is not int for n in fields)
                or not 0 <= v.f_bavail <= v.f_bfree <= v.f_blocks
                or v.f_frsize <= 0):
            return unknown
        used = v.f_blocks - v.f_bfree
        usable = used + v.f_bavail
        if usable <= 0:
            return unknown
        # Exact threshold classification; rounded-down whole percent display.
        percent = used * 100 // usable
        level = "critical" if percent >= 95 else "high" if percent >= 85 else "warning" if percent >= 75 else "normal"
        return dict(status=level, used_percent=percent, used_bytes=used*v.f_frsize,
                    usable_bytes=usable*v.f_frsize)
    except (OSError, ValueError, TypeError, AttributeError):
        return unknown


# Disposable allocation, never an evidence file. Linux fallocate is required;
# sparse or partially allocated files do not count as a ready reserve.
INCIDENT_RESERVE_BYTES = 256 * 1024 * 1024
INCIDENT_RELEASE_MARGIN = 16 * 1024 * 1024
INCIDENT_RESERVE_NAME = ".emergency-capacity.reserve"
INCIDENT_RESERVE_LOCK = ".emergency-capacity.lock"


def incident_reserve_safe(st):
    return (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
            and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600)


def incident_reserve_status():
    """Read-only diagnostic; blocks on the guest filesystem, not a host guarantee."""
    try:
        st = (STATE / INCIDENT_RESERVE_NAME).lstat()
        if not incident_reserve_safe(st):
            return dict(status="unsafe", allocated_bytes=0, target_bytes=INCIDENT_RESERVE_BYTES)
        allocated = min(st.st_size, st.st_blocks * 512)
        ready = st.st_size == INCIDENT_RESERVE_BYTES and allocated >= INCIDENT_RESERVE_BYTES
        return dict(status="ready" if ready else "partial", allocated_bytes=allocated,
                    target_bytes=INCIDENT_RESERVE_BYTES)
    except FileNotFoundError:
        return dict(status="missing", allocated_bytes=0, target_bytes=INCIDENT_RESERVE_BYTES)
    except OSError:
        return dict(status="unknown", allocated_bytes=0, target_bytes=INCIDENT_RESERVE_BYTES)


def incident_reserve_lock(create=False):
    import fcntl
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    if create:
        flags |= os.O_CREAT
    fd = os.open(STATE / INCIDENT_RESERVE_LOCK, flags, 0o600)
    try:
        if not incident_reserve_safe(os.fstat(fd)):
            raise OSError("Unsafe emergency reserve lock.")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return os.fdopen(fd, "r+b")
    except BaseException:
        os.close(fd)
        raise


def provision_incident_reserve(nodes):
    """Optional maintenance: allocate only with abundant space; no dispatch."""
    path = STATE / INCIDENT_RESERVE_NAME
    try:
        with incident_reserve_lock(create=True):
            health = incident_storage_health(nodes)
            status = incident_reserve_status()
            if status["status"] == "ready":
                return True
            if (status["status"] not in ("missing", "partial")
                    or health["status"] != "ready"
                    or health["free_bytes"] < HISTORY_MIN_FREE_BYTES + INCIDENT_RESERVE_BYTES
                    or (health["free_inodes"] is not None
                        and health["free_inodes"] < HISTORY_MIN_FREE_INODES + 2)):
                return False
            if status["status"] == "partial":
                path.unlink()
                pending_sync(STATE)
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            try:
                try:
                    os.posix_fallocate(fd, 0, INCIDENT_RESERVE_BYTES)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                if incident_reserve_status()["status"] != "ready":
                    raise OSError("Emergency reserve not fully allocated.")
                pending_sync(STATE)
                return True
            except (OSError, AttributeError):
                # A failed allocation is disposable, not a journal. The lock
                # prevents concurrent legitimate reserve maintenance/release.
                if incident_reserve_status()["status"] in ("partial", "ready"):
                    path.unlink()
                    pending_sync(STATE)
                return False
    except (OSError, ValueError):
        return False


def release_incident_reserve(nodes):
    """Release only disposable capacity on byte pressure; never grant authority."""
    health = incident_storage_health(nodes)
    if (health["free_bytes"] is None
            or health["free_bytes"] >= health["required_bytes"] + INCIDENT_RELEASE_MARGIN):
        return False
    try:
        with incident_reserve_lock():
            # Recheck under the cross-process nonblocking lock.
            health = incident_storage_health(nodes)
            if (health["free_bytes"] is None
                    or health["free_bytes"] >= health["required_bytes"] + INCIDENT_RELEASE_MARGIN
                    or incident_reserve_status()["status"] not in ("ready", "partial")):
                return False
            (STATE / INCIDENT_RESERVE_NAME).unlink()
            pending_sync(STATE)
        LOG.warning("Emergency incident capacity released; restore storage headroom before replenishment.")
        return True
    except (OSError, ValueError):
        return False


def incident_capacity_available(nodes):
    """Conservative pre-intent headroom check; never delete evidence or bypass."""
    return incident_storage_health(nodes)["status"] in ("ready", "low")


def coordinator_reserve(config, nodes, operation_id, mode):
    release_incident_reserve(nodes)
    if not incident_capacity_available(nodes):
        fail("Insufficient incident storage headroom; no shutdown sent. Preserve evidence and free space.")
    # Check all members under their target leases before publishing any intent.
    coordinator_import_leased(config, nodes)
    if any(coordinator_blocked(n) for n in nodes):
        fail("Shutdown held by shared incident evidence; verify the previous operation and utility recovery.")
    # Archive every old reservation before publishing a single new one.
    for n in nodes:
        coordinator_archive_previous(n, coordinator_read(n["ip"]))
    boot = coordinator_boot()
    for n in nodes:
        name = n.get("cluster", "")
        r = dict(schema=1, address=n["ip"], enrollment_id=n.get("enrollment_id"),
                 operation_id=operation_id, outage_id=operation_id, mode=mode, state="dispatching",
                 feeds=coordinator_feeds(config,n), recovery_seconds=config.get("recovery_seconds",0),
                 coordinated=bool(name and cluster_mode(config,name)=="coordinated"),
                 recovered=False, recovery=0, boot_id=boot, completed_at=runtime_wall(),
                 completed_mono=runtime_monotonic())
        persist_json(STATE,r,coordinator_path(n["ip"]).name)


def coordinator_finish(nodes, operation_id, results):
    # Publish actual results while still holding target leases. A failed
    # update leaves the pre-send reservation intact, rather than reopening it.
    answers = {}
    if isinstance(results,(list,tuple)):
        for item in results:
            if isinstance(item,(list,tuple)) and len(item)==2 and isinstance(item[0],str):
                answers.setdefault(item[0],[]).append(item[1])
    for n in nodes:
        r = coordinator_read(n["ip"])
        if r is None or r["operation_id"] != operation_id:
            fail("Shared incident reservation changed.")
        values=answers.get(n["ip"],[])
        result=values[0] if len(values)==1 else None
        state=delivery_status(result)
        # A coordinated guest request may already have changed guest state
        # even when the final poweroff was not sent. Don't reclassify it as
        # a safe retry merely because the final transport expired.
        if r["coordinated"] and state in COORDINATOR_DEFINITE and state!="preflight_failed":
            state="uncertain"
        r.update(state=state, completed_at=runtime_wall(), completed_mono=runtime_monotonic(),
                 recovery=0, recovery_since=None, recovery_last=None)
        persist_json(STATE,r,coordinator_path(n["ip"]).name)
# END MODULE incident_storage.py


# BEGIN MODULE incident_recovery.py
def coordinator_recover(config, readings, clock, epoch, sample_started=None, blocked=()):
    """Only post-operation, continuously valid utility samples can release a latch.

    This releases same-outage suppression, not unresolved evidence. Enrollment
    and both old/current feed dependencies must still match or recover.
    """
    # Both armed and disarmed monitor paths use this recovery authority.
    # A delayed collection must break continuity, not establish utility
    # recovery merely because its final response was successful.
    fresh = (sample_started is None or
             (type(sample_started) in (int, float) and math.isfinite(sample_started)
              and 0 <= clock - sample_started <= max(25, config.get("poll", 5) * 3 + 10)))
    by_address = dict(readings) if fresh else {}
    boot=coordinator_boot()
    for n in config.get("nodes",[]):
        r=coordinator_read(n["ip"])
        if r is None or r["recovered"] or r["state"] in COORDINATOR_DEFINITE:
            continue
        locks=acquire_targets([n])
        if locks is None:
            continue
        try:
            r=coordinator_read(n["ip"])
            if r is None or r["recovered"] or r["state"] in COORDINATOR_DEFINITE:
                continue
            receipt=evidence_receipt(CFG,coordinator_path(n["ip"]).name,r)
            if receipt is not None and receipt["release"] and receipt.get("release_enrollment")==n.get("enrollment_id"):
                continue
            if r.get("enrollment_id")!=n.get("enrollment_id"):
                continue
            if r["state"]=="dispatching" and not operation_active({"id":r["operation_id"]}):
                r.update(state="uncertain",boot_id=boot,completed_at=runtime_wall(),completed_mono=runtime_monotonic(),
                         recovery=0,recovery_since=None,recovery_last=None)
                persist_json(STATE,r,coordinator_path(n["ip"]).name)
                # A sample that began before orphan classification is not recovery evidence.
                if sample_started is not None:
                    continue
            if fresh and sample_started is not None and r["boot_id"]==boot and sample_started <= r["completed_mono"]:
                continue
            # A crash after intent is ambiguous, but verified fresh utility
            # establishes a new outage boundary; its evidence remains on disk.
            feeds=set(r["feeds"])|set(coordinator_feeds(config,n))
            restored=n["ip"] not in blocked and bool(feeds) and all(utility_reading(by_address.get(a)) for a in feeds)
            if r.get("recovery_epoch")!=epoch or r.get("recovery_boot")!=boot or r.get("recovery_revision")!=config.get("revision"):
                r.update(recovery=0,recovery_since=None,recovery_last=None,
                         recovery_epoch=epoch,recovery_boot=boot,recovery_revision=config.get("revision"))
            if r.get("recovery_last")==clock:
                continue
            policy=dict(config,recovery_seconds=max(r["recovery_seconds"],config.get("recovery_seconds",0)))
            if recovery_step(policy,r,restored,clock):
                r.update(recovered=True,recovered_at=runtime_wall())
            persist_json(STATE,r,coordinator_path(n["ip"]).name)
        finally:
            release_targets(locks)
# END MODULE incident_recovery.py


# BEGIN MODULE incident_admission.py
def coordinator_available(config, targets):
    # An affected coordinated group remains indivisible. Do not send its
    # other members merely because only one member has a manual receipt.
    held={n["ip"] for n in targets if coordinator_blocked(n)}
    groups={n.get("cluster") for n in targets if n["ip"] in held
            and n.get("cluster") and cluster_mode(config,n["cluster"])=="coordinated"}
    return [n for n in targets if n["ip"] not in held and n.get("cluster") not in groups]


def automatic_units(config, members):
    """Independent remote nodes, complete coordinated groups, exclusive local.

    The stage planner remains authoritative for ordering. Never quietly shrink
    a coordinated group when inventory or shared evidence changes.
    """
    groups = {}
    units = []
    for node in members:
        name = node.get("cluster", "")
        if name and cluster_mode(config, name) == "coordinated":
            if name not in groups:
                groups[name] = []
                units.append(groups[name])
            groups[name].append(node)
        else:
            units.append([node])
    for name, group in groups.items():
        expected = {n["ip"] for n in config["nodes"] if n.get("cluster") == name}
        if {n["ip"] for n in group} != expected:
            fail("Incomplete coordinated shutdown scheduling unit.")
        if any(n.get("local") for n in group):
            fail("Coordinated shutdown cannot include the controller host.")
    return units


def acquire_automatic_batch(config, targets, busy, worker=None, replay_capture=None):
    """Lease every independent unit separately; preserve ordered stages.

    A busy peer cannot poison a same-stage independent unit. A deferred
    earlier stage prevents admission of later stages until another poll.
    The controller host is considered only in a separate exclusive batch
    after remote targets are no longer eligible and remote work has ended.
    Return only nodes actually admitted, with their live lease handles.
    """
    locks = []
    admitted = []
    busy_stages = {effective_stage(config, n) for n in config["nodes"]
                   if n["ip"] in busy}
    remote_planned = any(not n.get("local") for n in targets)
    admission_trace_start(replay_capture, config, targets, busy_stages, remote_planned)
    try:
        for stage, members in stage_batches(config, targets):
            if any(s < stage for s in busy_stages):
                admission_trace_event(replay_capture, stage, [], "earlier-busy")
                break
            if stage == 9 and (remote_planned or admitted):
                admission_trace_event(replay_capture, stage, [], "controller-last")
                break
            deferred = False
            for unit in automatic_units(config, members):
                if (any(n["ip"] in busy for n in unit)
                        or (worker is not None and not worker.can_start(unit))):
                    admission_trace_event(replay_capture, stage, unit, "busy-or-worker")
                    deferred = True
                    continue
                acquired = acquire_targets(unit)
                if acquired is None:
                    admission_trace_event(replay_capture, stage, unit, "lease-unavailable")
                    deferred = True
                    continue
                try:
                    coordinator_import_leased(config, unit)
                    if any(coordinator_blocked(n) for n in unit):
                        admission_trace_event(replay_capture, stage, unit, "coordinator-held")
                        deferred = True
                        continue
                    locks.extend(acquired)
                    acquired = None
                    admitted.extend(unit)
                    admission_trace_event(replay_capture, stage, unit, "admitted")
                finally:
                    if acquired is not None:
                        release_targets(acquired)
            if deferred:
                # Admit other same-stage units first, but do not overtake a
                # contended earlier stage. No intent written for deferred units.
                break
        selected = {n["ip"] for n in admitted}
        result = [n for n in targets if n["ip"] in selected]
        admission_trace_finish(replay_capture, result)
        return result, locks
    except BaseException:
        release_targets(locks)
        raise
# END MODULE incident_admission.py


# BEGIN MODULE incident_evidence.py
def evidence_name(name):
    return isinstance(name,str) and bool(re.fullmatch(
        r"(?:manual-operation(?:-[0-9a-f]{32})?|automatic-operation-[0-9a-f]{32}|"
        r"incident-evidence-[0-9a-f]{32}|target-delivery-[0-9.]+|"
        r"target-evidence-[0-9.]+-[0-9a-f]{32})\.json",name))


def evidence_digest(name, record):
    if not evidence_name(name):
        fail("Invalid evidence filename.")
    return hashlib.sha256(json.dumps(dict(name=name,record=record),sort_keys=True,
                                    separators=(",",":"),allow_nan=False).encode()).hexdigest()


def evidence_receipt(directory, name, record):
    """Root-owned exact-content receipt; never rewrite historical outcomes."""
    identity=evidence_digest(name,record)
    path=Path(directory)/("incident-resolution-"+identity+".json")
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd,"rb") as stream:
        st=os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1
                or stat.S_IMODE(st.st_mode)!=0o640):
            fail("Unsafe incident resolution receipt.")
        raw=stream.read(16385)
    if len(raw)>16384:
        fail("Oversized incident resolution receipt.")
    receipt=json.loads(raw)
    if (not isinstance(receipt,dict) or receipt.get("schema")!=1
            or receipt.get("digest")!=identity or receipt.get("file")!=name
            or receipt.get("disposition")!="independently_reviewed_no_pending_remote_jobs"
            or type(receipt.get("release")) is not bool
            or not isinstance(receipt.get("operator"),str) or not receipt["operator"]
            or not isinstance(receipt.get("reason"),str) or not receipt["reason"]):
        fail("Invalid incident resolution receipt.")
    return receipt


class LegacyEvidenceGeneration:
    """Process-local Linux filesystem generation for negative manual scans.

    No persisted negative result survives restart, restore or watch loss.
    The existing target leases exclude legitimate same-target manual writes;
    all current writers reserve durable target evidence before journal writes.
    Positive and automatic-latch evidence is never cached here.
    """
    def __init__(self):
        self.fd = None
        self.identity = None
        self.clean = set()

    def close(self):
        self.clean.clear()
        self.identity = None
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def ensure(self, directory):
        import ctypes
        st = directory.stat()
        identity = (str(directory), st.st_dev, st.st_ino)
        if self.fd is not None and self.identity == identity:
            return True
        self.close()
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
            if fd < 0:
                return False
            self.fd = fd
            # modify, attrib, close_write, move/create/delete and self events.
            mask = 0x2 | 0x4 | 0x8 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800
            if libc.inotify_add_watch(fd, os.fsencode(directory), mask) < 0:
                self.close()
                return False
            self.identity = identity
            return True
        except (OSError, AttributeError):
            self.close()
            return False

    def changed(self):
        """Invalidate on relevant changes, overflow, malformed events or loss."""
        import struct
        if self.fd is None:
            return True
        event = struct.Struct("iIII")
        dirty = False
        # Bound event processing; a continuously busy queue is not authority.
        for _ in range(32):
            try:
                data = os.read(self.fd, 65536)
            except BlockingIOError:
                if dirty:
                    self.clean.clear()
                return dirty
            except OSError:
                self.close()
                return True
            pos = 0
            while pos < len(data):
                if len(data) - pos < event.size:
                    self.close()
                    return True
                _, mask, _, size = event.unpack_from(data, pos)
                pos += event.size
                if size > len(data) - pos:
                    self.close()
                    return True
                name = data[pos:pos+size].split(bytes(1), 1)[0]
                pos += size
                if mask & (0x400 | 0x800 | 0x2000 | 0x4000 | 0x8000):
                    self.close()
                    return True
                if name == b"manual-operation.json" or (name.startswith(b"manual-operation-") and name.endswith(b".json")):
                    dirty = True
        self.close()
        return True


_LEGACY_EVIDENCE_GENERATION = LegacyEvidenceGeneration()


def legacy_manual_candidates(addresses):
    """Reuse only a verified negative scan while its generation is unchanged."""
    addresses = set(addresses)
    generation = _LEGACY_EVIDENCE_GENERATION
    watched = generation.ensure(STATE)
    if watched:
        generation.changed()
    missing = addresses - generation.clean
    if not missing:
        return {address: [] for address in addresses}
    result = scan_legacy_manual_candidates(missing)
    if watched and generation.fd is not None and generation.changed():
        # A relevant writer changed history during the scan. Repeat without
        # trusting any negative result from the old generation.
        result = scan_legacy_manual_candidates(addresses)
        if generation.fd is not None and generation.changed():
            fail("Legacy manual evidence changed during reconciliation; retry after it is stable.")
    # Definite non-deliveries cannot seed a legacy latch. Treat a scan
    # containing only those outcomes as negative, without discarding any
    # accepted, uncertain, unknown or otherwise non-definite evidence.
    # Reuse is still guarded by the same filesystem generation and leases.
    result = {address: [item for item in entries
                        if item[2].get("state") not in COORDINATOR_DEFINITE]
              for address, entries in result.items()}
    if generation.fd is not None:
        if len(generation.clean) + len(result) > 64:
            generation.clean.clear()
        generation.clean.update(a for a, entries in result.items() if not entries)
    return {address: result.get(address, []) for address in addresses}


def scan_legacy_manual_candidates(addresses):
    """Fresh authoritative scan under target leases; keep conflicting evidence."""
    result = {address: [] for address in addresses}
    seen = {address: set() for address in addresses}
    latest = STATE / "manual-operation.json"
    for path in [latest, *sorted(STATE.glob("manual-operation-*.json"))]:
        if not os.path.lexists(path):
            continue
        record = operation_read(path)
        entries = record.get("nodes", {})
        for address in addresses.intersection(entries):
            entry = entries.get(address)
            if not isinstance(entry, dict):
                continue
            identity = record.get("id")
            operation_owner_path(identity)
            signature = (identity, entry.get("state"), entry.get("enrollment_id"))
            if signature not in seen[address]:
                result[address].append((identity, "manual", entry))
                seen[address].add(signature)
    return result


def legacy_target_evidence(config,node,manual_candidates=None):
    """Seed missing target state from legacy latches and latest manual journal.

    Never infer a safe non-send from missing or ambiguous legacy records.
    Old historical automatic receipts already past their recovery boundary are
    not automatically re-latched. An active reference without evidence is
    treated as uncertain, not silently discarded.
    """
    address=node["ip"]
    state=read_state()
    scopes=state.get("node_scopes",{})
    scope=scopes.get(address)
    ref=scope.get("sent") if isinstance(scope,dict) else state.get("sent")
    if not isinstance(scope,dict) and isinstance(ref,dict) and isinstance(ref.get("delivery"),dict) and address not in ref["delivery"]:
        ref=None
    candidates=[]
    if ref is not None:
        identity=ref.get("incident_id") if isinstance(ref,dict) else None
        if isinstance(identity,str) and re.fullmatch("[0-9a-f]{32}",identity):
            known=[r for r in [state.get("sent"),*state.get("incidents",[])]
                   if isinstance(r,dict) and r.get("incident_id")==identity]
            archived=STATE/("incident-evidence-"+identity+".json")
            if os.path.lexists(archived):
                known.append(operation_read(archived))
            for record in known:
                entry=record.get("delivery",{}).get(address)
                if isinstance(entry,dict):
                    candidates.append((identity,"automatic",entry))
            if not candidates:
                candidates.append((identity,"automatic",{}))
        else:
            # Deterministic synthetic identity preserves repeatable import.
            identity=hashlib.sha256(json.dumps([address,ref],sort_keys=True).encode()).hexdigest()[:32]
            candidates.append((identity,"automatic",{}))
    # A pre-coordinator manual history can contain more than the latest
    # operation. A missing current reservation is not proof it recovered.
    # Only import records for the exact target; keep conflicting evidence held.
    if manual_candidates is None:
        manual_candidates = legacy_manual_candidates({address})
    candidates.extend(manual_candidates.get(address, ()))
    # Prefer ambiguity over certainty when the sources disagree. Definite
    # non-send is left to existing authorization and bounded retry rules.
    held=[(identity,mode,entry) for identity,mode,entry in candidates
          if entry.get("state") not in COORDINATOR_DEFINITE]
    if not held:
        return None
    identity,mode,entry=held[-1]
    status="accepted" if all(e.get("state")=="accepted" for _,_,e in held) else "uncertain"
    enrollment=entry.get("enrollment_id")
    # Missing legacy identity cannot authorize recovery of a replaced host.
    if any(e.get("enrollment_id")!=enrollment for _,_,e in held):
        enrollment=None
    name=node.get("cluster","")
    return dict(schema=1,address=address,enrollment_id=enrollment,
                operation_id=identity,outage_id=identity,mode=mode,state=status,
                feeds=coordinator_feeds(config,node),recovery_seconds=config.get("recovery_seconds",0),
                coordinated=bool(name and cluster_mode(config,name)=="coordinated"),
                recovered=False,recovery=0,boot_id=coordinator_boot(),completed_at=runtime_wall(),
                completed_mono=runtime_monotonic(),legacy_import=True,
                legacy_sources=sorted({i for i,_,_ in held}))


def coordinator_import_legacy(config,node,manual_candidates=None):
    # Caller holds target lease. Never replace an existing coordinator record.
    if coordinator_read(node["ip"]) is not None:
        return
    record=legacy_target_evidence(config,node,manual_candidates)
    if record is not None:
        persist_json(STATE,record,coordinator_path(node["ip"]).name)


def coordinator_import_leased(config, nodes):
    missing = [n for n in nodes if coordinator_read(n["ip"]) is None]
    if not missing:
        return
    candidates = legacy_manual_candidates({n["ip"] for n in missing})
    for node in missing:
        coordinator_import_legacy(config, node, candidates)


def coordinator_import_missing(config):
    missing = [n for n in config.get("nodes", []) if coordinator_read(n["ip"]) is None]
    # Remote nodes share the controller lease; the local controller host
    # needs its existing exclusive lease. Never wait behind a busy target.
    for local in (False, True):
        members = [n for n in missing if bool(n.get("local")) == local]
        if not members:
            continue
        locks = acquire_targets(members)
        if locks is not None:
            try:
                coordinator_import_leased(config, members)
            finally:
                release_targets(locks)
            continue
        # Preserve independent progress if one member is contended.
        for node in members:
            locks = acquire_targets([node])
            if locks is None:
                continue
            try:
                coordinator_import_legacy(config, node)
            finally:
                release_targets(locks)
# END MODULE incident_evidence.py


# BEGIN MODULE incident_coordinator.py
def operation_dispatch(fn, nodes):
    locks = acquire_targets(nodes)
    if locks is None:
        fail("An overlapping shutdown operation is in progress; verify independently.")
    try:
        return fn()
    finally:
        release_targets(locks)


class AutomaticDispatchWorker:
    # Only the monitor thread mutates incident.json; workers return outcomes.
    def __init__(self):
        self.executor = cf.ThreadPoolExecutor(max_workers=32)
        self.pending = []

    def can_start(self, nodes):
        local = any(n.get("local") for n in nodes)
        return not (self.pending and (local or any(p[2] for p in self.pending)))

    def start(self, record, fn, locks, nodes):
        def run_job():
            try:
                return fn()
            finally:
                release_targets(locks)
        future = self.executor.submit(run_job)
        self.pending.append((future, record, any(n.get("local") for n in nodes)))

    def collect(self, state):
        active = []
        completed = []
        changed = False
        for future, record, local in self.pending:
            if not future.done():
                active.append((future, record, local))
                continue
            try:
                record_delivery_results(record, future.result())
                completed.append(record["incident_id"])
            except Exception:
                record_delivery_results(record, "DELIVERY UNCONFIRMED — worker interrupted; no automatic retry")
                LOG.warning("Shutdown worker interrupted; verify independently")
            persist_incident_evidence(record)
            changed = True
        self.pending = active
        if changed:
            save_state(state)
        for identity in completed:
            pending_finish("automatic", identity)


def automatic_journal_name(incident_id):
    if not isinstance(incident_id, str) or not re.fullmatch(r"[0-9a-f]{32}", incident_id):
        fail("Invalid incident identifier.")
    return "automatic-operation-" + incident_id + ".json"


def persist_incident_evidence(record):
    identity=record.get("incident_id")
    if not isinstance(identity,str) or not re.fullmatch("[0-9a-f]{32}",identity):
        fail("Invalid operation evidence identity.")
    save_state(record,"incident-evidence-"+identity+".json")


def prune_automatic_journals(state, worker):
    # Recent history is presentation only. Preserve full operation journals,
    # including old active references and unknown/unfinished records.
    # Also archive pre-coordinator recent evidence before it can roll out.
    for record in state.get("incidents",[]):
        if isinstance(record,dict) and isinstance(record.get("incident_id"),str):
            persist_incident_evidence(record)


def launch_automatic(state, record, targets, mark, dispatch, worker=None, *, config, busy=()):
    release_incident_reserve(targets)
    if not incident_capacity_available(targets):
        LOG.error("Incident storage headroom exhausted; automatic shutdown deferred before intent. Administrative action required.")
        return
    planned = len(targets)
    admission_capture = {} if isinstance(record.get("observation"), dict) else None
    targets, locks = acquire_automatic_batch(config, targets, busy, worker, replay_capture=admission_capture)
    if len(targets) != planned:
        LOG.warning("Automatic shutdown: %s admitted, %s deferred by lease or stage",
                    len(targets), planned-len(targets))
    if not targets:
        release_targets(locks)
        save_state(state)
        return
    try:
        import secrets
        record["attempts"] = {n["ip"]:record.get("attempts",{}).get(n["ip"],1) for n in targets}
        record["incident_id"] = secrets.token_hex(16)
        try:
            attach_admission_replay(record.get("observation"), admission_capture)
        except Exception:
            LOG.warning("Admission replay evidence unavailable")
        locks.append(operation_owner_acquire(record["incident_id"]))
        pending_begin("automatic", record["incident_id"])
        record["owner_instance"] = state.get("coordinator_epoch") or secrets.token_hex(16)
        coordinator_reserve(config, targets, record["incident_id"], "automatic")
        record["delivery"] = {n["ip"]: dict(state="dispatching", enrollment_id=n.get("enrollment_id"),
                              result=None, attempt=record.get("attempts", {}).get(n["ip"], 1)) for n in targets}
        mark(targets)
        state["sent"] = record
        # Archive prior recent records before truncating the display history.
        prune_automatic_journals(state, worker)
        state["incidents"] = (state.get("incidents", []) + [record])[-20:]
        persist_incident_evidence(record)
        save_state(state)  # Durable intent before submitting a single operation.
        LOG.warning("Automatic graceful shutdown: %s", record["reasons"])
        def execute():
            journal = OperationJournal(targets, "automatic",
                lambda data: publish_operation(data, automatic_journal_name(record["incident_id"])),
                operation_id=record["incident_id"], owner_instance=record["owner_instance"])
            try:
                results = dispatch(journal, targets)
                journal.finish(results, delivery_status)
                coordinator_finish(targets, record["incident_id"], results)
                return results
            except BaseException:
                journal.interrupted()
                raise
        if worker is not None:
            worker.start(record, execute, locks, targets)
            locks = None
        else:
            record_delivery_results(record, execute())
            persist_incident_evidence(record)
            save_state(state)
            pending_finish("automatic", record["incident_id"])
    finally:
        if locks is not None:
            release_targets(locks)


def publish_operation(data, filename):
    save_state(data, filename)
    # Notification failure must never alter persisted delivery state.
    try:
        emit_notifications(delivery_events(data, data["updated"]))
    except Exception:
        LOG.warning("Local notification event unavailable")


def run_manual_operation(config, nodes, kind, execute):
    # A single fixed manual journal is protected by the existing target leases
    # and a separate exclusive manual lock; never overwrite an active journal.
    import fcntl
    release_incident_reserve(nodes)
    if not incident_capacity_available(nodes):
        fail("Insufficient incident storage headroom; no shutdown sent. Preserve evidence and free space.")
    with open(STATE / "manual-operation.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        reconcile_manual_history()
        def run():
            import secrets
            operation_id=secrets.token_hex(16)
            with operation_owner_acquire(operation_id):
                pending_begin("manual", operation_id)
                coordinator_reserve(config, nodes, operation_id, "manual")
                def publish(data):
                    # Keep authoritative evidence separate from the latest UI view.
                    save_state(data, "manual-operation-"+operation_id+".json")
                    publish_operation(data, "manual-operation.json")
                journal = OperationJournal(nodes, kind, publish, operation_id=operation_id,
                                           owner_instance=secrets.token_hex(16))
                try:
                    results = execute(dict(config, _journal=journal), journal)
                    journal.finish(results, delivery_status)
                    coordinator_finish(nodes, operation_id, results)
                    pending_finish("manual", operation_id)
                    return results
                except BaseException:
                    journal.interrupted()
                    raise
        return operation_dispatch(run, nodes)


def incident_observation(c, readings, targets, clock, sample_started, retained, retained_stages):
    """Bounded, credential-free decision-time observation; never authority."""
    def finite(v):
        return type(v) in (int, float) and math.isfinite(v)

    def relative(v):
        return round(v - clock, 3) if finite(v) and finite(clock) else None

    feeds = {}
    for address, reading in readings:
        try:
            r = validate_reading(reading)
            feeds[address] = {key: r[key] for key in ("source", "battery_status", "seconds", "charge", "runtime")}
        except (RuntimeError, TypeError, KeyError):
            feeds[address] = None
    policies = {}
    for node in targets:
        address = node["ip"]
        policy, selected = node_policy(c, node)
        policies[address] = dict(
            mode=node.get("policy_mode", "global"), dependency=policy["ups_policy"],
            feeds=sorted(selected or feeds.keys()), cluster=node.get("cluster", ""),
            stage=node.get("stage", 1), controller_host=bool(node.get("local")),
            charge=policy["charge"], runtime=policy["runtime"], confirm=policy["confirm"],
            loss_timeout=policy["loss_timeout"], max_battery_seconds=policy.get("max_battery_seconds", 0),
            retained_battery_seconds=relative(retained.get(address)),
            retained_stage_seconds=relative(retained_stages.get(address)))
        if node.get("cluster"):
            settings = cluster_settings(c, node["cluster"])
            policies[address]["cluster_settings"] = {key: settings[key] for key in
                ("mode", "deadline", "reserve", "fallback", "stage") if key in settings}
    evidence = dict(schema=1, sample_offset_seconds=relative(sample_started),
                    readings=feeds, planned=policies,
                    ups_thresholds={u["ip"]: dict(validate_ups_thresholds(u)) for u in c["ups"]})
    if len(json.dumps(evidence, allow_nan=False)) > 24576:
        raise ValueError("Decision observation too large")
    return evidence


def recent_incident_detail(state, identity):
    """Read a recent automatic decision only; never dispatch or load arbitrary paths."""
    if not isinstance(identity, str) or not re.fullmatch(r"[0-9a-f]{32}", identity):
        fail("Invalid incident identifier.")
    for record in reversed(state.get("incidents", [])[-20:]):
        if isinstance(record, dict) and record.get("incident_id") == identity:
            return dict(incident_id=identity, at=record.get("at"),
                        reasons=record.get("reasons", []),
                        observation=record.get("observation"),
                        delivery_replay=delivery_replay_evidence(record),
                        delivery={a: {k: item.get(k) for k in ("state", "attempt")}
                                  for a, item in record.get("delivery", {}).items()})
    fail("Incident is no longer in the recent history.")


def scoped_automatic_step(c, state, readings, now, worker=None, clock=None, sample_started=None):
    clock = now if clock is None else clock
    coordinator_import_missing(c)
    recovery_blocked = coordinator_busy_scopes(c, worker)
    if sample_started is not None and not 0 <= clock - sample_started <= max(25, c["poll"] * 3 + 10):
        # Stale collection intervals cannot establish fresh outage evidence.
        readings = [(address, None) for address, _ in readings]
    coordinator_recover(c, readings, clock, state.get("coordinator_epoch", "legacy"), sample_started, recovery_blocked)
    replay_capture, planner_capture = {}, {}
    targets, reasons, attempts, selected_groups, readings = scoped_plan(
        c, state, readings, clock, recovery_blocked, replay_capture=replay_capture, planner_capture=planner_capture)
    scopes, cluster_scopes = state["node_scopes"], state["cluster_scopes"]
    battery_capture, clock_capture = {}, {}
    retained = retain_battery_cutoffs(c, state, readings, clock, sample_started, recovery_blocked,
                                      replay_capture=battery_capture, clock_capture=clock_capture)
    targets = coordinator_available(c, targets)
    stage_capture = {}
    retained_stages = retain_stage_cutoffs(c, state, targets, clock, sample_started, attempts, replay_capture=stage_capture)
    # Persist both limits before admission, even if every target is deferred.
    if sample_started is not None:
        save_state(state)
    groups = {n.get("cluster") for n in targets}
    selected_groups = [name for name in selected_groups if name in groups]
    attempts = {n["ip"]: attempts[n["ip"]] for n in targets if n["ip"] in attempts}
    if not targets:
        if all(scopes[n["ip"]]["sent"] is None for n in c["nodes"]):
            state["sent"] = None
        save_state(state)
        return
    record = dict(at=now, reasons=reasons, results="Dispatch started — delivery unconfirmed",
                  decision_at=clock, clock_boot_id=state.get("clock_boot_id"), attempts=attempts)
    try:
        record["observation"] = incident_observation(c, readings, targets, clock, sample_started, retained, retained_stages)
        attach_planner_trace(record["observation"], planner_capture, targets)
        attach_stage_trace(record["observation"], stage_capture, targets)
        attach_battery_replay(record["observation"], battery_capture, targets)
        attach_clock_replay(record["observation"], clock_capture)
        attach_decision_replay(record["observation"], targets, replay_capture)
    except Exception:
        # Diagnostic capture must not block otherwise authorized protection.
        LOG.warning("Decision observation unavailable; continuing with durable intent")
    def mark(admitted):
        for n in admitted:
            scopes[n["ip"]]["sent"] = dict(incident_id=record["incident_id"], at=now)
            scopes[n["ip"]]["retry_blocked"] = False
        admitted_groups = {n.get("cluster") for n in admitted}
        for name in selected_groups:
            if name in admitted_groups:
                cluster_scopes[name]["sent"] = True
    snapshot = dict(c, nodes=list(c["nodes"]), _batch_started=runtime_monotonic(),
                    _sample_started=sample_started if sample_started is not None else clock,
                    _retained_battery_cutoffs=retained,
                    _retained_positive_cutoffs={a: r["positive_cutoff"]
                        for a, r in state.get("battery_cutoffs", {}).items()
                        if r.get("positive_cutoff") is not None},
                    _retained_stage_cutoffs=retained_stages)
    return launch_automatic(state, record, targets, mark,
                            lambda journal, admitted: dispatch_scopes(dict(snapshot, _journal=journal), admitted, readings),
                            worker, config=c, busy=recovery_blocked)


def automatic_step(c, state, readings, now, worker=None, clock=None, sample_started=None):
    if c.get("protection") is not True or not c.get("authorization") or has_nut_endpoints(c):
        return
    # Use one per-node incident path even for global threshold configurations.
    return scoped_automatic_step(c, state, readings, now, worker, clock, sample_started)
# END MODULE incident_coordinator.py


def acquire_targets(nodes):
    import fcntl
    locks = []
    try:
        # Remote operations share the controller lease; shutting down the VM host
        # requires exclusive access so it cannot cut off an active operation.
        controller = open(STATE / "shutdown-controller-host.lock", "a")
        locks.append(controller)
        kind = fcntl.LOCK_EX if any(n.get("local") for n in nodes) else fcntl.LOCK_SH
        fcntl.flock(controller, kind | fcntl.LOCK_NB)
        if receiver_maintenance_active():
            release_targets(locks)
            return None
        for a in sorted({ip(n["ip"]) for n in nodes}):
            lock = open(STATE / ("shutdown-" + a + ".lock"), "a")
            locks.append(lock)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return locks
    except BlockingIOError:
        release_targets(locks)
        return None
    except BaseException:
        release_targets(locks)
        raise


def release_targets(locks):
    for lock in locks:
        lock.close()


# BEGIN MODULE operations.py
import threading
import time
import secrets


class OperationJournal:
    """Separate, atomic operation record; never used as authority to replay a command."""
    def __init__(self, nodes, kind, publish, clock=None, operation_id=None, owner_instance=None):
        self.clock = runtime_wall if clock is None else clock
        self.publish = publish
        self.lock = threading.Lock()
        self.record = dict(id=operation_id or secrets.token_hex(16), kind=kind,
                           started=self.clock(), updated=self.clock(), status="running",
                           nodes={n["ip"]: dict(state="pending", name=n.get("name", n["ip"]),
                                                enrollment_id=n.get("enrollment_id")) for n in nodes})
        if owner_instance is not None:
            self.record["owner_instance"] = owner_instance
        self.publish(self.record)

    def update(self, address, state, result=None):
        with self.lock:
            if address not in self.record["nodes"]:
                return
            target = self.record["nodes"][address]
            if target.get("state") == state and target.get("result") == result:
                return
            target.update(state=state, result=result)
            self.record["updated"] = self.clock()
            self.publish(self.record)

    def finish(self, results, classify):
        with self.lock:
            answers = {}
            for address, result in results:
                answers.setdefault(address, []).append(result)
            for address, target in self.record["nodes"].items():
                values = answers.get(address, [])
                result = values[0] if len(values) == 1 else None
                target.update(state=classify(result), result=result)
            self.record.update(status="finished", updated=self.clock())
            self.publish(self.record)

    def interrupted(self):
        with self.lock:
            for target in self.record["nodes"].values():
                if target["state"] not in ("accepted", "readiness_failed", "not_sent"):
                    target.update(state="uncertain", result="Operation interrupted; verify independently")
            self.record.update(status="interrupted", updated=self.clock())
            self.publish(self.record)


def operation_summary(record, active=None):
    """Public view excludes enrollment identifiers and any raw configuration."""
    status = record["status"]
    if status == "running" and active is False:
        status = "interrupted_or_unknown"
    return dict(id=record["id"], kind=record["kind"], status=status,
                started=record["started"], updated=record["updated"],
                nodes={a: {k: n.get(k) for k in ("name", "state", "result")}
                       for a, n in record["nodes"].items()})


def operation_owner_path(identity):
    if not isinstance(identity,str) or not re.fullmatch("[0-9a-f]{32}",identity):
        fail("Invalid operation owner identity.")
    return STATE / ("operation-owner-"+identity+".lock")


def operation_owner_acquire(identity):
    """Unique per-operation lease, held from durable intent through outcomes."""
    import fcntl
    fd=os.open(operation_owner_path(identity),os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        stream=os.fdopen(fd,"wb")
    except BaseException:
        os.close(fd)
        raise
    try:
        fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return stream
    except BaseException:
        stream.close()
        raise


def operation_active(record):
    """Never infer one worker's activity from a monitor-wide/manual lock."""
    import fcntl
    try:
        path=operation_owner_path(record.get("id"))
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as stream:
            st=os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600:
                return False
            try:
                fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
                return False
            except BlockingIOError:
                return True
    except (OSError,RuntimeError,ValueError,TypeError):
        return False


def operation_read(path):
    """Bounded private record read for restart reconciliation."""
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        st=os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid()
                or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600):
            fail("Unsafe operation evidence.")
        raw=stream.read(4*1024*1024+1)
    if len(raw)>4*1024*1024:
        fail("Oversized operation evidence.")
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:
                fail("Duplicate operation field.")
            result[key]=value
        return result
    data=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(data,dict):
        fail("Invalid operation evidence.")
    return data


# Admission locks serialize index initialization for each operation mode.
# A pending marker precedes every reservation and journal write.
PENDING_LIMIT = 4096


def pending_sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def pending_directory(mode):
    if mode not in ("automatic", "manual"):
        fail("Invalid operation index mode.")
    path = STATE / (mode + "-pending")
    try:
        path.mkdir(mode=0o700)
        pending_sync(STATE)
    except FileExistsError:
        pass
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        fail("Unsafe pending operation index.")
    return path


def pending_ready(mode):
    path = pending_directory(mode) / "ready.json"
    if not os.path.lexists(path):
        return False
    if operation_read(path) != {"schema": 1, "mode": mode}:
        fail("Invalid pending operation index version.")
    return True


def pending_ids(mode):
    directory = pending_directory(mode)
    result = []
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.name == "ready.json":
                continue
            if re.fullmatch(r"\.incident-[a-z0-9_]+", entry.name):
                # Incomplete atomic writes do not establish authority.
                continue
            if not re.fullmatch(r"[0-9a-f]{32}\.json", entry.name):
                fail("Invalid pending operation index member.")
            identity = entry.name[:-5]
            if operation_read(directory / entry.name) != {"schema": 1, "mode": mode, "id": identity}:
                fail("Pending operation index identity differs.")
            result.append(identity)
            if len(result) > PENDING_LIMIT:
                fail("Pending operation index requires offline reconciliation.")
    return result


def pending_begin(mode, identity):
    operation_owner_path(identity)
    directory = pending_directory(mode)
    path = directory / (identity + ".json")
    if os.path.lexists(path):
        fail("Duplicate pending operation identity.")
    persist_json(directory, {"schema": 1, "mode": mode, "id": identity}, path.name)


def pending_finish(mode, identity):
    operation_owner_path(identity)
    directory = pending_directory(mode)
    path = directory / (identity + ".json")
    if not os.path.lexists(path):
        return
    if operation_read(path) != {"schema": 1, "mode": mode, "id": identity}:
        fail("Pending operation index identity differs.")
    path.unlink()
    pending_sync(directory)


def pending_initialize(mode):
    persist_json(pending_directory(mode), {"schema": 1, "mode": mode}, "ready.json")


def operation_reconcile(path):
    """Called only with monitor-wide or manual admission exclusion held.

    No transport, no retry, no deletion. An existing terminal outcome is
    retained; all other unfinished targets become explicitly uncertain.
    """
    record=operation_read(path)
    identity=record.get("id")
    operation_owner_path(identity)
    # Bind an archived journal to its filename before consulting its owner
    # lease or rewriting any evidence, including terminal records.
    if path.name not in ("manual-operation.json",
                         "manual-operation-"+identity+".json",
                         "automatic-operation-"+identity+".json"):
        fail("Operation journal identity differs; evidence preserved.")
    if record.get("status")!="running" or operation_active(record):
        return record
    nodes=record.get("nodes")
    if not isinstance(nodes,dict) or not nodes or any(not isinstance(n,dict) for n in nodes.values()):
        fail("Invalid orphan operation inventory.")
    for target in nodes.values():
        if target.get("state") not in ("accepted","readiness_failed","not_sent","expired","preflight_failed"):
            target.update(state="uncertain",result="Operation interrupted; verify independently")
    record.update(status="interrupted",updated=runtime_wall(),reconciled_at=runtime_wall())
    save_state(record,path.name)
    return record


def reconcile_automatic_startup():
    """Monitor admission held; stream historical records, never replay them.

    The immutable history remains separate from current reservations. One
    bounded journal and incident are resident at a time, rather than retaining
    the complete archive in RAM.
    """
    ready = pending_ready("automatic")
    identities = pending_ids("automatic")
    journals = (STATE / automatic_journal_name(i) for i in identities) if ready else STATE.glob("automatic-operation-*.json")
    for path in journals:
        if not os.path.lexists(path):
            continue
        if not re.fullmatch(r"automatic-operation-[0-9a-f]{32}\.json", path.name):
            continue
        record = operation_reconcile(path)
        if automatic_journal_name(record.get("id")) != path.name:
            fail("Automatic operation identity differs.")
    state = read_state()
    changed = False
    def reconcile_record(record):
        nonlocal changed
        identity = record.get("incident_id")
        operation_owner_path(identity)
        if operation_active({"id": identity}):
            return
        delivery = record.get("delivery", {})
        if not isinstance(delivery, dict):
            fail("Invalid incident delivery evidence.")
        modified = False
        journal = None
        for address, target in delivery.items():
            if not isinstance(target, dict):
                fail("Invalid incident target evidence.")
            if target.get("state") != "dispatching":
                continue
            if journal is None:
                path = STATE / automatic_journal_name(identity)
                journal = operation_read(path) if os.path.lexists(path) else {}
                if journal and journal.get("id") != identity:
                    fail("Automatic operation identity differs.")
            known = journal.get("nodes", {}).get(address, {})
            if (known.get("enrollment_id") == target.get("enrollment_id")
                    and known.get("state") == "accepted"):
                target.update(state="accepted", result=known.get("result"))
            else:
                target.update(state="uncertain", result="Operation interrupted; verify independently")
            modified = True
        if modified:
            record["results"] = [(address, target.get("result")) for address, target in delivery.items()]
            record["reconciled_at"] = runtime_wall()
            persist_incident_evidence(record)
            changed = True
        for scope in state.get("node_scopes", {}).values():
            ref = scope.get("sent")
            if isinstance(ref, dict) and ref.get("incident_id") == identity:
                scope["retry_blocked"] = True
                changed = True
    evidence = (STATE / ("incident-evidence-" + i + ".json") for i in identities) if ready else STATE.glob("incident-evidence-*.json")
    for path in evidence:
        if not os.path.lexists(path):
            continue
        if not re.fullmatch(r"incident-evidence-[0-9a-f]{32}\.json", path.name):
            continue
        record = operation_read(path)
        if path.name != "incident-evidence-" + str(record.get("incident_id")) + ".json":
            fail("Incident evidence identity differs.")
        reconcile_record(record)
    for record in [state.get("sent"), *state.get("incidents", [])]:
        if isinstance(record, dict) and isinstance(record.get("incident_id"), str):
            reconcile_record(record)
    if changed:
        save_state(state)
    # Per-target reservations remain authoritative even without a journal.
    for identity in identities:
        if not operation_active({"id": identity}):
            pending_finish("automatic", identity)
    if not ready:
        pending_initialize("automatic")


def reconcile_manual_history(*, all_archives=False):
    """Caller holds manual-operation.lock, so no new manual writer races."""
    latest=STATE/"manual-operation.json"
    if os.path.lexists(latest):
        record=operation_reconcile(latest)
        identity=record.get("id")
        operation_owner_path(identity)
        archive=STATE/("manual-operation-"+identity+".json")
        if os.path.lexists(archive):
            operation_reconcile(archive)
        else:
            # Preserve pre-coordinator latest history before overwriting it.
            save_state(record,archive.name)
    ready = pending_ready("manual")
    identities = pending_ids("manual")
    paths = (STATE / ("manual-operation-" + i + ".json") for i in identities) if ready else STATE.glob("manual-operation-*.json")
    for path in paths:
        if os.path.lexists(path) and re.fullmatch(r"manual-operation-[0-9a-f]{32}\.json", path.name):
            record = operation_reconcile(path)
            if path.name != "manual-operation-" + str(record.get("id")) + ".json":
                fail("Manual operation identity differs.")
    for identity in identities:
        if not operation_active({"id": identity}):
            pending_finish("manual", identity)
    if not ready:
        pending_initialize("manual")


def reconcile_manual_startup():
    import fcntl
    with open(STATE/"manual-operation.lock","a") as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return
        reconcile_manual_history(all_archives=True)
# END MODULE operations.py


# BEGIN MODULE notifications.py
"""Pure notification events and a bounded, per-destination retry queue.

No socket, process, credential, shutdown, or configuration mutation occurs
here. The eventual isolated sender owns its queue and egress privileges.
"""
import hashlib
import json

MAX_QUEUE = 128
MAX_ATTEMPTS = 5
MAX_DESTINATIONS = 8
SEVERITIES = {"info": 0, "warning": 1, "critical": 2}
EVENTS = {
    "utility_lost": "warning", "utility_restored": "info",
    "ups_unreachable": "warning", "ups_reachable": "info",
    "receiver_failed": "warning", "receiver_restored": "info",
    "shutdown_started": "critical", "shutdown_accepted": "info",
    "shutdown_failed": "critical", "shutdown_uncertain": "critical",
    "protection_disabled": "warning", "update_completed": "info",
    "update_failed": "critical", "test_notification": "info",
}


def make_event(kind, subject, occurrence, at):
    if kind not in EVENTS or not isinstance(subject, str) or not 1 <= len(subject) <= 128:
        raise ValueError("Invalid notification event.")
    if not isinstance(occurrence, str) or not 1 <= len(occurrence) <= 128:
        raise ValueError("Invalid event occurrence.")
    if type(at) not in (int, float) or not 0 <= at < 2**53:
        raise ValueError("Invalid event timestamp.")
    # No arbitrary diagnostic text, SNMP profile, host key or credentials.
    digest = hashlib.sha256(json.dumps([kind, subject, occurrence], separators=(",", ":")).encode()).hexdigest()
    return dict(id=digest, kind=kind, severity=EVENTS[kind], subject=subject, at=at)


def power_transitions(previous, current, at, occurrence):
    """Return power events without interpreting an invalid reading as restoration.

    Reachability and last known power are distinct. The caller provides only
    validated source states: utility, battery, other or unknown.
    """
    history = dict(previous)
    events = []
    for address, state in current.items():
        if state not in ("utility", "battery", "other", "unknown"):
            state = "unknown"
        old = previous.get(address, {})
        known = old.get("known")
        reachable = state != "unknown"
        if old and reachable != old.get("reachable"):
            events.append(make_event("ups_reachable" if reachable else "ups_unreachable", address, occurrence, at))
        elif not old and not reachable:
            events.append(make_event("ups_unreachable", address, occurrence, at))
        if state == "battery" and known != "battery":
            events.append(make_event("utility_lost", address, occurrence, at))
        elif state == "utility" and known == "battery":
            events.append(make_event("utility_restored", address, occurrence, at))
        history[address] = dict(reachable=reachable, known=state if state in ("utility", "battery") else known)
    return {a: history[a] for a in current}, events


def delivery_events(operation, at):
    """Build stable events from persisted operation phases; no raw result text."""
    events = []
    incident = operation["id"]
    for address, node in operation["nodes"].items():
        state = node.get("state")
        kind = {"accepted": "shutdown_accepted", "readiness_failed": "shutdown_failed",
                "not_sent": "shutdown_failed", "guest_barrier_failed": "shutdown_failed",
                "preflight_failed": "shutdown_failed", "uncertain": "shutdown_uncertain"}.get(state)
        if kind:
            events.append(make_event(kind, address, incident, at))
        elif state == "dispatching":
            events.append(make_event("shutdown_started", address, incident, at))
    return events


def enqueue(queue, events, destinations, now):
    """Return a new bounded queue and explicit count of dropped jobs.

    Destinations contain public IDs, enabled flags and severity filters only.
    Secrets belong exclusively to the sender's root-provisioned config.
    """
    if len(destinations) > MAX_DESTINATIONS:
        raise ValueError("Too many notification destinations.")
    result = list(queue)
    existing = {(job["destination"], job["event"]["id"]) for job in result}
    dropped = 0
    for event in events:
        for dest in destinations:
            if not dest.get("enabled") or (event["kind"] != "test_notification" and SEVERITIES[event["severity"]] < SEVERITIES[dest.get("minimum", "info")]):
                continue
            key = (dest["id"], event["id"])
            if key in existing:
                continue
            if len(result) >= MAX_QUEUE:
                # Never silently evict an in-flight or more severe message.
                dropped += 1
                continue
            result.append(dict(destination=dest["id"], event=event, status="queued", attempts=0, due=now))
            existing.add(key)
    return result, dropped


def next_due(queue, now):
    return next((j for j in queue if j["status"] in ("queued", "retry") and j["due"] <= now), None)


def begin_attempt(job, now):
    if job["status"] not in ("queued", "retry") or job["due"] > now or job["attempts"] >= MAX_ATTEMPTS:
        raise ValueError("Notification attempt unavailable.")
    return dict(job, status="sending", attempts=job["attempts"]+1, started=now)


def finish_attempt(job, result, now):
    if job["status"] != "sending":
        raise ValueError("No notification attempt in progress.")
    if result == "accepted":
        return dict(job, status="accepted", finished=now)
    if result == "uncertain":
        # SMTP and HTTPS can have accepted a message before disconnecting.
        return dict(job, status="uncertain", finished=now)
    if result == "permanent" or job["attempts"] >= MAX_ATTEMPTS:
        return dict(job, status="failed", finished=now)
    if result != "retryable":
        raise ValueError("Invalid notification result.")
    return dict(job, status="retry", due=now + min(3600, 30 * 2**(job["attempts"]-1)))


def recover_queue(queue, now):
    """Interrupted sends are uncertain and never blindly replayed."""
    return [finish_attempt(j, "uncertain", now) if j["status"] == "sending" else j for j in queue]
# END MODULE notifications.py

# BEGIN MODULE notification_events.py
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
# END MODULE notification_events.py


def manual_cluster(c, name, native=False):
    if name not in c.get("clusters", {}):
        fail("Unknown cluster.")
    nodes = [n for n in c["nodes"] if n.get("cluster") == name]
    if not nodes:
        fail("No cluster members.")
    # Entire group is explicitly preflighted; no arbitrary client-supplied IPs.
    if native:
        # Explicit emergency selection: deliver() checks each enrolled pinned
        # receiver independently; one offline node does not suppress others.
        return live_dispatch(dict(c, nodes=nodes, authorization=None,
                                  _poweroff_deadline=runtime_monotonic() + POWEROFF_WINDOW))
    if c.get("_journal"):
        for n in nodes:
            c["_journal"].update(n["ip"], "cluster_preflight")
    preflight_end = runtime_monotonic() + 5 * SSH_WINDOW
    if any(n.get("receiver") != "live" for n in nodes) or parallel(nodes, verify_node) != ["live"] * len(nodes):
        return [(n["ip"], "NOT SENT — cluster receiver preflight failed") for n in nodes]
    if runtime_monotonic() > preflight_end:
        return [(n["ip"], "NOT SENT — shutdown request deadline expired") for n in nodes]
    manual = dict(c, nodes=nodes, authorization=None)
    return dispatch_scopes(manual, nodes, ())


# BEGIN MODULE decision.py
def validate_reading(r):
    if not isinstance(r, dict) or any(type(r.get(k)) is not int for k in ("battery_status", "seconds", "runtime", "charge", "source")):
        raise RuntimeError("Invalid UPS reading.")
    if (
        r["battery_status"] not in (2, 3, 4)
        or r["source"] not in (1, 2, 3, 4, 5, 6, 7)
        or not 0 <= r["charge"] <= 100
        or not 0 <= r["runtime"] <= 10080
        or r["seconds"] < 0
    ):
        raise RuntimeError("Invalid UPS reading.")
    if r["source"] == 1:
        raise RuntimeError("Unknown UPS output source.")
    if r["source"] == 3 and r["seconds"] > 0:
        raise RuntimeError("Inconsistent utility-power reading.")
    return r


def evaluate(c, history, addr, r, now):
    h = history.setdefault(
        addr, {"battery_count": 0, "threshold_count": 0, "last_battery": None, "confirmed": False}
    )
    # A missed/invalid observation breaks consecutive threshold sampling,
    # but must not restart the elapsed timer of a confirmed, recent outage.
    # Use monotonic sample freshness; never infer outage across a long gap.
    last = h["last_battery"]
    since = h.get("battery_since")
    recent = (since is not None and last is not None
              and since <= last <= now <= last + 2 * c.get("poll", 5) + 10)
    established = h.get("outage_start_confirmed", h["confirmed"])

    def break_sequence():
        h.update(threshold_count=0, battery_count=0)
        h["outage_start_confirmed"] = bool(established and recent)
        if not h["outage_start_confirmed"]:
            h["battery_since"] = None

    if r is not None:
        try:
            validate_reading(r)
        except RuntimeError:
            break_sequence()
            return False, "invalid reading"
    if r is None:
        break_sequence()
        elapsed = now - last if last is not None else -1
        return (
            bool(c["loss_timeout"] and h["confirmed"] and elapsed >= c["loss_timeout"]),
            "communication lost during confirmed outage",
        )
    on = r["source"] == 5
    if not on:
        # Other sources (bypass, booster, reducer, off) do not establish battery outage.
        h.update(battery_count=0, threshold_count=0, last_battery=None,
                 confirmed=False, battery_since=None, outage_start_confirmed=False)
        return False, "not on battery"
    if not recent:
        h.update(battery_since=now, battery_count=0, threshold_count=0,
                 confirmed=False, outage_start_confirmed=False)
    h["battery_count"] += 1
    h["last_battery"] = now
    if h["battery_count"] >= 2:
        h["confirmed"] = True
        h["outage_start_confirmed"] = True
    if r["battery_status"] in (3, 4):
        return True, "UPS reports low/depleted battery while on battery"
    limit = c.get("max_battery_seconds", 0)
    # Preserve the confirmed start, but require two fresh battery samples
    # after a gap before the elapsed-time trigger may authorize shutdown.
    if limit and h["battery_count"] >= 2 and now - h["battery_since"] >= limit:
        return True, "maximum time on battery reached"
    critical = r["charge"] <= c["charge"] or r["runtime"] <= c["runtime"]
    h["threshold_count"] = h["threshold_count"] + 1 if critical else 0
    return h["threshold_count"] >= c["confirm"], "battery charge/runtime threshold"


def utility_reading(r):
    try:
        return validate_reading(r)["source"] == 3
    except (RuntimeError, TypeError, KeyError):
        return False


def recovery_step(c, state, restored, now):
    """Require continuous fresh utility samples; zero retains legacy two-poll behavior."""
    last = state.get("recovery_last")
    if not restored or (last is not None and (now < last or now - last > 2 * c.get("poll", 5) + 10)):
        state.update(recovery=0, recovery_since=None, recovery_last=None)
    if not restored:
        return False
    if state.get("recovery_since") is None:
        state["recovery_since"] = now
    state["recovery_last"] = now
    state["recovery"] = min(2, state.get("recovery", 0) + 1)
    return state["recovery"] >= 2 and now - state["recovery_since"] >= c.get("recovery_seconds", 0)


def incident_step(c, state, readings, now, mode, recovery_blocked=False, allow_latched=False):
    # Shared by the monitor and isolated tests. Never performs network I/O.
    if mode != "cluster":
        return []
    reasons = []
    overrides = {u["ip"]: u.get("thresholds", {}) for u in c.get("ups", [])}
    for address, r in readings:
        local = dict(c)
        for key,value in overrides.get(address, {}).items():
            # Explicit node charge/runtime thresholds take precedence.
            # Node policy does not currently override elapsed time.
            if key in ("charge","runtime") and c.get("_node_threshold_override"):
                continue
            if key in ("charge","runtime","max_battery_seconds"):
                local[key] = value
        trip, reason = evaluate(local, state["history"], address, r, now)
        if trip:
            reasons.append(address + " " + reason)
    restored = bool(readings) and all(utility_reading(r) for _, r in readings)
    if recovery_step(c, state, restored and not recovery_blocked, now):
        state["sent"] = None
    if c.get("ups_policy", "any") == "all" and len(reasons) != len(readings):
        return []
    return reasons if state["sent"] is None or allow_latched else []


def initialize_decision_clock(state, boot_id):
    # Keep durable delivery latches; reset timing evidence on reboot/legacy migration.
    scopes = [state, *state.get("node_scopes", {}).values(), *state.get("cluster_scopes", {}).values()]
    for scope in scopes:
        scope.update(recovery=0, recovery_since=None, recovery_last=None)
        if state.get("clock_boot_id") != boot_id:
            scope["history"] = {}
        else:
            for history in scope.get("history", {}).values():
                # Retain only an established outage start on the same boot.
                # Fresh consecutive readings must requalify any authorization.
                established = bool(history.get("outage_start_confirmed", history.get("confirmed", False))
                                   and history.get("battery_since") is not None
                                   and history.get("last_battery") is not None)
                history.update(battery_count=0, threshold_count=0, confirmed=False,
                               outage_start_confirmed=established)
                if not established:
                    history["battery_since"] = None
    state["clock_boot_id"] = boot_id
# END MODULE decision.py

# BEGIN MODULE historical_replay.py
"""Bounded historical node-trigger replay, using the real decision kernel.

Observations are evidence, never authorization. Do not reconstruct a dispatch,
retry, cluster barrier, physical shutdown or deadline from these snapshots.
"""
import functools
import hashlib
import inspect
import ipaddress
import json
import math

REPLAY_SCHEMA = 1
REPLAY_OBSERVATION_LIMIT = 24576
REPLAY_INPUT_LIMIT = 16384
REPLAY_POLICY_RANGES = {"poll": (5, 60), "charge": (1, 100), "runtime": (1, 120),
                        "confirm": (2, 10), "loss_timeout": (0, 3600),
                        "max_battery_seconds": (0, 86400), "recovery_seconds": (0, 3600)}
REPLAY_HISTORY_FIELDS = ("battery_count", "threshold_count", "last_battery", "confirmed", "battery_since", "outage_start_confirmed")
REPLAY_READING_FIELDS = ("source", "battery_status", "seconds", "charge", "runtime")


def replay_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


@functools.lru_cache(maxsize=1)
def replay_kernel_id():
    # Bound to the exact shared pure algorithm, not the application version.
    functions = (validate_reading, evaluate, utility_reading, recovery_step, incident_step)
    return hashlib.sha256("\n".join(inspect.getsource(fn) for fn in functions).encode()).hexdigest()


def replay_address(address):
    if not isinstance(address, str) or str(ipaddress.IPv4Address(address)) != address:
        raise ValueError("Invalid replay IPv4 address.")
    return address


def replay_number(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("Invalid replay integer.")
    return value


def replay_time(value, optional=False):
    if optional and value is None:
        return None
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 2**53:
        raise ValueError("Invalid replay clock.")
    return value


def replay_scope_projection(state, addresses):
    if not isinstance(state, dict) or not isinstance(state.get("history"), dict) or "sent" not in state:
        raise ValueError("Invalid replay scope.")
    # Only presence of a latch is consumed by incident_step. Never export the
    # operation ID, authorization, enrollment ID or delivery metadata.
    result = dict(history={}, sent=True if state["sent"] is not None else None)
    for name in ("recovery_since", "recovery_last"):
        if name in state:
            result[name] = replay_time(state[name], optional=True)
    if "recovery" in state:
        result["recovery"] = replay_number(state["recovery"], 0, 2)
    for address in addresses:
        if address not in state["history"]:
            continue
        h = state["history"][address]
        if not isinstance(h, dict):
            raise ValueError("Invalid replay history.")
        item = {}
        for key in REPLAY_HISTORY_FIELDS:
            if key not in h:
                continue
            val = h[key]
            if key in ("battery_count", "threshold_count"):
                item[key] = replay_number(val, 0, 2**53)
            elif key in ("confirmed", "outage_start_confirmed"):
                if type(val) is not bool:
                    raise ValueError("Invalid confirmed-outage marker.")
                item[key] = val
            else:
                item[key] = replay_time(val, optional=True)
        if not {"battery_count", "threshold_count", "last_battery", "confirmed"} <= set(item):
            raise ValueError("Incomplete replay history.")
        result["history"][address] = item
    return result


def capture_replay_input(policy, state, readings, clock, recovery_blocked):
    if type(recovery_blocked) is not bool:
        raise ValueError("Invalid replay recovery gate.")
    clock = replay_time(clock)
    if not isinstance(readings, list) or not 1 <= len(readings) <= 20:
        raise ValueError("Invalid replay feed count.")
    values, addresses = [], []
    for address, reading in readings:
        address = replay_address(address)
        if address in addresses:
            raise ValueError("Duplicate replay feed.")
        addresses.append(address)
        if reading is None:
            data = None
        else:
            try:
                validate_reading(reading)
            except RuntimeError:
                # A malformed non-null observation and a communication loss
                # have different paths in evaluate; preserve the distinction
                # without retaining arbitrary malformed input or credentials.
                data = {}
            else:
                data = {k: reading[k] for k in REPLAY_READING_FIELDS}
                replay_number(data["seconds"], 0, 2**53)
        values.append([address, data])
    p = {k: replay_number(policy.get(k, 0) if k in ("max_battery_seconds", "recovery_seconds") else policy[k], lo, hi)
         for k, (lo, hi) in REPLAY_POLICY_RANGES.items()}
    p["ups_policy"] = policy.get("ups_policy", "any")
    if p["ups_policy"] not in ("any", "all"):
        raise ValueError("Invalid replay dependency policy.")
    p["_node_threshold_override"] = bool(policy.get("_node_threshold_override"))
    overrides = {}
    for item in policy.get("ups", []):
        address = replay_address(item["ip"])
        if address not in addresses:
            continue
        if address in overrides:
            raise ValueError("Duplicate replay override.")
        thresholds = item.get("thresholds", {})
        if not isinstance(thresholds, dict):
            raise ValueError("Invalid replay override.")
        overrides[address] = {k: replay_number(v, *REPLAY_POLICY_RANGES[k])
                              for k, v in thresholds.items() if k in ("charge", "runtime", "max_battery_seconds")}
    p["ups"] = [{"ip": a, "thresholds": v} for a, v in overrides.items()]
    data = dict(schema=REPLAY_SCHEMA, kernel=replay_kernel_id(), policy=p,
                state=replay_scope_projection(state, addresses), readings=values,
                clock=clock, recovery_blocked=recovery_blocked)
    if len(replay_bytes(data)) > REPLAY_INPUT_LIMIT:
        raise ValueError("Replay input exceeds limit.")
    return data


def capture_replay_result(snapshot, reasons, state):
    if (not isinstance(reasons, list) or len(reasons) > 20
            or any(not isinstance(x, str) or len(x) > 160 for x in reasons)):
        raise ValueError("Invalid replay result.")
    return dict(input=snapshot, expected=dict(reasons=list(reasons),
        state=replay_scope_projection(state, [a for a, _ in snapshot["readings"]])))


def replay_node_trigger(record):
    # Clone through bounded JSON; caller input and historical evidence are
    # never mutated. Replay accepts only the exact closed projection.
    if len(replay_bytes(record)) > REPLAY_INPUT_LIMIT * 2:
        raise ValueError("Replay record exceeds limit.")
    if not isinstance(record, dict) or set(record) != {"input", "expected"}:
        raise ValueError("Invalid replay record.")
    data = json.loads(replay_bytes(record["input"]))
    if not isinstance(data, dict) or data.get("schema") != REPLAY_SCHEMA or data.get("kernel") != replay_kernel_id():
        raise ValueError("Historical decision kernel differs or is unavailable.")
    normalized = capture_replay_input(data["policy"], data["state"], data["readings"],
                                      data["clock"], data["recovery_blocked"])
    if replay_bytes(normalized) != replay_bytes(data):
        raise ValueError("Replay snapshot is not the closed historical projection.")
    reasons = incident_step(data["policy"], data["state"], data["readings"], data["clock"],
                            "cluster", data["recovery_blocked"], allow_latched=True)
    actual = capture_replay_result(normalized, reasons, data["state"])["expected"]
    return dict(match=replay_bytes(actual) == replay_bytes(record["expected"]),
                reasons=actual["reasons"], recovery=actual["state"].get("recovery", 0),
                latched=actual["state"]["sent"] is not None)


def attach_decision_replay(observation, targets, captured):
    # Prefer planned targets, and report omissions explicitly. Preserve the
    # existing observation budget and never sacrifice the original evidence.
    addresses = [n["ip"] for n in targets]
    block = dict(schema=REPLAY_SCHEMA, scope="node-trigger-only", records={}, missing=list(addresses))
    observation["decision_replay"] = block
    if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
        observation.pop("decision_replay", None)
        return
    for address in addresses:
        if address not in captured:
            continue
        block["records"][address] = captured[address]
        block["missing"].remove(address)
        if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
            del block["records"][address]
            block["missing"].append(address)
    block["missing"].sort()


def replay_observation(observation):
    if not isinstance(observation, dict) or len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
        raise ValueError("Invalid historical observation.")
    planner = replay_planner_observation(observation)
    stage = replay_stage_observation(observation)
    battery = replay_battery_observation(observation)
    clock = replay_clock_observation(observation)
    admission = replay_admission_observation(observation)
    block = observation.get("decision_replay")
    if block is None:
        return dict(scope="node-trigger-only", status="unavailable", results={}, missing=[], planner=planner, stage=stage, battery=battery, clock=clock, admission=admission)
    if (not isinstance(block, dict) or set(block) != {"schema", "scope", "records", "missing"}
            or type(block["schema"]) is not int or block["schema"] != REPLAY_SCHEMA
            or block["scope"] != "node-trigger-only" or not isinstance(block["records"], dict)
            or not isinstance(block["missing"], list) or len(block["records"]) + len(block["missing"]) > 32):
        raise ValueError("Invalid historical replay envelope.")
    missing = [replay_address(a) for a in block["missing"]]
    if len(set(missing)) != len(missing) or set(missing) & set(block["records"]):
        raise ValueError("Duplicate historical replay target.")
    planned = observation.get("planned")
    if not isinstance(planned, dict) or set(planned) != set(missing) | set(block["records"]):
        raise ValueError("Historical replay targets differ from planned targets.")
    results = {replay_address(a): replay_node_trigger(item) for a, item in block["records"].items()}
    status = ("mismatch" if any(not item["match"] for item in results.values()) else
              "partial" if missing else "matched")
    return dict(scope="node-trigger-only", status=status, results=results, missing=missing, planner=planner, stage=stage, battery=battery, clock=clock, admission=admission)

# Planner selection replay records exact inputs at the pure selection gates.
# Runtime budget and readiness eligibility are observed inputs, not claims
# that transport, durable admission or original retry evidence was replayed.
def planner_node_choice(tripped, disabled, coordinated, latched, external_controller,
                        retry_blocked, budget, retry_ok):
    if not tripped or disabled:
        return "none"
    if latched and (coordinated or not external_controller or retry_blocked
                    or budget is None or budget < 45 or not retry_ok):
        return "hold"
    if coordinated:
        return "group"
    return "retry" if latched else "native"


def planner_group_choice(policy, state, triggered, member_latched, restored, blocked, clock):
    if member_latched:
        state["sent"] = True
    if recovery_step(policy, state, restored and not blocked, clock):
        state["sent"] = None
    if triggered and state["sent"] is None:
        return "select"
    return "hold" if state["sent"] else "none"


@functools.lru_cache(maxsize=1)
def planner_kernel_id():
    return hashlib.sha256("\n".join(inspect.getsource(fn) for fn in
        (planner_node_choice, planner_group_choice, recovery_step)).encode()).hexdigest()


def planner_recovery_state(state):
    result = {"sent": None if state["sent"] is None else bool(state["sent"])}
    if "recovery" in state:
        result["recovery"] = replay_number(state["recovery"], 0, 2)
    for key in ("recovery_since", "recovery_last"):
        if key in state:
            result[key] = replay_time(state[key], optional=True)
    return result


def planner_trace_node(address, group, inputs, choice):
    if not isinstance(group, str) or group and not valid_cluster_name(group):
        raise ValueError("Invalid planner cluster.")
    if (not isinstance(inputs, list) or len(inputs) != 8
            or any(type(inputs[i]) is not bool for i in (0, 1, 2, 3, 4, 5, 7))):
        raise ValueError("Invalid planner selection gates.")
    budget = inputs[6]
    if budget is not None and (type(budget) not in (int, float) or not math.isfinite(budget)
                               or not -2**53 <= budget <= 2**53):
        raise ValueError("Invalid planner runtime budget.")
    if inputs[2] and not group:
        raise ValueError("Missing coordinated group.")
    if choice not in ("none", "hold", "group", "retry", "native"):
        raise ValueError("Invalid planner node choice.")
    return dict(address=replay_address(address), group=group, inputs=list(inputs), choice=choice)


def planner_trace_group(name, members, policy, before, restored, blocked, clock, choice):
    if not valid_cluster_name(name) or not isinstance(members, list) or not 1 <= len(members) <= 32:
        raise ValueError("Invalid planner group.")
    members = [replay_address(a) for a in members]
    if len(set(members)) != len(members) or type(restored) is not bool or type(blocked) is not bool:
        raise ValueError("Invalid planner group gates.")
    if choice not in ("select", "hold", "none"):
        raise ValueError("Invalid planner group choice.")
    return dict(name=name, members=members, policy={
        "poll": replay_number(policy["poll"], 5, 60),
        "recovery_seconds": replay_number(policy.get("recovery_seconds", 0), 0, 3600)},
        before=planner_recovery_state(before), restored=restored, blocked=blocked,
        clock=replay_time(clock), choice=choice)


def record_planner_trace(capture, kind, factory):
    if capture is not None and not capture.get("invalid"):
        try:
            capture.setdefault(kind, []).append(factory())
        except Exception:
            capture["invalid"] = True


def finish_planner_trace(capture, targets, attempts, groups):
    if capture is None or capture.get("invalid"):
        return
    try:
        capture.update(schema=1, kernel=planner_kernel_id(),
                       expected=dict(targets=[n["ip"] for n in targets],
                                     attempts=dict(attempts), groups=list(groups)))
        capture.setdefault("groups", [])
        capture.setdefault("nodes", [])
        if len(replay_bytes(capture)) > REPLAY_OBSERVATION_LIMIT:
            capture.clear()
            capture["invalid"] = True
    except Exception:
        capture.clear()
        capture["invalid"] = True


def replay_planner_trace(trace):
    if (not isinstance(trace, dict) or set(trace) != {"schema", "kernel", "nodes", "groups", "expected"}
            or type(trace["schema"]) is not int or trace["schema"] != 1
            or trace["kernel"] != planner_kernel_id()
            or not isinstance(trace["nodes"], list) or not 1 <= len(trace["nodes"]) <= 32
            or not isinstance(trace["groups"], list) or len(trace["groups"]) > 32
            or len(replay_bytes(trace)) > REPLAY_OBSERVATION_LIMIT):
        raise ValueError("Invalid or incompatible planner trace.")
    targets, attempts, selected = [], {}, []
    nodes, triggered, mismatches = {}, set(), []
    for row in trace["nodes"]:
        item = planner_trace_node(row["address"], row["group"], row["inputs"], row["choice"])
        if replay_bytes(item) != replay_bytes(row) or item["address"] in nodes:
            raise ValueError("Invalid or duplicate planner node.")
        address, group, inputs = item["address"], item["group"], item["inputs"]
        nodes[address] = item
        choice = planner_node_choice(*inputs)
        if choice != item["choice"]:
            mismatches.append(address)
        if choice == "group":
            triggered.add(group)
        elif choice in ("native", "retry"):
            targets.append(address)
            if choice == "retry":
                attempts[address] = 2
    seen = set()
    for row in trace["groups"]:
        item = planner_trace_group(row["name"], row["members"], row["policy"], row["before"],
                                   row["restored"], row["blocked"], row["clock"], row["choice"])
        name = item["name"]
        if replay_bytes(item) != replay_bytes(row) or name in seen:
            raise ValueError("Invalid or duplicate planner group.")
        seen.add(name)
        members = [a for a, node in nodes.items() if node["group"] == name and node["inputs"][2]]
        if members != item["members"]:
            raise ValueError("Incomplete coordinated planner group.")
        choice = planner_group_choice(item["policy"], dict(item["before"]), name in triggered,
                                      any(nodes[a]["inputs"][3] for a in members),
                                      item["restored"], item["blocked"], item["clock"])
        if choice != item["choice"]:
            mismatches.append(name)
        if choice == "select":
            targets.extend(members)
            selected.append(name)
    if seen != {n["group"] for n in nodes.values() if n["inputs"][2]}:
        raise ValueError("Missing coordinated group decision.")
    actual = dict(targets=targets, attempts=attempts, groups=selected)
    return dict(scope="planner-selection-with-recorded-retry-gates",
                match=not mismatches and replay_bytes(actual) == replay_bytes(trace["expected"]),
                actual=actual, mismatches=mismatches)


def attach_planner_trace(observation, capture, available):
    if not capture or capture.get("invalid"):
        return
    # The planner targets precede coordinator availability filtering; store the
    # actual post-filter addresses separately, never simulate live leases.
    block = dict(trace=capture, available=[n["ip"] for n in available])
    observation["planner_replay"] = block
    if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
        observation.pop("planner_replay", None)


def replay_planner_observation(observation):
    block = observation.get("planner_replay")
    if block is None:
        return dict(scope="planner-selection-with-recorded-retry-gates", status="unavailable")
    if not isinstance(block, dict) or set(block) != {"trace", "available"} or not isinstance(block["available"], list):
        raise ValueError("Invalid planner observation envelope.")
    result = replay_planner_trace(block["trace"])
    available = [replay_address(a) for a in block["available"]]
    planned = observation.get("planned")
    if (not isinstance(planned, dict) or len(set(available)) != len(available)
            or set(available) != set(planned)
            or not set(available) <= set(block["trace"]["expected"]["targets"])):
        raise ValueError("Planner availability evidence differs from observation.")
    result["available_after_coordinator"] = available
    result["status"] = "matched" if result["match"] else "mismatch"
    return result

# Exact arithmetic replay of initial and retained stage allocations.
# Battery estimates entering this gate are recorded, not re-derived.
STAGE_RECORD_FIELDS = ("cutoff", "positive_cutoff", "stage_cutoff", "retry_stage_cutoff")


def stage_number(value, optional=False):
    # Reboot rebasing can legitimately leave a negative expired cutoff.
    if value is None and optional:
        return None
    if type(value) not in (int, float) or not math.isfinite(value) or not -2**53 <= value <= 2**53:
        raise ValueError("Invalid historical deadline.")
    return value


def stage_record_projection(record):
    if not isinstance(record, dict):
        raise ValueError("Invalid stage record.")
    out = {key: stage_number(record[key], optional=True) for key in STAGE_RECORD_FIELDS if key in record}
    if "positive_estimate" in record:
        if type(record["positive_estimate"]) is not bool:
            raise ValueError("Invalid positive estimate flag.")
        out["positive_estimate"] = record["positive_estimate"]
    return out


@functools.lru_cache(maxsize=1)
def stage_replay_kernel_id():
    return hashlib.sha256((str(POWEROFF_WINDOW) + "\n" + inspect.getsource(allocate_stage_record)).encode()).hexdigest()


def stage_trace_row(address, stage, window, allocated, own_window, attempt, clock, before, after, result):
    stage = replay_number(stage, 1, 9)
    window = replay_number(window, POWEROFF_WINDOW, 240 + POWEROFF_WINDOW)
    allocated = replay_number(allocated, 0, 9 * (240 + POWEROFF_WINDOW))
    own_window = replay_number(own_window, POWEROFF_WINDOW, window)
    if own_window not in (POWEROFF_WINDOW, window):
        raise ValueError("Invalid individual stage window.")
    attempt = replay_number(attempt, 1, 2)
    return dict(address=replay_address(address), stage=stage, window=window, allocated=allocated,
                own_window=own_window, attempt=attempt, clock=replay_time(clock),
                before=stage_record_projection(before), after=stage_record_projection(after),
                result=stage_number(result))


def record_stage_trace(capture, *args):
    if capture.get("invalid"):
        return
    try:
        capture.setdefault("rows", []).append(stage_trace_row(*args))
        if len(capture["rows"]) > 32:
            raise ValueError("Too many stage replay rows.")
        capture["kernel"] = stage_replay_kernel_id()
    except Exception:
        capture.clear()
        capture["invalid"] = True


def attach_stage_trace(observation, capture, targets):
    if not capture or capture.get("invalid") or not capture.get("rows"):
        return
    if {row["address"] for row in capture["rows"]} != {n["ip"] for n in targets}:
        return
    observation["stage_replay"] = dict(schema=1, kernel=capture["kernel"], rows=capture["rows"])
    if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
        observation.pop("stage_replay", None)


def replay_stage_observation(observation):
    block = observation.get("stage_replay")
    if block is None:
        return dict(scope="stage-allocation-with-recorded-battery-cutoffs", status="unavailable")
    if (not isinstance(block, dict) or set(block) != {"schema", "kernel", "rows"}
            or type(block["schema"]) is not int or block["schema"] != 1
            or block["kernel"] != stage_replay_kernel_id()
            or not isinstance(block["rows"], list) or not 1 <= len(block["rows"]) <= 32):
        raise ValueError("Invalid or incompatible stage replay.")
    results = {}
    prior_stage, prior_window, allocated, clock = 0, 0, 0, None
    for row in block["rows"]:
        item = stage_trace_row(row["address"], row["stage"], row["window"], row["allocated"],
                               row["own_window"], row["attempt"], row["clock"], row["before"],
                               row["after"], row["result"])
        if replay_bytes(row) != replay_bytes(item) or item["address"] in results:
            raise ValueError("Invalid or duplicate stage replay row.")
        if item["stage"] < prior_stage or (clock is not None and clock != item["clock"]):
            raise ValueError("Invalid historical stage order or clock.")
        clock = item["clock"]
        if item["stage"] != prior_stage:
            allocated += prior_window
            prior_stage, prior_window = item["stage"], item["window"]
        if item["window"] != prior_window or item["allocated"] != allocated:
            raise ValueError("Invalid cumulative historical stage allocation.")
        rec = dict(item["before"])
        actual = allocate_stage_record(rec, clock, allocated, item["own_window"], item["attempt"])
        match = replay_bytes(rec) == replay_bytes(item["after"]) and actual == item["result"]
        results[item["address"]] = dict(match=match, cutoff=actual, offset_seconds=actual-clock,
                                        retained="stage_cutoff" in item["before"], attempt=item["attempt"])
    if set(results) != set(observation.get("planned", {})):
        raise ValueError("Stage replay targets differ from observation.")
    return dict(scope="stage-allocation-with-recorded-battery-cutoffs",
                status="matched" if all(r["match"] for r in results.values()) else "mismatch",
                results=results)

# Replay one per-node retention step after clock checkpoint/rebase. Keep
# exact floats, historical feed membership and epoch equality without IDs.
BATTERY_REPLAY_EPOCH = "current"


def battery_recovery_projection(record, epoch):
    out = {}
    if "recovery" in record:
        out["recovery"] = replay_number(record["recovery"], 0, 2)
    for key in ("recovery_since", "recovery_last"):
        if key in record:
            out[key] = stage_number(record[key], optional=True)
    if "recovery_epoch" in record:
        out["recovery_epoch"] = BATTERY_REPLAY_EPOCH if record["recovery_epoch"] == epoch else "previous"
    elif epoch is None:
        # Missing and None are equivalent in the actual retention algorithm.
        out["recovery_epoch"] = BATTERY_REPLAY_EPOCH
    return out


def battery_addresses(values):
    if not isinstance(values, (list, tuple, set)) or not 1 <= len(values) <= 64:
        raise ValueError("Invalid battery replay feed inventory.")
    values = [replay_address(a) for a in values]
    if len(set(values)) != len(values):
        raise ValueError("Duplicate battery replay feed.")
    return sorted(values)


def battery_record_projection(record, epoch):
    if record is None:
        return None
    out = stage_record_projection(record)
    out.update(battery_recovery_projection(record, epoch))
    out["feeds"] = battery_addresses(record["feeds"])
    if "feed_cutoffs" in record:
        items = record["feed_cutoffs"]
        if not isinstance(items, dict) or len(items) > 64:
            raise ValueError("Invalid retained feed records.")
        out["feed_cutoffs"] = {}
        for address, item in items.items():
            projected = dict(cutoff=stage_number(item["cutoff"]))
            if "zero_only" in item:
                if type(item["zero_only"]) is not bool:
                    raise ValueError("Invalid zero-only flag.")
                projected["zero_only"] = item["zero_only"]
            projected.update(battery_recovery_projection(item, epoch))
            out["feed_cutoffs"][replay_address(address)] = projected
    return out


@functools.lru_cache(maxsize=1)
def battery_replay_kernel_id():
    return hashlib.sha256("\n".join(inspect.getsource(fn) for fn in
        (update_battery_record, recovery_step, validate_reading, utility_reading)).encode()).hexdigest()


def battery_replay_input(c, rules, rec, assigned, feeds, by_address, clock, sampled, blocked, epoch):
    assigned, feeds = battery_addresses(assigned), battery_addresses(feeds)
    if len(assigned) > 20 or not set(assigned) <= set(feeds):
        raise ValueError("Invalid assigned battery replay feeds.")
    if type(blocked) is not bool or rules.get("ups_policy", "any") not in ("any", "all"):
        raise ValueError("Invalid battery replay policy.")
    clock, sampled = replay_time(clock), replay_time(sampled)
    policy = dict(poll=replay_number(c["poll"], 5, 60),
                  recovery_seconds=replay_number(c.get("recovery_seconds", 0), 0, 3600),
                  ups_policy=rules.get("ups_policy", "any"))
    if not 0 <= clock-sampled <= max(25, policy["poll"]*3+10):
        raise ValueError("Battery replay requires a fresh original sample.")
    readings = {}
    for address in feeds:
        try:
            reading = validate_reading(by_address.get(address))
        except RuntimeError:
            readings[address] = None
        else:
            readings[address] = {key: reading[key] for key in REPLAY_READING_FIELDS}
            replay_number(readings[address]["seconds"], 0, 2**53)
    result = dict(schema=1, kernel=battery_replay_kernel_id(), policy=policy,
                  before=battery_record_projection(rec, epoch), assigned=assigned, feeds=feeds,
                  readings=readings, clock=clock, sampled=sampled, blocked=blocked)
    if len(replay_bytes(result)) > REPLAY_INPUT_LIMIT:
        raise ValueError("Battery replay input exceeds limit.")
    return result


def attach_battery_replay(observation, captured, targets):
    addresses = [n["ip"] for n in targets]
    block = dict(schema=1, scope="post-checkpoint-battery-retention", records={}, missing=addresses[:])
    observation["battery_replay"] = block
    if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
        observation.pop("battery_replay", None)
        return
    for address in addresses:
        if address not in captured:
            continue
        block["records"][address] = captured[address]
        block["missing"].remove(address)
        if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
            del block["records"][address]
            block["missing"].append(address)
    block["missing"].sort()


def replay_battery_record(record):
    if not isinstance(record, dict) or set(record) != {"input", "expected"}:
        raise ValueError("Invalid battery replay record.")
    d = json.loads(replay_bytes(record["input"]))
    if not isinstance(d, dict) or d.get("schema") != 1 or d.get("kernel") != battery_replay_kernel_id():
        raise ValueError("Historical battery kernel differs or is unavailable.")
    policy = d["policy"]
    normalized = battery_replay_input(policy, policy, d["before"], d["assigned"], d["feeds"], d["readings"],
                                      d["clock"], d["sampled"], d["blocked"], BATTERY_REPLAY_EPOCH)
    if replay_bytes(normalized) != replay_bytes(d):
        raise ValueError("Invalid battery replay projection.")
    actual = update_battery_record(policy, policy, d["before"], set(d["assigned"]), set(d["feeds"]),
                                   d["readings"], d["clock"], d["sampled"], d["blocked"], BATTERY_REPLAY_EPOCH)
    expected = record["expected"]
    if replay_bytes(battery_record_projection(expected, BATTERY_REPLAY_EPOCH)) != replay_bytes(expected):
        raise ValueError("Invalid expected battery state.")
    projected = battery_record_projection(actual, BATTERY_REPLAY_EPOCH)
    return dict(match=replay_bytes(projected) == replay_bytes(expected),
                cutoff=projected.get("cutoff") if projected else None,
                positive_cutoff=projected.get("positive_cutoff") if projected else None,
                recovered=projected is None)


def replay_battery_observation(observation):
    block = observation.get("battery_replay")
    scope = "post-checkpoint-battery-retention"
    if block is None:
        return dict(scope=scope, status="unavailable", results={}, missing=[])
    if (not isinstance(block, dict) or set(block) != {"schema", "scope", "records", "missing"}
            or type(block["schema"]) is not int or block["schema"] != 1 or block["scope"] != scope
            or not isinstance(block["records"], dict) or not isinstance(block["missing"], list)
            or len(block["records"])+len(block["missing"]) > 32):
        raise ValueError("Invalid battery replay envelope.")
    missing = [replay_address(a) for a in block["missing"]]
    if len(set(missing)) != len(missing) or set(missing) & set(block["records"]):
        raise ValueError("Duplicate battery replay targets.")
    if set(observation.get("planned", {})) != set(missing) | set(block["records"]):
        raise ValueError("Battery replay targets differ from observation.")
    results = {replay_address(a): replay_battery_record(item) for a, item in block["records"].items()}
    status = ("mismatch" if any(not r["match"] for r in results.values()) else
              "partial" if missing else "matched")
    return dict(scope=scope, status=status, results=results, missing=missing)

# Checkpoint replay retains equality relationships rather than real boot IDs.
CLOCK_REPLAY_BOOT = "current-boot"


def clock_boot_alias(value, boot, old):
    if value is None:
        return None
    if not isinstance(value, str) or not value or len(value) > 128:
        raise ValueError("Invalid historical boot identity.")
    if value == boot:
        return CLOCK_REPLAY_BOOT
    if value == old:
        return "previous-boot"
    return "other-boot"


def clock_state_projection(state, boot, old, epoch):
    if not isinstance(state, dict):
        raise ValueError("Invalid clock checkpoint state.")
    records = state.get("battery_cutoffs", {})
    if not isinstance(records, dict) or len(records) > 32:
        raise ValueError("Too many retained clock records.")
    projected = dict(battery_cutoffs={replay_address(a): battery_record_projection(rec, epoch)
                                    for a, rec in records.items()})
    if any(rec is None for rec in projected["battery_cutoffs"].values()):
        raise ValueError("Invalid retained clock record.")
    if "battery_cutoff_boot" in state:
        projected["battery_cutoff_boot"] = clock_boot_alias(state["battery_cutoff_boot"], boot, old)
    if "battery_cutoff_checkpoint" in state:
        prior = state["battery_cutoff_checkpoint"]
        if not isinstance(prior, dict):
            raise ValueError("Invalid prior clock checkpoint.")
        item = {}
        if "boot" in prior:
            item["boot"] = clock_boot_alias(prior["boot"], boot, old)
        for key in ("mono", "wall"):
            if key in prior:
                item[key] = stage_number(prior[key], optional=True)
        if "reliable" in prior:
            if type(prior["reliable"]) is not bool:
                raise ValueError("Invalid clock reliability.")
            item["reliable"] = prior["reliable"]
        projected["battery_cutoff_checkpoint"] = item
    return projected


@functools.lru_cache(maxsize=1)
def clock_replay_kernel_id():
    return hashlib.sha256(inspect.getsource(checkpoint_battery_clock).encode()).hexdigest()


def clock_replay_input(c, state, boot, clock, wall):
    if not isinstance(boot, str) or not boot:
        raise ValueError("Missing current boot identity.")
    old = state.get("battery_cutoff_boot")
    before = clock_state_projection(state, boot, old, state.get("coordinator_epoch"))
    snapshot = dict(schema=1, kernel=clock_replay_kernel_id(),
                    policy={"poll": replay_number(c["poll"], 5, 60)},
                    clock=replay_time(clock), wall=stage_number(wall), before=before)
    if len(replay_bytes(snapshot)) > REPLAY_INPUT_LIMIT:
        raise ValueError("Clock replay input exceeds limit.")
    return snapshot


def attach_clock_replay(observation, captured):
    if not captured:
        return
    observation["clock_replay"] = captured
    if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
        observation.pop("clock_replay", None)


def replay_clock_observation(observation):
    scope = "battery-clock-checkpoint"
    block = observation.get("clock_replay")
    if block is None:
        return dict(scope=scope, status="unavailable")
    if not isinstance(block, dict) or set(block) != {"input", "expected"}:
        raise ValueError("Invalid historical clock envelope.")
    d = json.loads(replay_bytes(block["input"]))
    if not isinstance(d, dict) or d.get("schema") != 1 or d.get("kernel") != clock_replay_kernel_id():
        raise ValueError("Historical checkpoint kernel differs or is unavailable.")
    before = d["before"]
    old = before.get("battery_cutoff_boot")
    if old not in (None, CLOCK_REPLAY_BOOT, "previous-boot"):
        raise ValueError("Invalid prior boot alias.")
    state = dict(before, coordinator_epoch=BATTERY_REPLAY_EPOCH)
    canonical = clock_replay_input(d["policy"], state, CLOCK_REPLAY_BOOT, d["clock"], d["wall"])
    if replay_bytes(canonical) != replay_bytes(d):
        raise ValueError("Invalid clock replay projection.")
    checkpoint_battery_clock(d["policy"], state, CLOCK_REPLAY_BOOT, d["clock"], d["wall"])
    actual = clock_state_projection(state, CLOCK_REPLAY_BOOT, old, BATTERY_REPLAY_EPOCH)
    matched = replay_bytes(actual) == replay_bytes(block["expected"])
    return dict(scope=scope, status="matched" if matched else "mismatch",
                reboot=old not in (None, CLOCK_REPLAY_BOOT),
                reliable=actual["battery_cutoff_checkpoint"]["reliable"],
                cutoffs={a: {k: rec.get(k) for k in STAGE_RECORD_FIELDS}
                         for a, rec in actual["battery_cutoffs"].items()})

# Recorded gate outcomes, never a replay of locks or network operations.
ADMISSION_UNIT_OUTCOMES = ("busy-or-worker", "lease-unavailable", "coordinator-held", "admitted")
ADMISSION_STOP_OUTCOMES = ("earlier-busy", "controller-last")


def admission_trace_start(capture, config, targets, busy_stages, remote_planned):
    if capture is None:
        return
    try:
        capture.update(schema=1, targets=[replay_address(n["ip"]) for n in targets],
                       busy_stages=sorted(busy_stages), remote_planned=bool(remote_planned),
                       stages=[dict(stage=stage, units=[[replay_address(n["ip"]) for n in unit]
                                    for unit in automatic_units(config, members)])
                               for stage, members in stage_batches(config, targets)], events=[])
    except Exception:
        capture.clear()
        capture["invalid"] = True


def admission_trace_event(capture, stage, unit, outcome):
    if capture is None or capture.get("invalid"):
        return
    try:
        capture["events"].append(dict(stage=stage, members=[replay_address(n["ip"]) for n in unit],
                                      outcome=outcome))
        if len(capture["events"]) > 33:
            raise ValueError("Admission trace exceeds bound.")
    except Exception:
        capture.clear()
        capture["invalid"] = True


def admission_trace_finish(capture, admitted):
    if capture is None or capture.get("invalid"):
        return
    try:
        capture["expected"] = [replay_address(n["ip"]) for n in admitted]
        if len(replay_bytes(capture)) > 8192:
            raise ValueError("Admission trace exceeds bound.")
    except Exception:
        capture.clear()
        capture["invalid"] = True


def attach_admission_replay(observation, capture):
    if not isinstance(observation, dict) or not capture or capture.get("invalid"):
        return
    observation["admission_replay"] = capture
    if len(json.dumps(observation, allow_nan=False)) > REPLAY_OBSERVATION_LIMIT:
        observation.pop("admission_replay", None)


def replay_admission_observation(observation):
    scope = "admission-with-recorded-external-gates"
    block = observation.get("admission_replay")
    if block is None:
        return dict(scope=scope, status="unavailable")
    if (not isinstance(block, dict) or set(block) != {"schema", "targets", "busy_stages",
            "remote_planned", "stages", "events", "expected"}
            or type(block["schema"]) is not int or block["schema"] != 1
            or type(block["remote_planned"]) is not bool or len(replay_bytes(block)) > 8192):
        raise ValueError("Invalid admission replay envelope.")
    def addresses(values):
        if not isinstance(values, list) or len(values) > 32:
            raise ValueError("Invalid admission address list.")
        values = [replay_address(a) for a in values]
        if len(set(values)) != len(values):
            raise ValueError("Duplicate admission address.")
        return values
    targets = addresses(block["targets"])
    expected = addresses(block["expected"])
    if not targets or set(targets) != set(observation.get("planned", {})) or not set(expected) <= set(targets):
        raise ValueError("Admission targets differ from observation.")
    busy = block["busy_stages"]
    if (not isinstance(busy, list) or len(busy) > 9
            or any(type(s) is not int or not 1 <= s <= 9 for s in busy)
            or sorted(set(busy)) != busy):
        raise ValueError("Invalid busy stage inventory.")
    stages, events = block["stages"], block["events"]
    if not isinstance(stages, list) or not 1 <= len(stages) <= 9 or not isinstance(events, list) or len(events) > 33:
        raise ValueError("Invalid admission trace dimensions.")
    seen, prior_stage = [], 0
    for spec in stages:
        if not isinstance(spec, dict) or set(spec) != {"stage", "units"}:
            raise ValueError("Invalid admission stage.")
        stage = replay_number(spec["stage"], 1, 9)
        if stage <= prior_stage or not isinstance(spec["units"], list) or not 1 <= len(spec["units"]) <= 32:
            raise ValueError("Invalid admission stage order.")
        prior_stage = stage
        for unit in spec["units"]:
            unit = addresses(unit)
            if not unit:
                raise ValueError("Empty admission unit.")
            seen.extend(unit)
    if len(seen) != len(targets) or set(seen) != set(targets):
        raise ValueError("Admission unit inventory differs.")
    if block["remote_planned"] != any(s["stage"] != 9 for s in stages):
        raise ValueError("Invalid controller-last gate.")
    selected, index = set(), 0
    def event(stage, members, allowed):
        nonlocal index
        if index >= len(events):
            raise ValueError("Incomplete admission trace.")
        row = events[index]
        index += 1
        if (not isinstance(row, dict) or set(row) != {"stage", "members", "outcome"}
                or row["stage"] != stage or row["members"] != members or row["outcome"] not in allowed):
            raise ValueError("Admission gate order or outcome differs.")
        return row["outcome"]
    for spec in stages:
        stage = spec["stage"]
        if any(s < stage for s in busy):
            event(stage, [], ("earlier-busy",))
            break
        if stage == 9 and (block["remote_planned"] or selected):
            event(stage, [], ("controller-last",))
            break
        deferred = False
        for unit in spec["units"]:
            outcome = event(stage, unit, ADMISSION_UNIT_OUTCOMES)
            if outcome == "admitted":
                selected.update(unit)
            else:
                deferred = True
        if deferred:
            break
    if index != len(events):
        raise ValueError("Unexpected admission events after stage hold.")
    actual = [a for a in targets if a in selected]
    return dict(scope=scope, status="matched" if actual == expected else "mismatch",
                admitted=actual, deferred=[a for a in targets if a not in selected], events=events)


# Replay delivery classification from bounded closed categories. No raw SSH
# text, receiver enrollment identity or physical shutdown claim is exported.
DELIVERY_REPLAY_STATES = ("accepted", "readiness_failed", "not_sent", "expired",
                          "preflight_failed", "guest_barrier_failed", "uncertain", "dispatching")


def delivery_replay_evidence(record):
    try:
        delivery = record.get("delivery", {})
        if not isinstance(delivery, dict) or not 1 <= len(delivery) <= 32:
            return None
        results = record.get("results")
        answers = {}
        if isinstance(results, (list, tuple)):
            for item in results:
                if isinstance(item, (list, tuple)) and len(item) == 2 and isinstance(item[0], str) and item[0] in delivery:
                    count, category = answers.get(item[0], (0, "uncertain"))
                    answers[item[0]] = (min(2, count+1), delivery_status(item[1]) if count == 0 else "uncertain")
        rows = {}
        for address, target in delivery.items():
            state = target["state"]
            if state not in DELIVERY_REPLAY_STATES:
                raise ValueError("Unknown delivery state.")
            count, category = answers.get(address, (0, "uncertain"))
            rows[replay_address(address)] = dict(answer_count=count, category=category,
                recorded_state=state, attempt=replay_number(target["attempt"], 1, 2))
        return dict(schema=1, rows=rows)
    except Exception:
        return None


def replay_delivery_evidence(evidence, delivery=None, admission=None):
    scope = "recorded-delivery-classification"
    if evidence is None:
        return dict(scope=scope, status="unavailable")
    if (not isinstance(evidence, dict) or set(evidence) != {"schema", "rows"}
            or type(evidence["schema"]) is not int or evidence["schema"] != 1
            or not isinstance(evidence["rows"], dict) or not 1 <= len(evidence["rows"]) <= 32):
        raise ValueError("Invalid delivery replay envelope.")
    results = {}
    for address, row in evidence["rows"].items():
        replay_address(address)
        if (not isinstance(row, dict) or set(row) != {"answer_count", "category", "recorded_state", "attempt"}
                or row["category"] not in DELIVERY_REPLAY_STATES[:-1] or row["recorded_state"] not in DELIVERY_REPLAY_STATES):
            raise ValueError("Invalid delivery replay row.")
        count = replay_number(row["answer_count"], 0, 2)
        attempt = replay_number(row["attempt"], 1, 2)
        if count != 1 and row["category"] != "uncertain":
            raise ValueError("Nonunique answer cannot supply delivery evidence.")
        recorded = row["recorded_state"]
        actual = row["category"] if count == 1 else "uncertain"
        match = recorded == actual if recorded != "dispatching" else None
        if delivery is not None:
            item = delivery.get(address, {})
            if item.get("state") != recorded or item.get("attempt") != attempt:
                match = False
        results[address] = dict(state=actual, recorded=recorded, attempt=attempt,
                                match=match, physical_poweroff_verified=False)
    if delivery is not None and set(delivery) != set(results):
        raise ValueError("Delivery targets differ from record.")
    if admission and admission.get("status") == "matched" and set(admission["admitted"]) != set(results):
        raise ValueError("Delivery targets differ from admitted targets.")
    status = ("mismatch" if any(r["match"] is False for r in results.values()) else
              "pending" if any(r["match"] is None for r in results.values()) else "matched")
    return dict(scope=scope, status=status, results=results)
# END MODULE historical_replay.py


# BEGIN MODULE state.py
import json
import os
import tempfile


def load_incident(directory):
    p = directory / "incident.json"
    if not p.exists():
        return {"history": {}, "sent": None}
    s = json.loads(p.read_text())
    if not isinstance(s, dict) or not isinstance(s.get("history"), dict) or "sent" not in s:
        raise RuntimeError("Invalid incident state; inspect before restarting.")
    return s


def persist_json(directory, s, filename="incident.json"):
    p = directory / filename
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".incident-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(s, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
        dirfd = os.open(directory, os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
# END MODULE state.py


def read_state():
    return load_incident(STATE)


def save_state(s, filename="incident.json"):
    return persist_json(STATE, s, filename)





def simulation_report(policy, scenario, charge=25, runtime=8):
    # Only synthetic addresses and a fake transport. No config/state writes,
    # real SSH, SNMP, subprocesses, or global monkeypatches.
    from threading import Lock

    c = {k: int(policy[k]) for k in ("poll", "charge", "runtime", "confirm", "loss_timeout")}
    c["nodes"] = [
        {"ip": "192.0.2.11", "local": False},
        {"ip": "192.0.2.12", "local": False},
        {"ip": "192.0.2.13", "local": True},
    ]
    normal = dict(source=3, battery_status=2, charge=100, runtime=120, seconds=0)
    high = dict(source=5, battery_status=2, charge=100, runtime=121, seconds=30)
    # Strictly above policy, including a configured 100% threshold, is
    # impossible at that boundary. Use utility or report a skipped scenario.
    low = dict(high, charge=c["charge"], runtime=c["runtime"])
    n = c["confirm"]
    base = 1000
    poll = c["poll"]
    cases = {
        "normal": ([dict(normal, charge=0)] * n, False, "cluster"),
        "battery": ([dict(high, charge=c["charge"])] * n, True, "cluster"),
        "runtime": ([dict(high, runtime=c["runtime"])] * n, True, "cluster"),
        "emergency": ([dict(high, battery_status=3)], True, "cluster"),
        "short": ([low] * (n - 1) + [normal], False, "cluster"),
        "recovery": ([low] * (n - 1) + [normal] + [low] * (n - 1), False, "cluster"),
        "duplicate": ([low] * (n + 2), True, "cluster"),
        "offline": ([low] * n, True, "cluster"),
        "wrong_ack": ([low] * n, True, "cluster"),
        "ups_only": ([low] * (n + 2), False, "ups"),
        "invalid": ([dict(high, charge=101)] * n, False, "cluster"),
        "outage": ([high] * n, c["charge"] == 100, "cluster"),
        "loss": ([high, high, None], bool(c["loss_timeout"]), "cluster"),
        "custom": (
            [dict(high, charge=charge, runtime=runtime)] * n,
            charge <= c["charge"] or runtime <= c["runtime"],
            "cluster",
        ),
    }
    if scenario not in cases:
        fail("Unknown test scenario.")
    readings, expected, mode = cases[scenario]
    if scenario == "loss" and c["charge"] == 100:
        return {
            "scenario": scenario,
            "status": "SKIP",
            "events": ["100% charge threshold can trigger before loss is isolated."],
        }
    state = {"history": {}, "sent": None}
    events = []
    dispatches = []
    calls = []
    lock = Lock()

    def fake_send(node):
        with lock:
            calls.append(node["ip"])
        if scenario in ("offline", "wrong_ack") and node["ip"] == "192.0.2.11":
            return "UNCONFIRMED"
        return "ACCEPTED"

    for index, r in enumerate(readings):
        now = base + index * poll
        if scenario == "loss" and r is None:
            now = base + poll + max(poll, c["loss_timeout"])
        if r is not None:
            try:
                r = validate_reading(dict(r))
            except RuntimeError:
                events.append("Invalid reading rejected")
                r = None
        reasons = incident_step(c, state, [("192.0.2.20", r)], now, mode)
        events.append(
            "Reading "
            + str(index + 1)
            + ": "
            + ("; ".join(reasons) if reasons else "no new shutdown incident")
        )
        if reasons:
            results = live_dispatch(c, fake_send)
            state["sent"] = {"mode": "test", "results": results, "at": now}
            dispatches.append(results)
            events.extend("SIMULATED " + a + " " + status for a, status in results)
    ok = len(dispatches) == int(expected)
    if dispatches:
        expected_results = ["ACCEPTED"] * 3
        if scenario in ("offline", "wrong_ack"):
            expected_results[0] = "UNCONFIRMED"
        ok = ok and [x[1] for x in dispatches[0]] == expected_results
        ok = ok and len(calls) == 3 and calls[-1] == "192.0.2.13"
    else:
        ok = ok and not calls
    events.append("Simulated dispatches: " + str(len(dispatches)) + "; expected: " + str(int(expected)))
    events.append("No physical network requests or production state writes.")
    return {"scenario": scenario, "status": "PASS" if ok else "FAIL", "events": events}


# BEGIN MODULE scoped_planner.py
def scoped_plan(c, state, readings, clock, recovery_blocked=False, replay_capture=None, planner_capture=None):
    # Independent durable intent per address; prior global intent is inherited
    # conservatively. Reconfiguration/restart never clears an unrecovered latch.
    by_address = dict(readings)
    readings = [(u["ip"], by_address.get(u["ip"])) for u in c["ups"]]
    scopes = state.setdefault("node_scopes", {})
    previous = state.get("sent")
    # Runtime passes affected addresses; retain the bool contract for pure simulations.
    def blocked(address):
        return recovery_blocked if isinstance(recovery_blocked, bool) else address in recovery_blocked
    authorization = c["authorization"]
    targets, reasons = [], []
    attempts = {}
    known_records = {r.get("incident_id"): r for r in state.get("incidents", [])
                     if isinstance(r, dict) and r.get("incident_id")}
    external_controller = not any(n.get("local") for n in c["nodes"])
    triggered_groups = set()
    selected_groups = []
    for n in c["nodes"]:
        address = n["ip"]
        inherited=previous
        if isinstance(previous,dict) and isinstance(previous.get("delivery"),dict) and address not in previous["delivery"]:
            inherited=None
        ns = scopes.setdefault(address, dict(history={}, sent=inherited, recovery=0))
        if ns.get("authorization") != authorization:
            ns.update(history={}, recovery=0, recovery_since=None, recovery_last=None,
                      authorization=authorization, retry_blocked=True)
        policy, selected = node_policy(c, n)
        relevant = [(a, r) for a, r in readings if not selected or a in selected]
        snapshot = None
        if replay_capture is not None:
            try:
                snapshot = capture_replay_input(policy, ns, relevant, clock, blocked(address))
            except Exception:
                # Diagnostic capture must never change the decision path.
                pass
        trips = incident_step(policy, ns, relevant, clock, "cluster", blocked(address), allow_latched=True)
        if snapshot is not None:
            try:
                replay_capture[address] = capture_replay_result(snapshot, trips, ns)
            except Exception:
                pass
        disabled = n.get("policy_mode", "global") == "disabled"
        name = n.get("cluster", "")
        coordinated = bool(name and cluster_mode(c, name) == "coordinated")
        latched = ns["sent"] is not None
        retry_blocked = bool(ns.get("retry_blocked"))
        budget, retry_ok = None, False
        if trips and not disabled and latched:
            # Keep the original runtime and retry evidence checks and their
            # short-circuit ordering. Record only their bounded outputs.
            ref = ns["sent"]
            prior = known_records.get(ref.get("incident_id")) if isinstance(ref, dict) else None
            budget = runtime_budget(c, [n], relevant, 60)
            if not (coordinated or not external_controller or retry_blocked
                    or budget is None or budget < 45):
                retry_ok = retryable_readiness(prior, n, clock, state.get("clock_boot_id"))
        gates = [bool(trips), disabled, coordinated, latched, external_controller,
                 retry_blocked, budget, bool(retry_ok)]
        choice = planner_node_choice(*gates)
        record_planner_trace(planner_capture, "nodes",
                             lambda: planner_trace_node(address, name, gates, choice))
        if choice in ("none", "hold"):
            continue
        if choice == "retry":
            attempts[address] = 2
        if choice == "group":
            triggered_groups.add(name)
        else:
            targets.append(n)
        reasons.extend(address + " via " + reason for reason in trips)
    cluster_scopes = state.setdefault("cluster_scopes", {})
    for name in c.get("clusters", {}):
        if cluster_mode(c, name) != "coordinated":
            continue
        members = [n for n in c["nodes"] if n.get("cluster") == name]
        if not members:
            continue
        group_state = cluster_scopes.setdefault(name, dict(sent=None, recovery=0))
        member_latched = any(scopes[n["ip"]]["sent"] is not None for n in members)
        selected = [node_policy(c, n)[1] for n in members]
        relevant = [r for a, r in readings if any(not ips or a in ips for ips in selected)]
        restored = bool(relevant) and all(utility_reading(r) for r in relevant)
        group_blocked = any(blocked(n["ip"]) for n in members)
        before = dict(group_state) if planner_capture is not None else None
        choice = planner_group_choice(c, group_state, name in triggered_groups,
                                      member_latched, restored, group_blocked, clock)
        record_planner_trace(planner_capture, "groups", lambda: planner_trace_group(
            name, [n["ip"] for n in members], c, before, restored, group_blocked, clock, choice))
        if choice == "select":
            targets.extend(members)
            selected_groups.append(name)
        elif choice == "hold":
            for n in members:
                if scopes[n["ip"]]["sent"] is None:
                    scopes[n["ip"]]["sent"] = True
    finish_planner_trace(planner_capture, targets, attempts, selected_groups)
    return targets, reasons, attempts, selected_groups, readings
# END MODULE scoped_planner.py

# BEGIN MODULE simulator.py
"""Synthetic timeline using the shared, side-effect-free scoped planner."""

SIMULATION_OUTCOMES = ("accepted", "readiness_failed", "uncertain", "expired", "preflight_failed", "guest_barrier_failed")


def simulate_topology(config, phases):
    """Predict shutdown intent with optional explicit synthetic outcomes.

    No live SSH/SNMP, subprocesses, state files, clock or global monkeypatches.
    """
    if not 1 <= len(phases) <= 12:
        raise ValueError("Use one to twelve simulation phases.")
    addresses = {u["ip"] for u in config["ups"]}
    if not addresses or not config["nodes"] or len(addresses)>20 or len(config["nodes"])>32:
        raise ValueError("Configure UPS devices and nodes before simulating.")
    c = dict(config, authorization="simulation")
    poll = c["poll"]
    if type(poll) is not int or not 5 <= poll <= 60:
        raise ValueError("Invalid simulation poll.")
    targets_known = {n["ip"] for n in config["nodes"]}
    # Validate all inputs before evaluating any phase.
    for phase in phases:
        if (not isinstance(phase,dict) or not {"duration","charge","runtime","feeds"} <= set(phase) <= {"duration","charge","runtime","feeds","outcomes"}
                or type(phase["duration"]) is not int or not 5<=phase["duration"]<=3600
                or type(phase["charge"]) is not int or not 0<=phase["charge"]<=100
                or type(phase["runtime"]) is not int or not 0<=phase["runtime"]<=10080
                or not isinstance(phase["feeds"],dict) or set(phase["feeds"])!=addresses
                or any(v not in ("utility","battery","low","unknown") for v in phase["feeds"].values())):
            raise ValueError("Invalid simulated phase.")
        outcomes = phase.get("outcomes", {})
        if (not isinstance(outcomes,dict) or not set(outcomes) <= targets_known
                or any(value not in SIMULATION_OUTCOMES for value in outcomes.values())):
            raise ValueError("Invalid simulated delivery outcome.")
    battery_since = {}
    state = {"history":{}, "sent":None}
    elapsed = 0
    events = ["SIMULATION ONLY — starts with a fresh incident state; delivery outcomes are injected, not observed.",
              "Actual receiver timing, guest barriers, quorum, runtime reserve and deadlines are not simulated. Every injected result holds the scope until simulated recovery; automatic retry timing is deliberately not modeled."]
    count = 0
    for index, phase in enumerate(phases,1):
        ticks = (phase["duration"]+poll-1)//poll
        events.append("Phase "+str(index)+" at +"+str(elapsed)+"s · "+", ".join(a+"="+v for a,v in sorted(phase["feeds"].items())))
        for tick in range(ticks):
            readings=[]
            for address, source in sorted(phase["feeds"].items()):
                r = None
                if source == "utility":
                    battery_since.pop(address, None)
                elif source == "unknown":
                    # Unknown does not prove recovery or reset the outage clock.
                    pass
                else:
                    battery_since.setdefault(address, elapsed)
                if source != "unknown":
                    r = dict(source=3 if source=="utility" else 5, seconds=0 if source=="utility" else elapsed-battery_since[address],
                             battery_status=3 if source=="low" else 2,
                             charge=100 if source=="utility" else phase["charge"],
                             runtime=120 if source=="utility" else phase["runtime"])
                readings.append((address,r))
            prior = {a for a,n in state.get("node_scopes",{}).items() if n["sent"] is not None}
            targets,reasons,attempts,groups,_ = scoped_plan(c,state,readings,elapsed)
            current = {a for a,n in state["node_scopes"].items() if n["sent"] is not None}
            recovered = sorted(prior-current)
            if recovered and len(events)<96:
                events.append("+"+str(elapsed)+"s · rearmed: "+", ".join(recovered))
            if targets:
                count += 1
                if len(events)<96:
                    events.append("+"+str(elapsed)+"s · planned shutdown batch "+str(count))
                    for stage,nodes in stage_batches(c,targets):
                        if len(events)<96:
                            events.append("Stage "+str(stage)+": "+", ".join(n["ip"] for n in nodes))
                    if reasons and len(events)<96:
                        events.append("Trigger: "+"; ".join(reasons)[:600])
                for n in targets:
                    address=n["ip"]
                    outcome=phase.get("outcomes",{}).get(address,"accepted")
                    if len(events)<96:
                        events.append("Synthetic delivery "+address+": "+outcome.replace("_"," ")+" (not physical evidence)")
                    state["node_scopes"][address]["sent"]=True
                for name in groups:
                    state["cluster_scopes"][name]["sent"]=True
            elapsed += poll
    events.append("Total simulated shutdown batches: "+str(count)+" · elapsed "+str(elapsed)+"s (rounded to poll intervals).")
    return dict(scenario="Configured topology timeline",status="SIMULATED",events=events)
# END MODULE simulator.py


def monitor():
    c = json.loads((CFG / "config.json").read_text())
    if not c.get("monitor_enabled", True) or not c["ups"]:
        fail("Monitoring disabled or no UPS configured.")
    number(c["poll"], 5, 60)
    for u in c["ups"]:
        validate_ups_endpoint(u)
    armed = c.get("protection") is True and bool(c.get("authorization"))
    if armed:
        validate(c)
        targets = protection_targets(c)
        if not targets or any(not n.get("hostkey") or n.get("receiver") != "live" for n in targets):
            fail("No automatic targets or unverified shutdown receiver.")
    import fcntl

    with open(STATE / "monitor.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        release_incident_reserve(c["nodes"])
        started=runtime_monotonic()
        reconcile_automatic_startup()
        reconcile_manual_startup()
        elapsed=runtime_monotonic()-started
        LOG.info("Startup evidence reconciliation completed in %.3f seconds",elapsed)
        try:
            save_state(dict(generation=c.get("generation"),boot_id=coordinator_boot(),
                            at=runtime_wall(),elapsed_ms=round(elapsed*1000)),"startup-status.json")
        except (OSError,ValueError,RuntimeError):
            LOG.warning("Optional startup timing report unavailable.")
        monitor_loop(c, armed)




# BEGIN MODULE health.py
def health_snapshot(config, verify, cluster_check, targets, parallel, now):
    """Read-only checks. No credentials or raw transport output enter the report."""
    nodes = config["nodes"]
    statuses = parallel(nodes, verify)
    node_status = {n["ip"]: status if status in ("live", "legacy", "unverified") else "unverified"
                   for n, status in zip(nodes, statuses)}
    target_ips = {n["ip"] for n in targets}
    clusters = {}
    for name, spec in config.get("clusters", {}).items():
        if isinstance(spec, dict) and spec.get("mode") == "coordinated":
            members = [n for n in nodes if n.get("cluster") == name]
            if any(n["ip"] in target_ips for n in members):
                clusters[name] = bool(cluster_check(config, name, members))
    return dict(at=now(), revision=config.get("revision"), nodes=node_status, clusters=clusters,
                targets=sorted(target_ips), ok=bool(target_ips)
                and all(node_status.get(a) == "live" for a in target_ips) and all(clusters.values()))
# END MODULE health.py


def verify_scheduled_receiver(n):
    status = verify_node(n)
    if n.get("hostkey") and status == "unverified":
        # Bounded retry on the maintenance executor, never the shutdown loop.
        runtime_sleep(2)
        status = verify_node(n)
    return status


def scheduled_health(config):
    try:
        data = health_snapshot(config, verify_scheduled_receiver, cluster_preflight, protection_targets(config), parallel, runtime_wall)
        save_state(data, "health.json")
    except Exception:
        LOG.warning("Scheduled receiver health check failed")


# BEGIN MODULE electrical_telemetry.py
"""Optional electrical telemetry primitives; no installed polling or dispatch.

RFC1628 output true power is watts, output current is tenths of RMS amps.
Only measured complete output-line inventories produce an aggregate.
No outlet-group or per-feed measurements are inferred.
"""
from fractions import Fraction

PREFIX = ".1.3.6.1.2.1.33.1."
MAX_LINES = 16
MAX_WATTS = 10000000
MAX_SAMPLES = 20 * 14 * 24 * 60 * 12
OUTPUT_LINES_OID = PREFIX + "4.3.0"
OUTPUT_FREQUENCY_OID = PREFIX + "4.2.0"


def line_count(value):
    if type(value) is not int or not 1 <= value <= MAX_LINES:
        raise ValueError("Unsupported output line inventory.")
    return value


def output_line_oids(count):
    count = line_count(count)
    return [PREFIX + f"4.4.1.{field}.{index}"
            for index in range(1, count+1) for field in (2, 3, 4, 5)]


def bounded(value, maximum):
    return value if type(value) is int and 0 <= value <= maximum else None


def decode_output(count, values, frequency=None):
    count = line_count(count)
    if not isinstance(values, (list,tuple)) or len(values) != count*4:
        raise ValueError("Incomplete output line inventory.")
    lines=[]
    for index in range(count):
        voltage,current,watts,load=values[4*index:4*index+4]
        lines.append(dict(line=index+1, voltage_v=bounded(voltage,1000),
                          current_deci_a=bounded(current,100000),
                          true_watts=bounded(watts,MAX_WATTS),
                          load_percent=bounded(load,200)))
    watts=[row["true_watts"] for row in lines]
    total=sum(watts) if all(v is not None for v in watts) else None
    if total is not None and total>MAX_WATTS:
        total=None
    return dict(schema=1, output_true_watts=total, output_frequency_deci_hz=bounded(frequency,1000),
                lines=lines, outlet_groups=None, diagnostic_only=True)


def read_output_candidate(read_scalar, read_batch):
    """Bounded read-only callback contract; recheck line count after sampling."""
    count=line_count(read_scalar(OUTPUT_LINES_OID))
    values=read_batch(output_line_oids(count))
    if line_count(read_scalar(OUTPUT_LINES_OID))!=count:
        raise ValueError("Output line inventory changed during sampling.")
    try:
        frequency=read_scalar(OUTPUT_FREQUENCY_OID)
    except (RuntimeError,OSError,ValueError):
        frequency=None
    return decode_output(count,values,frequency)


def power_intervals(samples, start, end, max_gap=90):
    """Integrate only adjacent valid samples within a bounded gap.

    Input: strictly increasing (integer UTC epoch seconds, measured watts or
    None) pairs for ONE UPS and generation. Include adjacent boundary samples
    when available. No interpolation over missing rows or unobserved gaps.
    Results are exact rational watt-seconds and covered seconds.
    """
    if (type(start) is not int or type(end) is not int or not 0<=start<end<2**53
            or end-start>14*86400 or type(max_gap) is not int or not 1<=max_gap<=180):
        raise ValueError("Invalid bounded energy interval.")
    previous=None
    count=0
    energy=Fraction(0)
    covered=0
    peak=None
    for sample in samples:
        count+=1
        if count>MAX_SAMPLES or not isinstance(sample,(tuple,list)) or len(sample)!=2:
            raise ValueError("Invalid bounded sample stream.")
        at,watts=sample
        if type(at) is not int or not 0<=at<2**53 or (previous is not None and at<=previous[0]):
            raise ValueError("Nonmonotonic or duplicate power timestamp.")
        watts=bounded(watts,MAX_WATTS)
        if watts is not None and start<=at<end:
            peak=watts if peak is None else max(peak,watts)
        if previous is not None:
            before,old=previous
            delta=at-before
            lo,hi=max(start,before),min(end,at)
            if lo<hi and delta<=max_gap and old is not None and watts is not None:
                w0=Fraction(old)+Fraction((watts-old)*(lo-before),delta)
                w1=Fraction(old)+Fraction((watts-old)*(hi-before),delta)
                energy+=(w0+w1)*Fraction(hi-lo,2)
                covered+=hi-lo
        previous=at,watts
    return dict(watt_seconds=energy,covered_seconds=covered,window_seconds=end-start,peak_sample_watts=peak)


def summarize_power(samples,start,end,max_gap=90):
    result=power_intervals(samples,start,end,max_gap)
    covered=result["covered_seconds"]
    seconds=result["window_seconds"]
    return dict(output_kwh=float(result["watt_seconds"]/3600000) if covered else None,
                covered_seconds=covered,window_seconds=seconds,coverage=covered/seconds,
                peak_sample_watts=result["peak_sample_watts"],method="bounded-trapezoidal-estimate",
                full_window=covered==seconds)


def aggregate_aligned_output(inventory, readings):
    """Sum simultaneous complete UPS output samples, NOT facility consumption.

    Cascaded or shared loads can double-count power. Caller must establish
    independent measurement scope; no aggregate is returned for missing units.
    """
    if (not isinstance(inventory,list) or not 1<=len(inventory)<=20
            or any(not isinstance(a,str) or not a for a in inventory)
            or len(set(inventory))!=len(inventory) or not isinstance(readings,dict)
            or set(readings)!=set(inventory)):
        raise ValueError("Invalid aligned measurement inventory.")
    values=[bounded(readings[a],MAX_WATTS) for a in inventory]
    return sum(values) if all(v is not None for v in values) else None

# Pure graph helpers only. Integration must reuse the existing HistoryStore
# and HistoryWriter; no parallel database or polling service is authorized.
ELECTRICAL_RETENTION = 14 * 86400
ELECTRICAL_SLOT_SECONDS = 30

ELECTRICAL_GRAPH_MAX_POINTS=720
ELECTRICAL_GRAPH_MAX_ROWS=ELECTRICAL_RETENTION*4//17+17


def validate_graph_window(start,end,bucket_seconds,max_gap):
    if (type(start) is not int or type(end) is not int or not 0<=start<end<2**53
            or end-start>ELECTRICAL_RETENTION or type(max_gap) is not int
            or not 1<=max_gap<=180):
        raise ValueError("Invalid electrical graph window.")
    duration=end-start
    if bucket_seconds is None:
        minimum=(duration+ELECTRICAL_GRAPH_MAX_POINTS-1)//ELECTRICAL_GRAPH_MAX_POINTS
        bucket_seconds=max(30,((minimum+29)//30)*30)
    if (type(bucket_seconds) is not int or not 30<=bucket_seconds<=ELECTRICAL_RETENTION
            or (duration+bucket_seconds-1)//bucket_seconds>ELECTRICAL_GRAPH_MAX_POINTS):
        raise ValueError("Electrical graph point budget exceeded.")
    return bucket_seconds


def power_graph(samples,start,end,*,bucket_seconds=None,max_gap=90,session_boundaries=False):
    """One bounded streaming pass. Buckets expose coverage and sample extrema.

    A partially covered bucket never claims a continuous line. Its mean is
    over covered seconds only, not the full requested bucket duration.
    """
    width=validate_graph_window(start,end,bucket_seconds,max_gap)
    bins=[dict(start=lo,end=min(end,lo+width),energy=Fraction(0),covered=0,
               minimum=None,maximum=None,samples=0,missing=0)
          for lo in range(start,end,width)]
    previous=None
    count=0
    for sample in samples:
        count+=1
        if count>ELECTRICAL_GRAPH_MAX_ROWS or not isinstance(sample,(list,tuple)) or len(sample)!=(3 if session_boundaries else 2):
            raise ValueError("Electrical graph sample budget exceeded.")
        at,watts=sample[:2]
        session=sample[2] if session_boundaries else None
        if type(at) is not int or not 0<=at<2**53 or (previous is not None and at<=previous[0]):
            raise ValueError("Invalid electrical graph sample order.")
        watts=bounded(watts,MAX_WATTS)
        if start<=at<end:
            row=bins[(at-start)//width]
            if watts is None:
                row["missing"]+=1
            else:
                row["samples"]+=1
                row["minimum"]=watts if row["minimum"] is None else min(row["minimum"],watts)
                row["maximum"]=watts if row["maximum"] is None else max(row["maximum"],watts)
        if previous is not None:
            before,old,prior_session=previous
            delta=at-before
            lo,hi=max(start,before),min(end,at)
            if lo<hi and delta<=max_gap and old is not None and watts is not None and session==prior_session:
                while lo<hi:
                    row=bins[(lo-start)//width]
                    stop=min(hi,row["end"])
                    # Preserve exact trapezoidal arithmetic while avoiding
                    # unnecessary Fraction allocations for complete segments
                    # and flat power (the normal repeated-measurement case).
                    if old == watts:
                        row["energy"] += old*(stop-lo)
                    elif lo == before and stop == at:
                        row["energy"] += Fraction((old+watts)*delta,2)
                    else:
                        w0=Fraction(old)+Fraction((watts-old)*(lo-before),delta)
                        w1=Fraction(old)+Fraction((watts-old)*(stop-before),delta)
                        row["energy"]+=(w0+w1)*Fraction(stop-lo,2)
                    row["covered"]+=stop-lo
                    lo=stop
        previous=at,watts,session
    points=[]
    total_energy=Fraction(0)
    total_covered=0
    for row in bins:
        covered=row["covered"]
        duration=row["end"]-row["start"]
        total_energy+=row["energy"]
        total_covered+=covered
        points.append(dict(start=row["start"],end=row["end"],covered_seconds=covered,
                           average_watts=float(row["energy"]/covered) if covered else None,
                           output_kwh=float(row["energy"]/3600000) if covered else None,
                           minimum_sample_watts=row["minimum"],maximum_sample_watts=row["maximum"],
                           valid_samples=row["samples"],missing_samples=row["missing"],
                           continuous=covered==duration))
    return dict(schema=1,start=start,end=end,bucket_seconds=width,
                output_kwh=float(total_energy/3600000) if total_covered else None,
                covered_seconds=total_covered,window_seconds=end-start,
                coverage=total_covered/(end-start),points=points,
                method="bounded-trapezoidal-estimate")


def electrical_graph_csv(graph):
    """Bounded export of this graph only; no raw secrets or configuration."""
    import csv
    import io
    fields=("start","end","covered_seconds","average_watts","output_kwh",
            "minimum_sample_watts","maximum_sample_watts","valid_samples","missing_samples","continuous")
    points=graph["points"]
    if not isinstance(points,list) or not 1<=len(points)<=ELECTRICAL_GRAPH_MAX_POINTS:
        raise ValueError("Electrical graph export point budget exceeded.")
    stream=io.StringIO(newline="")
    writer=csv.writer(stream,lineterminator="\n")
    writer.writerow(fields)
    for row in points:
        if not isinstance(row,dict) or set(row)!=set(fields):
            raise ValueError("Invalid electrical graph export row.")
        values=[row[k] for k in fields]
        if any(v is not None and type(v) not in (int,float,bool) for v in values):
            raise ValueError("Invalid electrical graph export value.")
        writer.writerow(values)
    return stream.getvalue()
# END MODULE electrical_telemetry.py
# BEGIN MODULE history.py
"""Bounded optional history. No network or shutdown commands."""
import ipaddress
import itertools
import os
import queue
import re
import sqlite3
import threading
import time

HISTORY_MAX_ROWS = 6000000
HISTORY_MAX_BYTES = 1024 * 1024 * 1024
HISTORY_BASELINE_DAYS = 14
HISTORY_BASELINE_UPS = 20
# Optional telemetry must yield well before emergency incident storage does.
HISTORY_MIN_FREE_BYTES = 256 * 1024 * 1024
HISTORY_MIN_FREE_INODES = 512
HISTORY_INTERVAL = 60
HISTORY_WINDOWS = (1, 6, 24, 168, 336, 720, 2160)
HISTORY_POINTS = 720
HISTORY_ELECTRICAL_SECONDS = 14 * 86400
# Fastest existing battery period is 4.25 seconds (17/4). Integer
# timestamps can round down and a small boundary allowance is intentional.
HISTORY_ELECTRICAL_BUDGET_SECONDS = 1.5


def history_sample(address, reading, stamp, validate, metrics=None):
    address = str(ipaddress.IPv4Address(address))
    at = int(stamp)
    if not 0 <= at < 2**53:
        raise ValueError("Invalid sample time.")
    try:
        r = validate(reading)
    except (RuntimeError, ValueError, TypeError, KeyError):
        return at, address, "unknown", None, None, None, None
    source = "utility" if r["source"] == 3 else "battery" if r["source"] == 5 else "other"
    metrics = metrics if isinstance(metrics, dict) else {}
    load, voltage = metrics.get("load"), metrics.get("input_voltage")
    return (at, address, source, r["charge"], r["runtime"],
            load if type(load) is int and 0 <= load <= 200 else None,
            voltage if type(voltage) is int and 0 <= voltage <= 1000 else None)


def history_power_fields(row, metrics, context):
    # Separate asynchronous metric observation time from the main poll time.
    if row[2] == "unknown" or not isinstance(metrics, dict) or context is None:
        return (None, None, None)
    observed, session = context
    watts = metrics.get("output_watts")
    if (type(watts) is not int or not 0 <= watts <= 10000000
            or type(observed) is not int or not 0 <= row[0] - observed <= 90
            or not isinstance(session, str) or not re.fullmatch(r"[0-9a-f]{32}", session)):
        return (None, None, None)
    return watts, observed, session


def history_voltage_fields(row, metrics, context):
    # Only fresh independently observed electrical telemetry is retained.
    if row[2] == "unknown" or not isinstance(metrics, dict) or context is None:
        return (None, None, None)
    observed, session = context
    voltage = metrics.get("output_voltage")
    if (type(voltage) is not int or not 0 <= voltage <= 1000
            or type(observed) is not int or not 0 <= row[0] - observed <= 90
            or not isinstance(session, str) or not re.fullmatch(r"[0-9a-f]{32}", session)):
        return (None, None, None)
    return voltage, observed, session


def history_power_max_rows(start, end):
    return (end-start)*4//17+17


def history_power_stream(rows, start, end, deadline):
    """Deduplicate reused metric snapshots; break missing/session intervals."""
    last, prior_value, prior_session = -1, None, None
    max_rows = history_power_max_rows(start,end)
    for index, (at, watts, observed, session) in enumerate(rows):
        if index >= max_rows or index % 256 == 0 and time.monotonic() >= deadline:
            raise ValueError("Electrical history budget exceeded.")
        # The metrics worker publishes at most once per 30 seconds; the
        # fast battery poll often reuses the same already-validated observation.
        # Recheck its timestamp bounds (a stale reuse still breaks coverage).
        if (prior_value is not None and type(watts) is int and watts == prior_value
                and type(observed) is int and observed == last
                and isinstance(session, str) and session == prior_session
                and 0 <= at-observed <= 90):
            continue
        valid = (type(watts) is int and 0 <= watts <= 10000000
                 and type(observed) is int and start <= observed <= min(at, end)
                 and at-observed <= 90 and isinstance(session, str)
                 and re.fullmatch(r"[0-9a-f]{32}", session))
        if valid and observed > last:
            last, prior_value, prior_session = observed, watts, session
            yield observed, watts, session
        elif valid and (observed, watts, session) == (last, prior_value, prior_session):
            continue  # Reusing an old metrics.json is not a new measurement.
        elif prior_value is not None and at > last:
            last, prior_value, prior_session = at, None, None
            yield at, None, None


def history_power_read(db, address, start, end, *, deadline=None):
    if not 0 < end-start <= HISTORY_ELECTRICAL_SECONDS:
        return None
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='power_samples'").fetchone():
        return None  # Read before the writer migration; legacy rows stay readable.
    if not db.execute("""SELECT 1 FROM power_samples WHERE address=? AND at>=? AND at<=?
                          LIMIT 1""", (address,start,end)).fetchone():
        return None
    deadline = time.monotonic()+HISTORY_ELECTRICAL_BUDGET_SECONDS if deadline is None else deadline
    raw = db.execute("""SELECT s.at,p.watts,p.observed,p.session FROM samples s
                         LEFT JOIN power_samples p ON p.address=s.address AND p.at=s.at
                         WHERE s.address=? AND s.at>=? AND s.at<=? ORDER BY s.at
                         LIMIT ?""", (address,start,end,history_power_max_rows(start,end)+1))
    graph = power_graph(history_power_stream(raw,start,end,deadline),
                        start,end,max_gap=180,session_boundaries=True)
    points = [[r[k] for k in ("start","end","covered_seconds","average_watts","output_kwh",
                              "minimum_sample_watts","maximum_sample_watts","valid_samples",
                              "missing_samples","continuous")] for r in graph["points"]]
    if not graph["covered_seconds"] and not any(r[7] for r in points):
        return None
    return dict(schema=1, covered_seconds=graph["covered_seconds"], output_kwh=graph["output_kwh"],
                points=points)


def history_storage_available(path):
    """Best-effort headroom check; other processes can still consume storage."""
    v = os.statvfs(path.parent)
    return (v.f_bavail * v.f_frsize >= HISTORY_MIN_FREE_BYTES
            and (v.f_files == 0 or v.f_favail >= HISTORY_MIN_FREE_INODES))


class HistoryStore:
    def __init__(self, path):
        self.path = path
        if not history_storage_available(path):
            raise OSError("Optional history paused to preserve incident storage headroom.")
        self.db = sqlite3.connect(str(path), timeout=0.25)
        self.db.execute("PRAGMA trusted_schema=OFF")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("PRAGMA wal_autocheckpoint=128")
        # Best-effort truncation after checkpoint; not an absolute WAL cap.
        self.db.execute("PRAGMA journal_size_limit=16777216")
        page_size = self.db.execute("PRAGMA page_size").fetchone()[0]
        self.db.execute("PRAGMA max_page_count=%d" % (HISTORY_MAX_BYTES // page_size))
        self.db.execute("""CREATE TABLE IF NOT EXISTS samples (
            at INTEGER NOT NULL, address TEXT NOT NULL, source TEXT NOT NULL,
            charge INTEGER, runtime INTEGER, load INTEGER, voltage INTEGER,
            PRIMARY KEY(address, at)) WITHOUT ROWID""")
        self.db.execute("CREATE INDEX IF NOT EXISTS samples_at ON samples(at)")
        # Rebuild the counter once on opening (including upgrade from an older
        # database). SQLite maintains it atomically with every row mutation.
        # UPSERT below avoids REPLACE deleting an existing primary key.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            # Keep the original seven-column table unchanged, including
            # for rollback to the previous writer. Related electrical data
            # shares this database, page cap, retention and transaction.
            self.db.execute("""CREATE TABLE IF NOT EXISTS power_samples (
                address TEXT NOT NULL, at INTEGER NOT NULL, watts INTEGER NOT NULL
                CHECK(watts>=0 AND watts<=10000000), observed INTEGER NOT NULL,
                session TEXT NOT NULL, PRIMARY KEY(address,at)) WITHOUT ROWID""")
            self.db.execute("""CREATE TRIGGER IF NOT EXISTS power_samples_delete AFTER DELETE ON samples
                BEGIN DELETE FROM power_samples WHERE address=OLD.address AND at=OLD.at; END""")
            self.db.execute("""CREATE TRIGGER IF NOT EXISTS power_samples_update AFTER UPDATE ON samples
                BEGIN DELETE FROM power_samples WHERE address=OLD.address AND at=OLD.at; END""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS voltage_samples (
                address TEXT NOT NULL, at INTEGER NOT NULL, voltage INTEGER NOT NULL
                CHECK(voltage>=0 AND voltage<=1000), observed INTEGER NOT NULL,
                session TEXT NOT NULL, PRIMARY KEY(address,at)) WITHOUT ROWID""")
            # Separate triggers survive rollback to the old seven-column writer.
            self.db.execute("""CREATE TRIGGER IF NOT EXISTS voltage_samples_delete AFTER DELETE ON samples
                BEGIN DELETE FROM voltage_samples WHERE address=OLD.address AND at=OLD.at; END""")
            self.db.execute("""CREATE TRIGGER IF NOT EXISTS voltage_samples_update AFTER UPDATE ON samples
                BEGIN DELETE FROM voltage_samples WHERE address=OLD.address AND at=OLD.at; END""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS history_count (
                id INTEGER PRIMARY KEY CHECK(id=1),
                rows INTEGER NOT NULL CHECK(rows>=0))""")
            self.db.execute("DROP TRIGGER IF EXISTS history_count_insert")
            self.db.execute("DROP TRIGGER IF EXISTS history_count_delete")
            self.db.execute("DELETE FROM history_count")
            self.db.execute("INSERT INTO history_count SELECT 1,count(*) FROM samples")
            self.db.execute("""CREATE TRIGGER history_count_insert AFTER INSERT ON samples
                BEGIN UPDATE history_count SET rows=rows+1 WHERE id=1; END""")
            self.db.execute("""CREATE TRIGGER history_count_delete AFTER DELETE ON samples
                BEGIN UPDATE history_count SET rows=rows-1 WHERE id=1; END""")

    def append(self, rows, now, retention, max_rows=HISTORY_MAX_ROWS):
        if not 1 <= retention <= 90 or not 1 <= max_rows <= HISTORY_MAX_ROWS:
            raise ValueError("Invalid history retention.")
        if not history_storage_available(self.path):
            raise OSError("Optional history paused to preserve incident storage headroom.")
        with self.db:
            pending=iter(rows)
            while True:
                batch=list(itertools.islice(pending,1024))
                if not batch:
                    break
                self.db.executemany("""INSERT INTO samples VALUES (?,?,?,?,?,?,?)
                    ON CONFLICT(address,at) DO UPDATE SET source=excluded.source,
                    charge=excluded.charge,runtime=excluded.runtime,
                    load=excluded.load,voltage=excluded.voltage""", (row[:7] for row in batch))
                # Last entry wins within a batch, including a missing value.
                electrical={}
                voltage={}
                for row in batch:
                    if len(row) not in (7,10,13):
                        raise ValueError("Invalid history sample.")
                    key=(row[1],row[0])
                    if len(row)>=10 and row[7] is not None:
                        electrical[key]=(*key,*row[7:10])
                    else:
                        electrical.pop(key,None)
                    if len(row)==13 and row[10] is not None:
                        reading, observed, session = row[10:13]
                        if history_voltage_fields(row, {"output_voltage":reading}, (observed,session)) != (reading,observed,session):
                            raise ValueError("Invalid output voltage sample.")
                        voltage[key]=(*key,reading,observed,session)
                    else:
                        voltage.pop(key,None)
                self.db.executemany("INSERT INTO power_samples VALUES (?,?,?,?,?)",
                                    electrical.values())
                self.db.executemany("INSERT INTO voltage_samples VALUES (?,?,?,?,?)",
                                    voltage.values())
            self.db.execute("DELETE FROM samples WHERE at < ?", (int(now)-retention*86400,))
            # At 20 UPS and the 4.25-second battery poll, even a transition on
            # every poll fits a 14-day window (under 5.7 million samples).
            # The database and row bounds remain independent safety limits.
            count = self.db.execute("SELECT rows FROM history_count WHERE id=1").fetchone()
            if count is None or type(count[0]) is not int or count[0] < 0:
                raise sqlite3.DatabaseError("History row count unavailable.")
            excess = max(0, count[0]-max_rows)
            if excess:
                self.db.execute("""DELETE FROM samples WHERE (address,at) IN
                    (SELECT address,at FROM samples ORDER BY at,address LIMIT ?)""", (excess,))

    def close(self):
        self.db.close()


def history_read(path, address, hours, now, retention=None, dropped=None):
    address = str(ipaddress.IPv4Address(address))
    if type(hours) is not int or hours not in HISTORY_WINDOWS:
        raise ValueError("Invalid history window.")
    end = int(now)
    start = max(0, end-hours*3600)
    width = max(1, (end-start+HISTORY_POINTS-1)//HISTORY_POINTS)
    empty = dict(address=address, start=start, end=end, bucket_seconds=width, rows=[])
    if not path.exists():
        return dict(empty, diagnostics=dict(total_rows=0,max_rows=HISTORY_MAX_ROWS, oldest=None,
                    newest=None, address_oldest=None, address_newest=None, estimated_days=None,
                    configured_days=retention, dropped_session=dropped))
    # Only the monitor identity opens its own database. Read-only SQL and a
    # progress budget bound this diagnostic independently of the writer.
    if path.is_symlink() or not path.is_file():
        raise ValueError("Unsafe history database.")
    db = sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True, timeout=0.25)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        deadline = time.monotonic()+1
        db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
        db.execute("BEGIN")  # Consistent read snapshot across all diagnostics.
        # Keep the latest actual sample in each bucket; never interpolate a
        # missing reading or invent a utility interval.
        rows = db.execute("""SELECT at,source,charge,runtime,load,voltage
            FROM samples WHERE address=? AND at IN (
              SELECT max(at) FROM samples
              WHERE address=? AND at>=? AND at<=?
              GROUP BY (at-?)/?
            ) ORDER BY at LIMIT ?""",
            (address,address,start,end,start,width,HISTORY_POINTS+1)).fetchall()
        # Use the transactional count on current databases; older databases
        # remain readable until the first successful writer migration.
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='history_count'").fetchone():
            total, = db.execute("SELECT rows FROM history_count WHERE id=1").fetchone()
        else:
            total, = db.execute("SELECT count(*) FROM samples").fetchone()
        oldest, = db.execute("SELECT min(at) FROM samples").fetchone()
        newest, = db.execute("SELECT max(at) FROM samples").fetchone()
        first,last = db.execute("SELECT min(at),max(at) FROM samples WHERE address=?", (address,)).fetchone()
        recent, recent_first, recent_last = db.execute(
            "SELECT count(*),min(at),max(at) FROM samples WHERE at>=? AND at<=?",
            (max(0,end-86400),end)).fetchone()
        estimate = None
        if recent_first is not None and recent_last-recent_first >= 3600 and recent > 0:
            estimate = round(HISTORY_MAX_ROWS*(recent_last-recent_first)/recent/86400,2)
            if retention is not None:
                estimate = min(retention,estimate)
        result = dict(empty, rows=[list(row) for row in rows], diagnostics=dict(
            total_rows=total,max_rows=HISTORY_MAX_ROWS,oldest=oldest,newest=newest,
            address_oldest=first,address_newest=last,estimated_days=estimate,
            configured_days=retention,dropped_session=dropped))
        # Aligned with selected actual samples; old/unavailable values remain
        # null. Avoid modifying the legacy CSV or six-column history contract.
        try:
            if rows and db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='voltage_samples'").fetchone():
                stamps = [row[0] for row in rows]
                placeholders = ",".join("?" for _ in stamps)
                records = db.execute("SELECT at,voltage,observed,session FROM voltage_samples WHERE address=? AND at IN (" + placeholders + ")", (address,*stamps)).fetchall()
                values = {at: voltage for at,voltage,observed,session in records
                          if type(voltage) is int and 0<=voltage<=1000
                          and type(observed) is int and 0<=at-observed<=90
                          and isinstance(session,str) and re.fullmatch(r"[0-9a-f]{32}",session)}
                if values:
                    result["output_voltage"] = [[row[0],values.get(row[0]) if row[1]!="unknown" else None] for row in rows]
        except (sqlite3.Error, ValueError):
            pass
        # Optional electrical work is isolated from ordinary retained history.
        try:
            # The ordinary query retains its own one-second SQLite budget.
            # Optional power history has one shared SQL + streaming time
            # budget, independent of how long ordinary diagnostics took.
            electrical_deadline = time.monotonic()+HISTORY_ELECTRICAL_BUDGET_SECONDS
            db.set_progress_handler(lambda: int(time.monotonic() >= electrical_deadline), 1000)
            power = history_power_read(db,address,start,end,deadline=electrical_deadline)
            if power is not None:
                result["power"] = power
        except (sqlite3.Error, ValueError):
            pass
        return result
    finally:
        db.close()


def history_events(path, address, hours, now):
    """Recorded transitions; gaps are missing evidence, never restored power."""
    address = str(ipaddress.IPv4Address(address))
    if type(hours) is not int or hours not in HISTORY_WINDOWS:
        raise ValueError("Invalid history window.")
    end = int(now)
    start = max(0, end-hours*3600)
    result = dict(address=address,start=start,end=end,events=[],truncated=False)
    if not path.exists():
        return result
    if path.is_symlink() or not path.is_file():
        raise ValueError("Unsafe history database.")
    db = sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=.25)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        deadline = time.monotonic()+1
        db.set_progress_handler(lambda:int(time.monotonic()>=deadline),1000)
        rows = db.execute("""WITH observations AS (
            SELECT at,source,charge,runtime,
            lag(at) OVER (ORDER BY at) AS previous_at,
            lag(source) OVER (ORDER BY at) AS previous_source
            FROM samples WHERE address=? AND at>=? AND at<=?
            )
            SELECT at,source,charge,runtime,previous_at,previous_source
            FROM observations
            WHERE previous_at IS NULL OR source!=previous_source OR at-previous_at>120
            ORDER BY at LIMIT 513""",(address,start,end)).fetchall()
        result["truncated"] = len(rows)>512
        result["events"] = [list(row) for row in rows[:512]]
        return result
    finally:
        db.close()


class HistoryWriter:
    """A bounded nonblocking producer and a single optional background writer."""
    def __init__(self, path, retention, validate, log):
        self.path = path
        self.retention = retention
        self.validate = validate
        self.log = log
        self.queue = queue.Queue(maxsize=16)
        self.last = {}
        self.dropped = 0
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True, name="pveups-history")
        self.thread.start()

    def submit(self, readings, stamp, metrics=None, power_context=None):
        rows, pending = [], {}
        metrics = metrics or {}
        for address, reading in readings:
            row = history_sample(address, reading, stamp, self.validate, metrics.get(address))
            previous = self.last.get(address)
            if not previous or row[0]-previous[0] >= HISTORY_INTERVAL or row[2] != previous[1] or row[0] < previous[0]:
                rows.append(row + history_power_fields(row,metrics.get(address),power_context)
                            + history_voltage_fields(row,metrics.get(address),power_context))
                pending[address] = (row[0], row[2])
        if not rows:
            return
        try:
            self.queue.put_nowait((rows, stamp))
            self.last.update(pending)
        except queue.Full:
            self.dropped += len(rows)

    def close(self, timeout=2):
        # Called only after the producer exits. Bounded join; telemetry can
        # never hold emergency dispatch or prevent controller termination.
        self.stopping.set()
        self.thread.join(timeout)
        return not self.thread.is_alive()

    def run(self):
        store = None
        warned = False
        try:
            while not self.stopping.is_set() or not self.queue.empty():
                try:
                    rows, stamp = self.queue.get(timeout=.1)
                except queue.Empty:
                    continue
                try:
                    if store is None:
                        store = HistoryStore(self.path)
                    store.append(rows, stamp, self.retention)
                    warned = False
                except Exception:
                    self.dropped += len(rows)
                    if store is not None:
                        try:
                            store.close()
                        except Exception:
                            pass
                        store = None
                    if not warned:
                        self.log.warning("Optional history writer unavailable; shutdown monitoring continues.")
                        warned = True
                finally:
                    self.queue.task_done()
        finally:
            if store is not None:
                store.close()
# END MODULE history.py


def polling_period(normal, readings, accelerated):
    # A lost feed cannot establish utility recovery. Keep the configured
    # policy clock and deadline inputs unchanged, including on mixed feeds.
    if any(r and r.get("source") == 5 for _, r in readings):
        accelerated = True
    elif readings and all(utility_reading(r) for _, r in readings):
        accelerated = False
    return (min(4.25, normal) if accelerated else normal), accelerated


def update_incidents_clear(config):
    state = read_state()
    if state["sent"] is not None or state.get("battery_cutoffs"):
        return False
    for scope in [state, *state.get("node_scopes", {}).values(), *state.get("cluster_scopes", {}).values()]:
        if scope.get("sent") or any(h.get("confirmed") or h.get("last_battery") is not None
                                    for h in scope.get("history", {}).values()):
            return False
    return (not coordinator_busy_scopes(config)
            and not any(coordinator_blocked(n) for n in config["nodes"])
            and not any(pending_ids(mode) for mode in ("manual", "automatic")))


def monitor_loop(c, armed):
    import secrets
    epoch = secrets.token_hex(16)
    state = read_state() if armed else None
    if state is not None:
        initialize_decision_clock(state, Path("/proc/sys/kernel/random/boot_id").read_text().strip())
        state["coordinator_epoch"] = epoch
    if armed:
        require_snmp_protection(c)
    worker = AutomaticDispatchWorker() if armed else None
    LOG.info("PVEUPS %s started. Automatic protection enabled: %s", VERSION, armed)
    import threading

    threading.Thread(target=local_metrics_loop, args=(c,epoch), daemon=True).start()
    health_executor = cf.ThreadPoolExecutor(max_workers=1)
    health_future = None
    health_due = 0
    accelerated = False
    health_revision = None
    reserve_future = None
    reserve_due = 0
    utility_since = None
    notification_history = {}
    history_writer = None
    history_status_due = 0
    try:
        days = number(c.get("history_days", 0), 0, 90)
        if days:
            history_writer = HistoryWriter(STATE / "history.sqlite3", days, validate_telemetry_reading, LOG)
    except Exception:
        LOG.warning("Optional history initialization failed; monitoring continues.")
    import secrets

    def poll(u):
        try:
            return u["ip"], read_ups(u)
        except Exception:
            LOG.warning("UPS %s: telemetry read failed", u["ip"])
            return u["ip"], None

    try:
        while True:
            start = runtime_monotonic()
            release_incident_reserve(c["nodes"])
            if worker is not None:
                worker.collect(state)
            sample_started = runtime_monotonic()
            readings = parallel(c["ups"], poll)
            sample_completed = runtime_monotonic()
            now = runtime_wall()
            release_incident_reserve(c["nodes"])
            period, accelerated = polling_period(c["poll"], readings, accelerated)
            save_state(
                {"generation": c.get("generation"), "at": now, "readings": dict(readings), "poll_seconds": period,
                 "sample_started": sample_started, "sample_completed": sample_completed, "boot_id": coordinator_boot()}, "telemetry.json"
            )
            for address, r in readings:
                if r is not None:
                    LOG.info("UPS %s %s", address, r)
            if armed:
                latest = json.loads((CFG / "config.json").read_text())
                armed = (
                    latest.get("authorization") == c["authorization"] and latest.get("protection") is True
                )
                if not armed:
                    c["nodes"] = []
            if armed:
                automatic_step(c, state, readings, now, worker, runtime_monotonic(), sample_started)
            else:
                # Manual operations may occur while monitoring is disarmed.
                # Use current inventory rather than the emptied automatic snapshot.
                try:
                    current = json.loads((CFG / "config.json").read_text())
                    if (current.get("generation") == c.get("generation")
                            and not has_nut_endpoints(current) and not has_nut_endpoints(c)):
                        coordinator_import_missing(current)
                        coordinator_recover(current, readings, runtime_monotonic(), epoch, sample_started,
                                            coordinator_busy_scopes(current, worker))
                except (OSError, ValueError, KeyError, RuntimeError, TypeError):
                    LOG.warning("Shared incident recovery unavailable; held evidence preserved.")
            try:
                notification_history, events = power_transitions(notification_history,
                    notification_power_states(readings, validate_reading), now, secrets.token_hex(16))
                emit_notifications(events)
            except Exception:
                LOG.warning("Local power notification unavailable")
            if history_writer is not None:
                power_context = None
                try:
                    metric_data = json.loads((STATE / "metrics.json").read_text())
                    metrics = metric_data.get("metrics", {}) if (metric_data.get("generation") == c.get("generation")
                        and 0 <= now - metric_data["at"] <= 90) else {}
                    if metrics and metric_data.get("session") == epoch:
                        power_context = (int(metric_data["at"]),epoch)
                except (OSError, ValueError, KeyError, TypeError, AttributeError):
                    metrics = {}
                try:
                    history_writer.submit(readings, now, metrics, power_context)
                    if runtime_monotonic() >= history_status_due:
                        save_state(dict(generation=c.get("generation"),at=now,dropped_session=history_writer.dropped), "history-status.json")
                        history_status_due = runtime_monotonic()+60
                except Exception:
                    LOG.warning("Optional history sample unavailable.")
            # Replenish only after observed stable utility and ample free space.
            # Allocation runs on the maintenance executor, not the decision loop.
            if readings and all(utility_reading(r) for _, r in readings):
                if utility_since is None:
                    utility_since = sample_completed
                if (sample_completed - utility_since >= 60 and sample_completed >= reserve_due
                        and not (worker and worker.pending)
                        and (reserve_future is None or reserve_future.done())
                        and (health_future is None or health_future.done())):
                    reserve_future = health_executor.submit(provision_incident_reserve, c["nodes"])
                    reserve_due = sample_completed + 300
            else:
                utility_since = None
            # Receiver checks never block polling or send power-changing commands.
            # Do not start new scheduled checks while an outage or dispatch is active.
            try:
                current = json.loads((CFG / "config.json").read_text())
                interval = int(current.get("health_interval", 3600))
                if current.get("revision") != health_revision:
                    health_due = 0
                if (900 <= interval <= 86400 and current["nodes"] and readings
                        and runtime_monotonic() >= health_due
                        and (health_future is None or health_future.done())
                        and not (worker and worker.pending)
                        and all(utility_reading(r) for _, r in readings)):
                    health_future = health_executor.submit(scheduled_health, current)
                    health_revision = current.get("revision")
                    health_due = runtime_monotonic() + interval
            except (OSError, ValueError, KeyError, TypeError):
                LOG.warning("Scheduled health configuration unavailable")
            runtime_sleep(max(0, period - (runtime_monotonic() - start)))
    finally:
        if history_writer is not None and not history_writer.close():
            LOG.warning("Optional history writer did not drain before monitor exit.")
        health_executor.shutdown(wait=False, cancel_futures=True)


# BEGIN MODULE notification_policy.py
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
# END MODULE notification_policy.py


def firewall_text(c, web=None, notification_egress=()):
    inp = [
        'iifname "lo" accept',
        "ip protocol udp udp sport 67 udp dport 68 accept",
        "ip protocol icmp ct state established,related accept",
    ]
    out = ['oifname "lo" accept', "ip protocol udp udp sport 68 udp dport 67 accept"]
    nut_profiles=[u for u in c["ups"] if u.get("driver") == "nut"]
    nut_in,nut_out=nut_firewall_candidates(nut_profiles)
    inp.extend(nut_in)
    out.extend(nut_out)
    for endpoints, protocol in [([u for u in c["ups"] if u.get("driver") != "nut"], "udp"), (c["nodes"], "tcp")]:
        for target in endpoints:
            address = ip(target["ip"])
            port = 22 if protocol == "tcp" else number(target.get("port", 161), 1, 65535)
            inp.append(f"ip saddr {address} {protocol} sport {port} ct state established accept")
            out.append(f'meta skuid "pveups-monitor" ip daddr {address} {protocol} dport {port} accept')
    protected = {ip(n["ip"]) for n in c["ups"] + c["nodes"]}
    if web:
        protected.add(ip(web["bind"]))
    if notification_egress:
        notify_in, notify_out = notification_firewall(notification_egress, protected)
        inp.extend(notify_in)
        out.extend(notify_out)
    if web:
        bind = ip(web["bind"])
        def sources(value):
            nets = [ipaddress.IPv4Network(x.strip(), strict=False) for x in value.split(",")]
            if not 1 <= len(nets) <= 16 or any(x.prefixlen == 0 for x in ipaddress.collapse_addresses(nets)):
                fail("Invalid web network policy.")
            nets = list(ipaddress.collapse_addresses(nets))
            return str(nets[0]) if len(nets) == 1 else "{ " + ", ".join(map(str, nets)) + " }"

        clients = sources(web["clients"])
        interface = web["interface"]
        if clients == "0.0.0.0/0" or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface):
            fail("Invalid web network policy.")
        inp.append("ip saddr . udp sport @probe_ups ct state established accept")
        out.append('meta skuid "pveups-monitor" ip daddr . udp dport @probe_ups accept')
        inp.append(
            f'iifname "{interface}" ip saddr {clients} ip daddr {bind} tcp dport 8443 ct state new,established accept'
        )
        out.append(
            f'oifname "{interface}" ip saddr {bind} ip daddr {clients} tcp sport 8443 ct state established accept'
        )
        if web.get("ssh_enabled", False) is True:
            # Older installations deliberately share one management allowlist.
            clients = sources(web.get("ssh_clients", web["clients"]))
            inp.append(
                f'iifname "{interface}" ip saddr {clients} ip daddr {bind} tcp dport 22 ct state new,established accept'
            )
            out.append(
                f'oifname "{interface}" ip saddr {bind} ip daddr {clients} tcp sport 22 ct state established accept'
            )
    return (
        "table inet pveups_guard {\n"
        + (
            " set probe_ups { type ipv4_addr . inet_service; flags timeout; timeout 90s; }\n"
            if web
            else ""
        )
        + " chain input { type filter hook input priority 0; policy drop;\n  "
        + "\n  ".join(inp)
        + "\n }\n chain output { type filter hook output priority 0; policy drop;\n  "
        + "\n  ".join(out)
        + "\n }\n chain forward { type filter hook forward priority 0; policy drop; }\n}\n"
    )


def firewall_apply_config(c):
    root()
    vm_only()
    prefix = ""
    disable_forwarding()
    webpath = Path("/etc/pveups-web/settings.json")
    web = json.loads(webpath.read_text()) if webpath.is_file() else None
    if (
        sp.run(
            ["nft", "list", "table", "inet", "pveups_guard"], stdout=sp.DEVNULL, stderr=sp.DEVNULL
        ).returncode
        == 0
    ):
        prefix = "delete table inet pveups_guard\n"
    text = prefix + firewall_text(c, web, read_notification_policy())
    run(["nft", "-c", "-f", "-"], input=text)
    run(["nft", "-f", "-"], input=text)


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def finish_removal():
    """Roll forward durable intent before accepting further management operations."""
    import fcntl, secrets

    marker = CFG / ".removal"
    if receiver_maintenance_active():
        if os.path.lexists(marker):
            fail("Receiver maintenance active; removal recovery blocked.")
        return False
    if not marker.exists():
        return False
    a = ip(marker.read_text().strip())
    path = keypath(a)
    busy = False
    if path.parent.is_symlink():
        fail("Unsafe key directory.")
    if path.is_file() and not path.is_symlink():
        with path.open("rb") as key:
            try:
                fcntl.flock(key, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                busy = True
                LOG.warning("Shutdown already in flight for %s. Verify independently.", a)
                fcntl.flock(key, fcntl.LOCK_EX)
    # The durable marker blocks new sends even after releasing the inode.
    d = json.loads((CFG / "config.json").read_text())
    d.update(
        nodes=[n for n in d["nodes"] if n["ip"] != a], protection=False, revision=secrets.token_hex(16)
    )
    d.pop("authorization", None)
    firewall_apply_config(d)
    put(
        CFG / "known_hosts",
        "".join(n["ip"] + " " + n["hostkey"] + "\n" for n in d["nodes"] if n.get("hostkey")),
        0o640,
        group(),
    )
    put(CFG / "config.json", json.dumps(d, indent=2) + "\n", 0o640, group())
    for item in (path, path.with_name(a + ".pub")):
        item.unlink(missing_ok=True)
    if path.parent.exists():
        sync_directory(path.parent)
    # Remove orphaned atomic-write files left by an interrupted configuration publish.
    for tmp in CFG.iterdir():
        if (
            re.fullmatch(r"\.(config\.json|known_hosts)\.[a-z0-9_]{8}", tmp.name)
            and not tmp.is_symlink()
            and tmp.is_file()
            and tmp.stat().st_uid == 0
        ):
            tmp.unlink()
    marker.unlink()
    sync_directory(CFG)
    LOG.warning("Removed Proxmox endpoint %s from controller", a)
    return busy


def firewall_apply():
    root()
    vm_only()
    finish_removal()
    c = json.loads((CFG / "config.json").read_text())
    firewall_apply_config(c)


def workflow(source, ssh_connection="", revision=None):
    if revision is not None and not re.fullmatch(r"[0-9a-f]{40}", revision):
        fail("Invalid verified installation revision.")
    root()
    vm_only()
    administrator()
    import fcntl

    lock = open("/run/pveups-install.lock", "a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    web = Path("/etc/pveups-web")
    units = [UNIT, FWUNIT] + [
        UNIT.parent / x
        for x in ("pveups-web.service", "pveups-web-broker.socket", "pveups-web-broker@.service")
    ]
    files = [APP, APP.with_name("pveups-web.py"), FORWARD_CONF, *units]
    for p in [web, CFG, STATE, *files]:
        if p.exists() or p.is_symlink():
            fail("Existing files. Inspect before installation.")
    for user in (MON, "pveups-web"):
        try:
            pwd.getpwnam(user)
        except KeyError:
            continue
        fail("Existing service account.")
    install_dependencies()
    if sp.run(["nft", "list", "table", "inet", "pveups_guard"], capture_output=True).returncode == 0:
        fail("Existing firewall table.")
    forwarding = {
        k: capture(["sysctl", "-n", k]) for k in ("net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding")
    }
    try:
        vm_init(source)
        if revision is not None:
            # The reviewed launcher verified immutable payload bytes before
            # entering this privileged workflow; this is provenance, not a
            # signed trust anchor or authorization to publish a release.
            put(CFG / ".revision", revision + "\n", 0o600)
        run(
            ["/usr/bin/python3", "-I", Path(source).with_name("pveups-web.py"), "install", ssh_connection]
        )
    except BaseException:
        rollback_install(files, units, [CFG, web, STATE], forwarding)
        raise


def rollback_install(files, units, dirs, forwarding):
    import shutil

    say("Installation failed. Rolling back new appliance files. Verify the VM console.")
    for unit in units:
        sp.run(["systemctl", "disable", "--now", unit.name], capture_output=True, timeout=60)
    sp.run(["nft", "delete", "table", "inet", "pveups_guard"], capture_output=True)
    for p in files:
        p.unlink(missing_ok=True)
    for p in dirs:
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
    for user in (MON, "pveups-web"):
        sp.run(["userdel", user], capture_output=True)
    for k, v in forwarding.items():
        sp.run(["sysctl", "-w", k + "=" + v], capture_output=True)
    sp.run(["systemctl", "daemon-reload"])


def local_output_watts(u, reader=None):
    """Optional RFC 1628 true output watts; never used for shutdown decisions.

    Sum only a complete, bounded set of output lines. An unsupported or
    incomplete measurement is absent, not zero or estimated from load.
    """
    reader = snmp if reader is None else reader
    try:
        counts = reader(u, [PREFIX + "4.3.0"])
        if len(counts) != 1 or type(counts[0]) is not int or not 1 <= counts[0] <= 3:
            return None
        count = counts[0]
        values = reader(u, [PREFIX + "4.4.1.4." + str(i) for i in range(1, count + 1)])
        if len(values) != count or any(type(v) is not int or not 0 <= v <= 10000000 for v in values):
            return None
        return sum(values)
    except Exception:
        return None


def local_read_metrics(u):
    if u.get("driver") == "nut":
        return {}  # Optional metrics not yet reviewed; never fall back to SNMP.
    metrics = {}
    driver=ups_driver(u)
    specs = [(name,PREFIX+oid,1,maximum) for name,oid,maximum in
             (("input_voltage","3.3.1.3.1",1000),("output_voltage","4.4.1.2.1",1000),
              ("load","4.4.1.5.1",200))] if driver=="rfc1628" else vendor_metric_specs(driver)
    for name, oid, scale, maximum in specs:
        try:
            values = snmp(u, [oid])
            if values and type(values[0]) is int and 0<=values[0]<=maximum*scale:
                metrics[name] = values[0]//scale
        except Exception:
            pass
    watts = local_output_watts(u)
    if watts is not None:
        metrics["output_watts"] = watts
    return metrics


def local_metrics_loop(c, session=None):
    while True:
        try:
            metrics = dict(parallel(c["ups"], lambda u: (u["ip"], local_read_metrics(u))))
            save_state(
                {"generation": c.get("generation"), "at": runtime_wall(), "metrics": metrics, "session": session},
                "metrics.json",
            )
        except Exception:
            LOG.warning("Optional UPS metrics unavailable.")
        runtime_sleep(30)


def local_test_all_ups():
    c = json.loads((CFG / "config.json").read_text())
    if not c["ups"]:
        fail("Add at least one UPS first.")

    def read(u):
        try:
            return u["ip"], read_ups(u)
        except Exception:
            return u["ip"], None

    results = parallel(c["ups"], read)
    for a, r in results:
        say(
            "UPS "
            + a
            + ": "
            + (
                json.dumps(r)
                if r is not None
                else "FAILED — check SNMP credentials, algorithm and network"
            )
        )
    if any(r is None for _, r in results):
        fail("One or more UPS connection tests failed.")
    say("PASS: all UPS connections. No SSH requests sent.")


def local_probe_ups(u):
    a = ip(u["ip"])
    validate_ups_endpoint(u)
    try:
        r = read_ups(u)
    except Exception:
        fail("SNMP read failed; check UPS credentials, security algorithms and network.")
    say("PASS: UPS " + a + " reachable. Configuration not saved.")
    say(json.dumps(r, indent=2))


def operation_lock_busy(path):
    import fcntl
    try:
        with path.open("rb") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return False
            except BlockingIOError:
                return True
    except OSError:
        return False


def local_telemetry():
    p = STATE / "telemetry.json"
    data = json.loads(p.read_text()) if p.is_file() else {}
    config = json.loads((CFG / "config.json").read_text())
    generation = config.get("generation")
    if data.get("generation") != generation:
        data = {}
    data["incident_storage"] = incident_storage_health(config.get("nodes", []))
    data["incident_storage"]["emergency_reserve"] = incident_reserve_status()
    data["incident_storage"]["disk_usage"] = incident_disk_usage()
    p = STATE / "metrics.json"
    if p.is_file():
        extra = json.loads(p.read_text())
        if extra.get("generation") == generation and 0 <= runtime_wall() - extra.get("at", 0) < 90:
            data["metrics"] = extra.get("metrics", {})
    try:
        health = json.loads((STATE / "health.json").read_text())
        config = json.loads((CFG / "config.json").read_text())
        if (health.get("revision") == config.get("revision")
                and 0 <= runtime_wall() - health["at"] <= config.get("health_interval", 3600) + 120
                and config.get("health_interval", 3600)):
            data["health"] = health
    except (OSError, ValueError, TypeError, KeyError):
        pass
    try:
        manual = json.loads((STATE / "manual-operation.json").read_text())
        data["manual_operation"] = operation_summary(manual, operation_active(manual))
    except (OSError, ValueError, TypeError, KeyError):
        pass
    try:
        startup=operation_read(STATE/"startup-status.json")
        if (startup.get("generation")==generation and startup.get("boot_id")==coordinator_boot()
                and type(startup.get("elapsed_ms")) is int and 0<=startup["elapsed_ms"]<=2**53
                and type(startup.get("at")) in (int,float) and 0<=startup["at"]<=runtime_wall()):
            data["startup_reconciliation"]=dict(at=startup["at"],elapsed_ms=startup["elapsed_ms"])
    except (OSError,ValueError,KeyError,TypeError,RuntimeError):
        pass
    try:
        incident = read_state()
        try:
            data["deadline_diagnostics"]=deadline_diagnostics(config,incident,data,runtime_monotonic(),coordinator_boot())
        except (OSError,ValueError,KeyError,TypeError,RuntimeError,AttributeError):
            data["deadline_diagnostics"]={"status":"unavailable","nodes":{}}
        record = incident.get("sent") or (incident.get("incidents") or [None])[-1]
        if isinstance(record, dict) and record.get("delivery"):
            data["automatic_operation"] = dict(at=record["at"],
                status="running" if operation_active({"id":record.get("incident_id")}) else
                    ("interrupted_or_unknown" if any(n.get("state")=="dispatching" for n in record["delivery"].values()) else "finished"), nodes={
                a: {k: n.get(k) for k in ("state", "result", "attempt")}
                for a, n in record["delivery"].items()})
            try:
                journal = json.loads((STATE / automatic_journal_name(record["incident_id"])).read_text())
                if journal.get("id") == record["incident_id"]:
                    data["automatic_operation"] = operation_summary(journal, operation_active(journal))
            except (OSError, ValueError, KeyError, TypeError, RuntimeError):
                pass
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        pass
    say(json.dumps(data))


def web_test_ups(a):
    d = json.loads((CFG / "config.json").read_text())
    u = next(x for x in d["ups"] if x["ip"] == ip(a))
    r = read_ups(u)
    say("UPS " + a + " reachable: " + json.dumps(r, indent=2))
    if u.get("driver") == "nut":
        say("NUT monitoring-only candidate; automatic protection unavailable.")
        return
    if ups_driver(u)!="rfc1628":
        say("Selected vendor driver: "+ups_driver(u))
        say(json.dumps(local_read_metrics(u),indent=2))
        return
    for name, oid in [
        ("Manufacturer", "1.1.0"),
        ("Model", "1.2.0"),
        ("Input voltage (line 1)", "3.3.1.3.1"),
        ("Output voltage (line 1)", "4.4.1.2.1"),
        ("Output load % (line 1)", "4.4.1.5.1"),
        ("Active alarm count", "6.1.0"),
    ]:
        try:
            say(name + ": " + str(snmp(u, [PREFIX + oid], False)[0]))
        except Exception:
            say(name + ": unavailable on this device")


def web_test_node(a):
    d = json.loads((CFG / "config.json").read_text())
    n = next(x for x in d["nodes"] if x["ip"] == ip(a))
    say(verify_node(n))


def selftest():
    import unittest
    from unittest.mock import patch
    import threading

    class Tests(unittest.TestCase):
        def setUp(self):
            self.c = {
                "charge": 30,
                "runtime": 10,
                "confirm": 3,
                "loss_timeout": 0,
                "nodes": [
                    {"ip": "10.0.0.1", "local": True},
                    {"ip": "10.0.0.2", "local": False},
                    {"ip": "10.0.0.3", "local": False},
                ],
            }
            self.h = {}

        def reading(self, **kw):
            return dict(
                {"source": 5, "battery_status": 2, "charge": 70, "runtime": 40, "seconds": 30}, **kw
            )

        def tick(self, r, t=100):
            return evaluate(self.c, self.h, "10.0.0.4", r, t)[0]

        def test_normal_low_charge(self):
            self.assertFalse(self.tick(self.reading(source=3, charge=1, seconds=0)))

        def test_short_outage(self):
            self.assertFalse(self.tick(self.reading(charge=20)))
            self.assertFalse(self.tick(self.reading(source=3, seconds=0)))
            self.assertFalse(self.tick(self.reading(charge=20)))

        def test_charge_threshold(self):
            self.assertEqual(
                [self.tick(self.reading(charge=30)) for _ in range(3)], [False, False, True]
            )

        def test_runtime_threshold(self):
            self.assertEqual(
                [self.tick(self.reading(runtime=10)) for _ in range(3)], [False, False, True]
            )

        def test_emergency(self):
            self.assertTrue(self.tick(self.reading(battery_status=3)))

        def test_depleted_utility(self):
            self.assertFalse(self.tick(self.reading(source=3, battery_status=4, seconds=0)))

        def test_loss_default(self):
            self.tick(self.reading())
            self.tick(self.reading())
            self.assertFalse(self.tick(None, 10000))

        def test_loss_confirmed(self):
            self.c["loss_timeout"] = 60
            self.tick(self.reading(), 100)
            self.tick(self.reading(), 105)
            self.assertFalse(self.tick(None, 164))
            self.assertTrue(self.tick(None, 165))

        def test_loss_unconfirmed(self):
            self.c["loss_timeout"] = 60
            self.tick(self.reading())
            self.assertFalse(self.tick(None, 1000))

        def test_loss_resets_threshold(self):
            self.tick(self.reading(charge=30))
            self.tick(self.reading(charge=30))
            self.tick(None)
            self.assertFalse(self.tick(self.reading(charge=30)))

        def test_normal_resets_outage(self):
            self.c["loss_timeout"] = 60
            self.tick(self.reading())
            self.tick(self.reading())
            self.tick(self.reading(source=3, seconds=0))
            self.assertFalse(self.tick(None, 1000))

        def test_invalid_readings(self):
            for change in (
                {"charge": 101},
                {"runtime": -1},
                {"source": 1},
                {"battery_status": 0},
                {"source": 3, "seconds": 50},
            ):
                with self.assertRaises(RuntimeError):
                    validate_reading(self.reading(**change))

        def test_parallel_local_last(self):
            barrier = threading.Barrier(2)
            done = []
            lock = threading.Lock()

            def send(n):
                if not n["local"]:
                    barrier.wait(2)
                else:
                    self.assertEqual(len(done), 2)
                with lock:
                    done.append(n["ip"])
                return "ACCEPTED"

            self.assertTrue(all(x[1] == "ACCEPTED" for x in live_dispatch(self.c, send)))
            self.assertEqual(done[-1], "10.0.0.1")

        def test_unauthorized_dispatch_disabled(self):
            with patch("__main__.ssh") as send:
                automatic_step(self.c, {}, [], 0)
                self.assertTrue(all("NOT SENT" in x[1] for x in live_dispatch(self.c)))
                send.assert_not_called()

        def test_no_retry_no_ack(self):
            with patch("__main__.guarded_power", side_effect=lambda n, a: ssh(n, POWER)), patch(
                "__main__.ssh", side_effect=[(0, CAPABILITY), (255, "")]
            ) as send:
                self.assertIn("UNCONFIRMED", deliver(dict(receiver="live", hostkey="key")))
                self.assertEqual(send.call_count, 2)

        def test_admin_identity(self):
            from types import SimpleNamespace

            u = SimpleNamespace(pw_name="admin-test", pw_dir="/home/admin-test")
            with patch("__main__.root"), patch("pwd.getpwuid", return_value=u), patch.dict(
                os.environ, {"SUDO_UID": "1234", "SUDO_USER": "admin-test"}, clear=True
            ):
                self.assertEqual(administrator(), u)
                with patch.dict(os.environ, {"SUDO_UID": "0"}):
                    with self.assertRaises(RuntimeError):
                        administrator()
                with patch.dict(os.environ, {"SUDO_USER": "wrong"}):
                    with self.assertRaises(RuntimeError):
                        administrator()
            with patch("__main__.root"), patch.dict(os.environ, {}, clear=True):
                with self.assertRaises(RuntimeError):
                    administrator()

        def test_enrollment_save(self):
            with tempfile.TemporaryDirectory() as d:
                args = [sys.executable, "-I", "-c", SAVE_ENROLL, d, "pveups-enroll-test.sh"]
                path = Path(capture(args, input="test payload"))
                self.assertEqual(path.read_text(), "test payload")
                self.assertEqual(path.stat().st_mode & 0o777, 0o700)
                self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
                self.assertEqual(capture(args, input="test payload"), str(path))
                with self.assertRaises(sp.CalledProcessError):
                    capture(args, input="different")
                self.assertEqual(path.read_text(), "test payload")
                path.unlink()
                path.symlink_to(Path(d) / "other")
                with self.assertRaises(sp.CalledProcessError):
                    capture(args, input="test payload")

        def test_dependencies_automatic(self):
            from unittest.mock import call

            with patch("__main__.run") as runner, patch(
                "builtins.input", side_effect=AssertionError("Unexpected dependency prompt")
            ), patch("__main__.say") as output:
                install_dependencies()
                self.assertEqual(
                    runner.call_args_list,
                    [
                        call(["apt-get", "update"]),
                        call(
                            [
                                "apt-get",
                                "install",
                                "-y",
                                "--no-install-recommends",
                                "python3",
                                "openssh-client",
                                "snmp",
                                "nftables",
                                "openssl",
                            ]
                        ),
                    ],
                )
                for package in ("python3", "openssh-client", "snmp", "nftables", "openssl"):
                    self.assertTrue(any(package in str(c) for c in output.call_args_list))

        def test_firewall_dependency(self):
            self.assertIn("BindsTo=pveups-firewall.service", SERVICE)
            self.assertIn("net.ipv4.ip_forward = 0", FORWARD_TEXT)
            self.assertIn("net.ipv6.conf.all.forwarding = 0", FORWARD_TEXT)

        def test_wrong_ack(self):
            with patch("__main__.guarded_power", side_effect=lambda n, a: ssh(n, POWER)), patch(
                "__main__.ssh", side_effect=[(0, CAPABILITY), (0, "PVEUPS_ACK_QUEUED")]
            ):
                self.assertIn("UNCONFIRMED", deliver(dict(receiver="live", hostkey="key")))

        def test_receiver(self):
            with tempfile.TemporaryDirectory() as d:
                d = Path(d)
                log = d / "log"
                sudo = d / "sudo"
                logger = d / "logger"
                arm = d / "arm"
                shell = d / "receiver"
                sudo.write_text(
                    '#!/bin/sh\nprintf "%s\\n" "$*" >> ' + shlex.quote(str(log)) + "\nexit 0\n"
                )
                sudo.chmod(0o700)
                logger.write_text("#!/bin/sh\nexit 0\n")
                logger.chmod(0o700)
                shell.write_text(
                    RECEIVER.replace("/usr/bin/sudo", str(sudo))
                    .replace("/usr/bin/logger", str(logger))
                    .replace("/run/pveups-host-armed", str(arm))
                )
                shell.chmod(0o700)
                run(["/bin/sh", "-n", shell])

                def req(cmd):
                    return sp.run(
                        [str(shell), "-c", "pveups-receiver"],
                        env=dict(os.environ, SSH_ORIGINAL_COMMAND=cmd),
                        text=True,
                        capture_output=True,
                    )

                for cmd in ("id", "reboot", "shutdown --force", "pvecm expected 1", "shutdown; id", ""):
                    self.assertEqual(req(cmd).returncode, 126)
                self.assertFalse(log.exists())
                self.assertEqual(req("check").stdout.strip(), "PVEUPS_CHECK_SAFE")
                self.assertEqual(req("shutdown-live").returncode, 126)
                arm.touch()
                self.assertEqual(req("shutdown").returncode, 126)
                self.assertEqual(req("check").stdout.strip(), "PVEUPS_CHECK_SAFE")
                self.assertEqual(req("shutdown-live").returncode, 126)
                self.assertTrue(all("-l" in x for x in log.read_text().splitlines()))
                self.assertEqual(req("capabilities-v1").stdout.strip(), "PVEUPS_CAP_GRACEFUL_V1")
                self.assertTrue(all("-l" in x for x in log.read_text().splitlines()))
                self.assertEqual(req("pveups-poweroff-v1").stdout.strip(), "PVEUPS_ACCEPTED_V1")
                self.assertEqual(
                    [x for x in log.read_text().splitlines() if "-l" not in x],
                    ["-n -- /usr/bin/systemctl poweroff"],
                )
                self.assertEqual(req("cluster-capabilities-v1").stdout.strip(), "PVEUPS_CAP_COORDINATED_V1")
                self.assertEqual(req("guest-stop-v1; id").returncode, 126)
                self.assertEqual(req("guest-stop-v1 --force").returncode, 126)
                self.assertEqual(req("guest-stop-v1").stdout.strip(), "PVEUPS_GUEST_STOP_ACCEPTED_V1")
                self.assertEqual([x for x in log.read_text().splitlines() if "-l" not in x],
                                 ["-n -- " + SUDO_COMMANDS[0], "-n -- " + SUDO_COMMANDS[1]])

        def test_host_identity_output(self):
            import base64
            import hashlib

            key = "ssh-ed25519 " + base64.b64encode(b"fixture key").decode()
            fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(b"fixture key").digest()).decode().rstrip("=")
            with patch("__main__.say") as output:
                show_host_identity(key)
            lines = [call.args[0] for call in output.call_args_list]
            self.assertEqual(lines.count(key), 1)
            self.assertEqual(lines.count(fingerprint), 1)
            for value in (key, fingerprint):
                index = lines.index(value)
                self.assertEqual(lines[index - 1], "")
                self.assertEqual(lines[index + 1], "")

        def test_enrollment_payload(self):
            payload = enrollment_text("10.0.0.1", "10.0.0.2", "ssh-ed25519 TESTKEY")
            self.assertIn("10.0.0.1", payload)
            self.assertIn("10.0.0.2", payload)
            self.assertIn("ssh-ed25519 TESTKEY", payload)
            self.assertIn("yes('Authorize this controller key to request real poweroff?',True)", payload)
            self.assertIn("def show_host_identity(", payload)
            self.assertIn("1. HOST ED25519 PUBLIC KEY", payload)
            self.assertIn("2. HOST SHA256 FINGERPRINT", payload)
            self.assertIn("sudo -v", payload)
            self.assertIn("sudo -- /usr/bin/python3 -I", payload)
            self.assertNotIn("def monitor(", payload)
            self.assertNotIn("def arm_host(", payload)
            self.assertIn("apt-get", payload)
            self.assertIn("--no-remove", payload)
            self.assertNotIn("apt-get upgrade", payload)
            self.assertEqual(payload.count("/usr/bin/sudo -n -- /usr/bin/systemctl poweroff"), 1)
            run(["/bin/bash", "-n"], input=payload)
            compile(
                payload.split("<<'PVEUPS_HOST_PY'\n", 1)[1].split("\nPVEUPS_HOST_PY", 1)[0],
                "enroll.py",
                "exec",
            )

        def ssh_policy(self):
            return [
                "pubkeyauthentication yes",
                "kbdinteractiveauthentication no",
                "hostbasedauthentication no",
                "gssapiauthentication no",
                "authorizedkeyscommand none",
                "trustedusercakeys none",
                "forcecommand none",
                "permituserenvironment no",
                "strictmodes yes",
                "usepam yes",
                "permittunnel no",
                "authenticationmethods any",
                "authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2",
                "acceptenv LANG LC_*",
            ]

        def test_minimal_ssh_policy(self):
            verify_ssh_policy(self.ssh_policy())

        def test_minimal_ssh_policy_rejects_alternate_auth(self):
            for entry in (
                "authorizedkeyscommand /bin/true",
                "trustedusercakeys /etc/ca",
                "gssapiauthentication yes",
                "kbdinteractiveauthentication yes",
                "hostbasedauthentication yes",
                "authorizedkeysfile /etc/ssh/shared_keys",
                "acceptenv PATH",
            ):
                with self.assertRaises(RuntimeError):
                    verify_ssh_policy(self.ssh_policy() + [entry])

        def test_minimal_ssh_policy_rejects_forced_command(self):
            with self.assertRaises(RuntimeError):
                verify_ssh_policy(self.ssh_policy() + ["forcecommand internal-sftp"])

        def test_directory_modes_under_restrictive_umask(self):
            with tempfile.TemporaryDirectory() as tmp:
                previous = os.umask(0o077)
                try:
                    for name, mode in [("config", 0o750), ("keys", 0o750), ("libexec", 0o755)]:
                        path = Path(tmp) / name
                        mkdir_mode(path, mode)
                        self.assertEqual(path.stat().st_mode & 0o777, mode)
                finally:
                    os.umask(previous)

        def test_optional_output_watts(self):
            def measure(replies):
                it = iter(replies)
                calls = []
                def reader(u, oids):
                    calls.append(oids)
                    value = next(it)
                    if isinstance(value, Exception):
                        raise value
                    return value
                return local_output_watts({}, reader), calls
            value, calls = measure([[1], [172]])
            self.assertEqual(value, 172)
            self.assertEqual(calls, [[PREFIX + "4.3.0"], [PREFIX + "4.4.1.4.1"]])
            self.assertEqual(measure([[3], [100, 200, 300]])[0], 600)
            self.assertEqual(measure([[1], [0]])[0], 0)
            for replies in ([[0]], [[4]], [[True]], [[3], [100, 200]], [[1], [4294967295]],
                            [[1], [-1]], [[1], [False]], [RuntimeError("unsupported")]):
                self.assertIsNone(measure(replies)[0])

        def test_snmp_token(self):
            for v in ('a# b"c\\d', " leading trailing ", "!$%^&*()"):
                self.assertEqual(json.loads(snmp_token(v)), v)
            for v in ("", "a\ninjection", "a\tb"):
                with self.assertRaises(RuntimeError):
                    snmp_token(v)

        def test_web_firewall_empty(self):
            w = {"bind": "192.0.2.1", "clients": "192.0.2.0/24", "interface": "eth1"}
            t = firewall_text({"ups": [], "nodes": []}, w)
            self.assertIn('iifname "eth1" ip saddr 192.0.2.0/24 ip daddr 192.0.2.1 tcp dport 8443', t)
            self.assertNotIn("{  }", t)
            self.assertIn("ip daddr . udp dport @probe_ups", t)
            with self.assertRaises(RuntimeError):
                firewall_text({"ups": [], "nodes": []}, dict(w, clients="0.0.0.0/0"))

        def test_firewall_targets(self):
            txt = firewall_text(dict(self.c, ups=[{"ip": "10.0.0.4"}]))
            self.assertIn("policy drop", txt)
            self.assertIn("udp dport 161", txt)
            self.assertIn("tcp dport 22", txt)
            self.assertNotIn("flush ruleset", txt)

    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    )
    if not result.wasSuccessful():
        sys.exit(1)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cmd = sys.argv[1] if len(sys.argv) > 1 else "help"
    args = sys.argv[2:]
    if cmd == "self-test":
        selftest()
    elif cmd == "install":
        if len(args) > 2:
            fail("Unexpected installation arguments.")
        workflow(__file__, args[0] if args else "", (args[1] or None) if len(args) == 2 else None)
    elif cmd == "reset-web-password":
        root()
        vm_only()
        administrator()
        run(["/usr/bin/python3", "-I", "/usr/local/libexec/pveups-web.py", "reset-password"])
    elif cmd == "vm-enroll":
        import fcntl

        root()
        vm_only()
        with open("/run/pveups-web-broker.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if receiver_maintenance_active():
                fail("Receiver maintenance active; enrollment blocked.")
            finish_removal()
            vm_enroll(args[0])
    elif cmd == "incident-status-internal":
        state = read_state()
        def summary(record):
            return {k: v for k, v in record.items() if k != "observation"} if isinstance(record, dict) else record
        say(json.dumps({"current": summary(state["sent"]), "history": [summary(r) for r in state.get("incidents", [])]}, indent=2))
    elif cmd == "web-incident-detail":
        if len(args) != 1:
            fail("Expected one incident identifier.")
        say(json.dumps(recent_incident_detail(read_state(), args[0]), allow_nan=False))
    elif cmd in ("manual-internal", "manual-override-internal"):
        d = json.loads((CFG / "config.json").read_text())
        n = next(n for n in d["nodes"] if n["ip"] == ip(args[0]))
        override = cmd == "manual-override-internal"
        results = run_manual_operation(d, [n], "manual_override" if override else "manual_node",
            lambda config, journal: [(n["ip"], journal_delivery(n, None, journal, override))])
        say(results[0][1])
    elif cmd in ("manual-cluster-internal", "manual-cluster-native-internal"):
        d = json.loads((CFG / "config.json").read_text())
        members = [n for n in d["nodes"] if n.get("cluster") == args[0]]
        native = cmd == "manual-cluster-native-internal"
        say(json.dumps(run_manual_operation(d, members, "manual_native_cluster" if native else "manual_cluster",
            lambda config, journal: manual_cluster(config, args[0], native=native))))
    elif cmd == "receiver-maintenance-verify-internal":
        # Read-only verification of the explicitly selected protocol, without
        # changing configuration or sending either power verb.
        if len(args) != 2 or args[1] not in ("1", "2"):
            fail("Expected enrolled address and receiver protocol.")
        d = json.loads((CFG / "config.json").read_text())
        matches = [n for n in d["nodes"] if n["ip"] == ip(args[0])]
        if len(matches) != 1:
            fail("Expected one enrolled receiver.")
        say(verify_node(dict(matches[0], receiver_protocol=int(args[1]))))
    elif cmd == "verify-cluster":
        d = json.loads((CFG / "config.json").read_text())
        name = args[0]
        if name not in d.get("clusters", {}) or cluster_mode(d, name) != "coordinated":
            fail("Select a coordinated cluster.")
        members = [n for n in d["nodes"] if n.get("cluster") == name]
        if cluster_preflight(d, name, members):
            say("PASS — all members online and identified, quorum present, coordinated receiver and no HA resources. No shutdown sent.")
        else:
            say("FAIL — check complete membership, quorum, receiver upgrade, HA and controller placement. No shutdown sent.")
    elif cmd == "verify-clusters":
        d = json.loads((CFG / "config.json").read_text())
        say(json.dumps({name: cluster_preflight(d, name, [n for n in d["nodes"] if n.get("cluster") == name])
                        for name in d.get("clusters", {}) if cluster_mode(d, name) == "coordinated"
                        and any(n.get("cluster") == name for n in protection_targets(d))}))
    elif cmd == "verify-all":
        d = json.loads((CFG / "config.json").read_text())
        say(json.dumps(parallel(protection_targets(d), verify_node)))
    elif cmd == "web-test-ups":
        web_test_ups(args[0])
    elif cmd == "web-update-safety":
        if args or os.getuid() != pwd.getpwnam(MON).pw_uid:
            fail("Run update diagnostics as the isolated monitor account.")
        config = load()
        samples = parallel(config["ups"], read_ups)
        if not all(utility_reading(r) and r["battery_status"] == 2 for r in samples):
            say("power")
        elif not update_incidents_clear(config):
            say("incident")
        else:
            say("ready")
    elif cmd == "web-test-all-ups":
        local_test_all_ups()
    elif cmd == "discover-ups-drivers":
        if len(args)!=1 or os.getuid()!=pwd.getpwnam(MON).pw_uid:
            fail("Run read-only discovery as the isolated monitor account.")
        d=json.loads((CFG/"config.json").read_text())
        if d.get("protection") is not False or d.get("authorization"):
            fail("Disarm protection before optional multi-driver discovery.")
        selected=[u for u in d["ups"] if u["ip"]==ip(args[0])]
        if len(selected)!=1:
            fail("Select one configured UPS.")
        say(json.dumps(discover_ups_drivers(selected[0]),indent=2))
    elif cmd == "web-probe-ups":
        raw = sys.stdin.read(8193)
        if len(raw) > 8192:
            fail("UPS probe too large.")
        local_probe_ups(json.loads(raw))
    elif cmd == "web-test-all-nodes":
        if args or os.getuid() != pwd.getpwnam(MON).pw_uid:
            fail("Run receiver diagnostics as the isolated monitor account.")
        nodes = load()["nodes"]
        statuses = parallel(nodes, verify_node)
        retry = [i for i, n in enumerate(nodes) if n.get("hostkey") and statuses[i] == "unverified"]
        if retry:
            runtime_sleep(2)
            for i, status in zip(retry, parallel([nodes[i] for i in retry], verify_node)):
                statuses[i] = status
        say(json.dumps({n["ip"]: status for n, status in zip(nodes, statuses)}))
    elif cmd == "web-test-node":
        web_test_node(args[0])
    elif cmd in ("web-history","web-history-events"):
        d = json.loads((CFG / "config.json").read_text())
        address = ip(args[0])
        if not d.get("history_days", 0) or address not in {u["ip"] for u in d["ups"]}:
            fail("History is disabled or UPS is not configured.")
        try:
            if cmd == "web-history-events":
                result=history_events(STATE / "history.sqlite3", address, int(args[1]), runtime_wall())
            else:
                dropped=None
                try:
                    status=json.loads((STATE/"history-status.json").read_text())
                    if (status.get("generation")==d.get("generation")
                            and 0<=runtime_wall()-status["at"]<120
                            and type(status["dropped_session"]) is int and status["dropped_session"]>=0):
                        dropped=status["dropped_session"]
                except (OSError,ValueError,TypeError,KeyError):
                    pass
                now = runtime_wall()
                end = int(args[2]) if len(args) == 3 else int(now)
                if len(args) not in (2,3) or not 0 <= now-end <= 300:
                    fail("Invalid history anchor.")
                result=history_read(STATE / "history.sqlite3", address, int(args[1]), end,
                                    retention=d["history_days"],dropped=dropped)
            say(json.dumps(result))
        except sqlite3.Error:
            fail("History storage unavailable.")
    elif cmd == "web-telemetry":
        local_telemetry()
    elif cmd == "monitor":
        monitor()
    elif cmd == "firewall-apply":
        firewall_apply()
    else:
        fail("Unknown command.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, KeyError, IndexError, OSError, sp.SubprocessError) as e:
        # Avoid dumping command output (potentially sensitive).
        print("ERROR:", str(e), file=sys.stderr)
        sys.exit(1)
