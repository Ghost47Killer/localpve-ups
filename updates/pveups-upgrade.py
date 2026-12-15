"""Install a complete verified payload over a compatible managed appliance."""

import contextlib
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import secrets
import pwd
import stat
import subprocess as sp
import sys
import tempfile
import time

BASE = Path(__file__).resolve().parents[1] / "src"
SYSTEM = Path("/etc/systemd/system")
PREVIOUS = "0.5.4-local-lab-web"


def module(name):
    spec = importlib.util.spec_from_file_location(name, BASE / (name + ".py"))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def migrate(data, enabled):
    # Legacy installers never recorded administrator intent separately.
    d = dict(data)
    d.pop("monitor_mode", None)
    d.pop("external_host", None)
    d.pop("authorization", None)
    d.pop("manual_override", None)
    d.update(
        protection=False,
        monitor_enabled=d.get("monitor_enabled", enabled or not d["ups"]),
        revision=secrets.token_hex(16),
        generation=secrets.token_hex(16),
    )
    for u in d["ups"]:
        u.setdefault("port", 161)
        if u["version"] == "3":
            u.setdefault("level", "authPriv")
    for n in d["nodes"]:
        n.pop("receiver", None)
    return d


def checked(path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o022 or st.st_nlink != 1:
        raise RuntimeError("Unsafe managed file " + str(path))
    return st


def transaction(c, changes, backup, activate, recover, repair=None):
    repair = repair or {}
    originals = {}
    for p in changes:
        try:
            mode = checked(p)
        except FileNotFoundError:
            if p not in repair:
                raise
            originals[p] = None
            continue
        originals[p] = (p.read_text(), stat.S_IMODE(mode.st_mode), mode.st_gid)
        c.put(backup / p.name, originals[p][0], 0o600)
    try:
        for p, data in changes.items():
            c.put(p, data, *(originals[p][1:] if originals[p] is not None else repair[p]))
        activate()
    except BaseException:
        for p, data in originals.items():
            if data is None:
                p.unlink(missing_ok=True)
            else:
                c.put(p, *data)
        recover()
        raise


class MaintenanceBlocked(RuntimeError):
    """An explicit, safe-to-display maintenance refusal."""


def maintenance_preflight(c, w, data, running):
    # Independent of candidate core version: a dangling or corrupt fence is still active.
    try:
        (c.CFG / ".receiver-maintenance.json").lstat()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise MaintenanceBlocked("Cannot inspect receiver maintenance fence.") from exc
    else:
        raise MaintenanceBlocked("Receiver maintenance active; updates blocked.")
    if data.get("protection") is True or data.get("authorization") or data.get("monitor_mode") == "cluster":
        raise MaintenanceBlocked("Disable automatic shutdown protection before installing updates.")
    # Existing automatic/manual workers hold this controller lease throughout
    # dispatch. Do not create a root-owned lock in monitor-owned storage.
    path = c.STATE / "shutdown-controller-host.lock"
    if path.exists():
        try:
            with path.open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, OSError):
            raise MaintenanceBlocked("A shutdown operation is active or its lease cannot be checked.") from None
    if not data.get("ups"):
        return
    if not running:
        raise MaintenanceBlocked("Start UPS monitoring and establish utility power before installing updates.")
    try:
        telemetry = json.loads(w.monitor_command("web-telemetry", timeout=10))
        age = time.time() - telemetry["at"]
        valid = (telemetry.get("generation") == data.get("generation")
                 and 0 <= age < max(25, int(data["poll"]) * 3 + 10)
                 and all(c.utility_reading(telemetry["readings"].get(u["ip"])) for u in data["ups"]))
    except (ValueError, RuntimeError, OSError, KeyError, TypeError, AttributeError, sp.SubprocessError):
        valid = False
    if not valid:
        raise MaintenanceBlocked("Updates require fresh utility-power readings from every configured UPS. No outage or unknown power state is permitted.")


def upgrade(previous, target, *, signed_release=None):
    c = module("pveups")
    w = module("pveups-web")
    w.CORE = c
    c.root()
    c.vm_only()
    if signed_release is None:
        c.administrator()
    if (
        previous not in (PREVIOUS, "1.0.0", "1.0.1", "1.0.2")
        or target != c.VERSION
        or c.RUN.exists()
        or (c.CFG / ".removal").exists()
    ):
        raise RuntimeError("Unsupported migration or unexpected legacy marker.")
    if not w.firewall_ok():
        raise RuntimeError("Firewall unavailable.")
    mark = c.CFG / ".managed"
    config = c.CFG / "config.json"
    known = c.CFG / "known_hosts"
    for p in (
        mark,
        config,
        known,
        w.WCFG / "settings.json",
        w.WCFG / "auth.json",
        w.WCFG / "tls.key",
        w.WCFG / "tls.crt",
    ):
        checked(p)
    if mark.read_text().strip() != previous:
        raise RuntimeError("Version changed during download.")
    enabled = sp.run(["systemctl", "is-enabled", "--quiet", "pveups.service"]).returncode == 0
    running = w.active("pveups.service")
    original = json.loads(config.read_text())
    maintenance_preflight(c, w, original, running)
    d = migrate(original, enabled or running)
    w.validate_draft(d)
    settings = w.settings()
    pins = ""
    for n in d["nodes"]:
        if n.get("hostkey"):
            key = c.keypath(n["ip"])
            st = key.lstat()
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_nlink != 1
                or st.st_gid != c.group()
                or (st.st_uid, stat.S_IMODE(st.st_mode))
                not in ((pwd.getpwnam(c.MON).pw_uid, 0o400), (0, 0o440))
            ):
                raise RuntimeError("Inspect SSH private key ownership and permissions.")
            pins += n["ip"] + " " + c.keyline(n["hostkey"]) + "\n"
    if set(pins.splitlines()) != set(known.read_text().splitlines()):
        raise RuntimeError("Check configured SSH pins.")
    rules = "delete table inet pveups_guard\n" + c.firewall_text(d, settings, c.read_notification_policy())
    prior = c.capture(["nft", "list", "table", "inet", "pveups_guard"])
    restore = "delete table inet pveups_guard\n" + prior + "\n"
    for batch in (rules, restore):
        w.cmd(["nft", "-c", "-f", "-"], input=batch)
    changes = {
        c.APP: (BASE / "pveups.py").read_text(),
        w.LIB / "pveups-web.py": (BASE / "pveups-web.py").read_text(),
        c.UNIT: c.SERVICE,
        c.FWUNIT: c.FW_SERVICE,
        SYSTEM / "pveups-web.service": w.WEB_UNIT,
        SYSTEM / "pveups-web-broker.socket": w.SOCKET_UNIT,
        SYSTEM / "pveups-web-broker@.service": w.BROKER_UNIT,
        config: json.dumps(d, indent=2) + "\n",
        mark: target + "\n",
    }
    if signed_release is not None:
        # Only the trusted, independently signature-verifying maintenance
        # bootstrap calls this keyword-only path; the console CLI never does.
        previous_state = c.CFG / ".signed-release.json"
        revision = c.CFG / ".revision"
        checked(previous_state)
        checked(revision)
        prior_signed = json.loads(previous_state.read_text())
        data = signed_release
        if (data["version"] != target or data["previous"] != previous
                or data["previous_commit"] != revision.read_text().strip()
                or data["previous_commit"] != prior_signed["commit"]
                or prior_signed["version"] != previous
                or data["previous_sequence"] != prior_signed["sequence"]
                or not data["sequence"] > prior_signed["sequence"]):
            raise MaintenanceBlocked("Signed release no longer matches installed state.")
        changes[revision] = data["commit"] + "\n"
        changes[previous_state] = json.dumps(
            {k: data[k] for k in ("schema", "channel", "version", "commit", "sequence")},
            sort_keys=True) + "\n"
    repair = {p: (0o755 if p.suffix == '.py' else 0o644, 0)
              for p in changes if p not in (config, mark, c.CFG / ".revision", c.CFG / ".signed-release.json")}
    for p in changes:
        try:
            checked(p)
        except FileNotFoundError:
            if p not in repair:
                raise
    backup = Path(tempfile.mkdtemp(prefix="pveups-pre-" + target + "-", dir="/var/backups"))
    print("Private rollback backup", backup, flush=True)
    services = ["pveups-web-broker.socket", "pveups-web.service"]

    def start(batch):
        w.cmd(["systemctl", "daemon-reload"])
        w.cmd(["nft", "-f", "-"], input=batch)
        w.cmd(["systemctl", "start", *services])

    def activate():
        start(rules)
        w.reconcile(d)
        time.sleep(2)
        expected = services + (["pveups.service"] if d["monitor_enabled"] and d["ups"] else [])
        if (
            not all(map(w.active, expected))
            or not w.firewall_ok()
            or settings["bind"] + ":8443" not in w.cmd(["ss", "-H", "-lnt"]).split()
        ):
            raise RuntimeError("Post-update health checks failed.")

    def recover():
        w.cmd(["systemctl", "stop", "pveups.service", *services])
        start(restore)
        w.cmd(["systemctl", "enable" if enabled else "disable", "pveups.service"])
        if running:
            w.cmd(["systemctl", "start", "pveups.service"])

    try:
        # Recheck immediately before the first service stop; downloads and backup
        # preparation must not authorize installation on stale utility evidence.
        maintenance_preflight(c, w, original, running)
    except MaintenanceBlocked:
        raise
    try:
        w.cmd(["systemctl", "stop", "pveups.service", *services])
        transaction(c, changes, backup, activate, recover, repair)
    except BaseException:
        if not w.active("pveups-web.service") or running and not w.active("pveups.service"):
            recover()
        raise
    print("Upgrade complete. Protection is off. Verify receivers before enabling it.")


if __name__ == "__main__":
    try:
        with contextlib.ExitStack() as stack:
            for path in ("/run/lock/pveups-web-broker.lock", "/run/pveups-web-broker.lock"):
                fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                stack.callback(os.close, fd)
                if os.fstat(fd).st_uid != 0:
                    raise RuntimeError("Unsafe broker lock.")
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if len(sys.argv) != 3:
                raise RuntimeError("Expected previous and target version only.")
            upgrade(*sys.argv[1:])
    except MaintenanceBlocked as exc:
        print("Update blocked:", str(exc), file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print(
            "Upgrade failed. Check service state from the console.", type(exc).__name__, file=sys.stderr
        )
        sys.exit(1)
