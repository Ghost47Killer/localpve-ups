"""Install a complete verified payload over a compatible managed appliance."""

import contextlib
import copy
import fcntl
import hashlib
import re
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
BACKUPS = Path("/var/backups")
MSTATE = Path("/var/lib/pveups-maintenance")
RECOVERY_PROTOCOL = 1
RECOVERY = ".update-recovery.json"
WRITE_FENCE = ".update-write-in-progress"
GATED_UNITS = ("pveups.service", "pveups-web.service", "pveups-web-broker.socket",
               "pveups-web-broker@.service", "pveups-manual-worker.service")
SERVICES = ["pveups-web-broker.socket", "pveups-web.service"]
MAX_FILE = 4 * 1024 * 1024
FIREWALL_GUARD_NAME = "pveups-update-firewall-guard.py"
FIREWALL_GATE = "[Service]\nExecStartPre=/usr/bin/python3 -I /usr/local/libexec/" + FIREWALL_GUARD_NAME + "\n"
FIREWALL_GUARD_SOURCE = "\"\"\"Fixed boot safety guard for interrupted signed UPS Control updates.\"\"\"\nimport os\nfrom pathlib import Path\nimport subprocess\nimport sys\n\nFENCE = Path(\"/etc/pveups/.update-write-in-progress\")\nNFT = \"/usr/sbin/nft\"\nRULES = \"\"\"table inet pveups_guard {\n chain input { type filter hook input priority 0; policy drop; iifname \"lo\" accept; }\n chain output { type filter hook output priority 0; policy drop; oifname \"lo\" accept; }\n chain forward { type filter hook forward priority 0; policy drop; }\n}\n\"\"\"\n\n\ndef guard(fence=FENCE, runner=subprocess.run):\n    try:\n        fence.lstat()\n    except FileNotFoundError:\n        return 0\n    except OSError:\n        # Cannot establish absence. Treat the write as incomplete.\n        pass\n    common = dict(text=True, timeout=15, env={\"PATH\":\"/usr/sbin:/usr/bin:/sbin:/bin\",\"LC_ALL\":\"C\"})\n    prior = runner([NFT,\"list\",\"table\",\"inet\",\"pveups_guard\"],capture_output=True,**common)\n    batch = (\"delete table inet pveups_guard\\n\" if prior.returncode==0 else \"\") + RULES\n    # The independent guard installs only its own table. The normal\n    # firewall executable is not allowed to run against mixed source/config.\n    runner([NFT,\"-c\",\"-f\",\"-\"],input=batch,check=True,**common)\n    runner([NFT,\"-f\",\"-\"],input=batch,check=True,**common)\n    print(\"Interrupted UPS Control update: network restricted; use hypervisor console.\",file=sys.stderr)\n    return 1\n\n\nif __name__==\"__main__\":\n    sys.exit(guard())\n"
PHASES = ("prepared", "writing", "activating", "rolling_back", "committed", "rolled_back")


def module(name):
    spec = importlib.util.spec_from_file_location(name, BASE / (name + ".py"))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def migrate(data, enabled):
    # Legacy installers never recorded administrator intent separately.
    d = copy.deepcopy(data)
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
    # Existing explicit settings, including disabled history, are preserved.
    d.setdefault("history_days", 14)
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


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def remove_durable(path):
    path.unlink(missing_ok=True)
    sync_dir(path.parent)


def read_private(path, *, private=True):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1
                or st.st_mode & (0o077 if private else 0o022)):
            raise MaintenanceBlocked("Unsafe recovery file.")
        raw = stream.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise MaintenanceBlocked("Oversized recovery file.")
    return raw.decode("utf-8")


def private_backup(path):
    if path.parent != BACKUPS or not re.fullmatch(r"pveups-pre-[0-9.]+-[a-z0-9_]{8}", path.name):
        raise MaintenanceBlocked("Invalid recovery backup path.")
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o700:
        raise MaintenanceBlocked("Unsafe recovery backup directory.")
    return path


def managed_paths(c, w):
    return {c.APP, w.LIB / "pveups-web.py", c.UNIT, c.FWUNIT,
            SYSTEM / "pveups-web.service", SYSTEM / "pveups-web-broker.socket",
            SYSTEM / "pveups-web-broker@.service", c.CFG / "config.json",
            c.CFG / ".managed", c.CFG / ".revision", c.CFG / ".signed-release.json"}


def marker(c, record, phase):
    if phase not in PHASES:
        raise MaintenanceBlocked("Invalid recovery phase.")
    record = dict(record, phase=phase)
    c.put(c.CFG / RECOVERY, canonical(record), 0o600)
    return record


def install_boot_gates(c, w):
    # Persistent, inert when no write is pending. Protect even old unit
    # definitions after abrupt power loss while their files are inconsistent.
    helper = w.LIB / FIREWALL_GUARD_NAME
    if os.path.lexists(helper):
        if read_private(helper, private=False) != FIREWALL_GUARD_SOURCE:
            raise MaintenanceBlocked("Existing firewall recovery guard differs.")
    else:
        c.put(helper, FIREWALL_GUARD_SOURCE, 0o644)
    content = "[Unit]\nConditionPathExists=!" + str(c.CFG / WRITE_FENCE) + "\n"
    for unit, gate in [(name, content) for name in GATED_UNITS] + [("pveups-firewall.service", FIREWALL_GATE)]:
        directory = SYSTEM / (unit + ".d")
        if not directory.exists():
            directory.mkdir(mode=0o755)
            sync_dir(SYSTEM)
        st = directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o022:
            raise MaintenanceBlocked("Unsafe update gate directory.")
        path = directory / "90-pveups-update-recovery.conf"
        if os.path.lexists(path):
            if read_private(path, private=False) != gate:
                raise MaintenanceBlocked("Existing update gate differs.")
        else:
            c.put(path, gate, 0o644)
    w.cmd(["systemctl", "daemon-reload"])


def prepare_recovery(c, w, changes, repair, backup, prior, enabled, running, signed,
                     *, before_publish=None):
    """Sync the rollback plan; recheck admission before publishing the marker."""
    if os.path.lexists(c.CFG / RECOVERY) or os.path.lexists(c.CFG / WRITE_FENCE):
        raise MaintenanceBlocked("Existing update recovery requires console inspection.")
    private_backup(backup)
    if set(changes) != managed_paths(c, w) or len({p.name for p in changes}) != len(changes):
        raise MaintenanceBlocked("Unexpected signed update inventory.")
    entries = {}
    for path, new in changes.items():
        try:
            st = checked(path)
        except FileNotFoundError:
            if path not in repair:
                raise
            old = None
            mode, gid = repair[path]
        else:
            raw = read_private(path, private=False)
            old = digest(raw)
            mode, gid = stat.S_IMODE(st.st_mode), st.st_gid
            c.put(backup / path.name, raw, 0o600)
        entries[str(path)] = dict(old=old, new=digest(new), mode=mode, gid=gid)
    c.put(backup / "firewall.nft", prior + "\n", 0o600)
    plan = dict(schema=1, files=entries, firewall=digest(prior + "\n"),
                enabled=bool(enabled), running=bool(running),
                signed={k: signed[k] for k in ("version", "commit", "sequence",
                                                "previous", "previous_commit", "previous_sequence", "channel")})
    raw = canonical(plan)
    c.put(backup / "plan.json", raw, 0o600)
    sync_dir(backup)
    sync_dir(BACKUPS)
    install_boot_gates(c, w)
    # Backup writes, fsync and daemon-reload may take time. Recheck utility
    # and idle conditions after those operations, while no recovery marker
    # or write fence exists. Refusal leaves only an inert private backup.
    if before_publish is not None:
        before_publish()
    return marker(c, dict(schema=1, backup=str(backup), plan=digest(raw)), "prepared")


def load_recovery(c, w):
    record = json.loads(read_private(c.CFG / RECOVERY))
    if (not isinstance(record, dict) or set(record) != {"schema", "backup", "plan", "phase"}
            or record["schema"] != 1 or record["phase"] not in PHASES):
        raise MaintenanceBlocked("Invalid recovery marker.")
    backup = private_backup(Path(record["backup"]))
    raw = read_private(backup / "plan.json")
    if digest(raw) != record["plan"]:
        raise MaintenanceBlocked("Recovery plan digest differs.")
    plan = json.loads(raw)
    if (not isinstance(plan, dict) or set(plan) != {"schema", "files", "firewall", "enabled", "running", "signed"}
            or plan["schema"] != 1 or set(plan["files"]) != {str(p) for p in managed_paths(c, w)}
            or type(plan["enabled"]) is not bool or type(plan["running"]) is not bool):
        raise MaintenanceBlocked("Invalid recovery plan.")
    if digest(read_private(backup / "firewall.nft")) != plan["firewall"]:
        raise MaintenanceBlocked("Recovery firewall digest differs.")
    signed = plan["signed"]
    if (set(signed) != {"version", "commit", "sequence", "previous", "previous_commit", "previous_sequence", "channel"}
            or not all(re.fullmatch(r"[0-9a-f]{40}", signed[k]) for k in ("commit", "previous_commit"))
            or signed["channel"] not in ("development", "production")
            or type(signed["sequence"]) is not int or type(signed["previous_sequence"]) is not int
            or not 0 <= signed["previous_sequence"] < signed["sequence"]):
        raise MaintenanceBlocked("Invalid recovery release identity.")
    for name, entry in plan["files"].items():
        if (not isinstance(entry, dict) or set(entry) != {"old", "new", "mode", "gid"}
                or not isinstance(entry["new"], str) or not re.fullmatch(r"[0-9a-f]{64}", entry["new"])
                or type(entry["mode"]) is not int or entry["mode"] & ~0o777 or entry["mode"] & 0o022
                or type(entry["gid"]) is not int or not 0 <= entry["gid"] < 2**32):
            raise MaintenanceBlocked("Invalid recovery file entry.")
        if entry["old"] is not None and digest(read_private(backup / Path(name).name)) != entry["old"]:
            raise MaintenanceBlocked("Recovery preimage differs.")
    return record, backup, plan


def current_file(path, entry):
    try:
        st = checked(path)
    except FileNotFoundError:
        return None
    if stat.S_IMODE(st.st_mode) != entry["mode"] or st.st_gid != entry["gid"]:
        raise MaintenanceBlocked("Managed file metadata drift; recovery refused.")
    return digest(read_private(path, private=False))


def check_inventory(plan, version=None):
    for name, entry in plan["files"].items():
        actual = current_file(Path(name), entry)
        allowed = (entry[version],) if version else (entry["old"], entry["new"])
        if actual not in allowed:
            raise MaintenanceBlocked("Managed file drift; recovery refused.")


def invalidate_pending_indexes(c):
    """Stopped services and admission locks required; retain pending evidence."""
    for mode in ("automatic", "manual"):
        directory = c.STATE / (mode + "-pending")
        try:
            st = directory.lstat()
        except FileNotFoundError:
            continue
        owner = pwd.getpwnam(c.MON).pw_uid
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or stat.S_IMODE(st.st_mode) != 0o700:
            raise MaintenanceBlocked("Unsafe pending operation index.")
        ready = directory / "ready.json"
        try:
            st = ready.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != owner
                or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600):
            raise MaintenanceBlocked("Unsafe pending operation index stamp.")
        remove_durable(ready)


def signed_idle(w, data=None):
    if data is not None and data.get("manual_override"):
        raise MaintenanceBlocked("Clear the manual readiness override before maintenance.")
    job = w.read_manual_job()
    if job is not None and job["state"] not in ("completed", "expired"):
        raise MaintenanceBlocked("Manual authorization or operation unresolved.")


def write_fence(c, w, record, phase):
    install_boot_gates(c, w)
    c.put(c.CFG / WRITE_FENCE, record["plan"] + "\n", 0o600)
    record = marker(c, record, phase)
    w.cmd(["systemctl", "stop", "pveups.service", *SERVICES])
    invalidate_pending_indexes(c)
    return record


def restore_firewall(w, backup):
    # Reboot may have removed the table. Never flush unrelated tables.
    raw = read_private(backup / "firewall.nft")
    if sp.run(["nft", "list", "table", "inet", "pveups_guard"],
              stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode == 0:
        raw = "delete table inet pveups_guard\n" + raw
    w.cmd(["nft", "-c", "-f", "-"], input=raw)
    w.cmd(["nft", "-f", "-"], input=raw)


def recover_services(c, w, backup, plan):
    w.cmd(["systemctl", "daemon-reload"])
    w.cmd(["systemctl", "start", "pveups-firewall.service"])
    restore_firewall(w, backup)
    w.cmd(["systemctl", "enable" if plan["enabled"] else "disable", "pveups.service"])
    w.cmd(["systemctl", "start", *SERVICES])
    if plan["running"]:
        w.cmd(["systemctl", "start", "pveups.service"])
    expected = SERVICES + (["pveups.service"] if plan["running"] else [])
    if not all(map(w.active, expected)) or not w.firewall_ok():
        raise MaintenanceBlocked("Recovered service health check failed.")


def finish_recovery(c, w, record, backup, plan, phase):
    # A terminal receipt precedes clearing the controller fence. If killed
    # during finalization, the same recovery command can safely repeat.
    check_inventory(plan, "new" if phase == "committed" else "old")
    if os.path.lexists(c.CFG / WRITE_FENCE):
        raise MaintenanceBlocked("Write fence still present.")
    signed = plan["signed"]
    operation = MSTATE / "operation.json"
    if os.path.lexists(operation):
        prior = json.loads(read_private(operation))
        if prior.get("commit") != signed["commit"] or prior.get("version") != signed["version"]:
            raise MaintenanceBlocked("Browser operation identity differs.")
        c.put(operation, canonical(dict(state="completed" if phase == "committed" else "rolled_back",
                                        version=signed["version"], commit=signed["commit"], at=time.time())), 0o600)
    c.put(backup / "receipt.json", canonical(dict(phase=phase, plan=record["plan"], signed=signed)), 0o600)
    remove_durable(c.CFG / RECOVERY)


def recover_signed(c, w):
    """Explicit trusted-console recovery. Never replay an interrupted update."""
    record, backup, plan = load_recovery(c, w)
    if record["phase"] == "committed":
        check_inventory(plan, "new")
        if not w.firewall_ok() or not all(map(w.active, SERVICES)):
            raise MaintenanceBlocked("Committed installation requires service inspection.")
        finish_recovery(c, w, record, backup, plan, "committed")
        return "committed"
    check_inventory(plan)
    record = write_fence(c, w, record, "rolling_back")
    for name, entry in plan["files"].items():
        path = Path(name)
        if entry["old"] is None:
            remove_durable(path)
        else:
            c.put(path, read_private(backup / path.name), entry["mode"], entry["gid"])
    check_inventory(plan, "old")
    remove_durable(c.CFG / WRITE_FENCE)
    recover_services(c, w, backup, plan)
    record = marker(c, record, "rolled_back")
    finish_recovery(c, w, record, backup, plan, "rolled_back")
    return "rolled_back"


class MaintenanceBlocked(RuntimeError):
    """An explicit, safe-to-display maintenance refusal."""


def maintenance_preflight(c, w, data, running):
    if any(os.path.lexists(c.CFG / name) for name in (RECOVERY, WRITE_FENCE, ".signed-provision.json")):
        raise MaintenanceBlocked("Interrupted signed update requires trusted-console recovery.")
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


def supported_migration(previous, target):
    # Only the explicitly supported 1.0 schema family, including repair.
    # The verified candidate is authoritative; never accept a downgrade.
    version = re.compile(r"1\.0\.(0|[1-9][0-9]?)")
    wanted = version.fullmatch(target)
    source = version.fullmatch(previous)
    return bool(wanted and int(wanted[1]) < 80 and
                (previous == PREVIOUS or source and int(source[1]) <= int(wanted[1])))


def update_safety(c, w, config, *, candidate=False):
    signed_idle(w, config)
    if not w.firewall_ok() or not c.incident_capacity_available(config["nodes"]):
        raise MaintenanceBlocked("Restore firewall and incident storage capacity.")
    if candidate:
        # The installed version may predate this diagnostic. Run the verified
        # candidate as the isolated monitor, never read its mutable files as root.
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "check.py"
            path.write_bytes((BASE / "pveups.py").read_bytes())
            path.chmod(0o644)
            Path(folder).chmod(0o711)
            result = sp.run(["runuser", "-u", c.MON, "--", "/usr/bin/python3", "-I",
                             str(path), "web-update-safety"], timeout=45, text=True,
                            capture_output=True, check=True).stdout.strip()
    else:
        result = w.monitor_command("web-update-safety", timeout=45)
    if result != "ready":
        raise MaintenanceBlocked("Unresolved shutdown incident or operation." if result == "incident"
                                 else "Healthy utility power required on every UPS.")


def finish_protection(c, w, expected, installed):
    """One-shot continuation under maintenance locks. Never persisted or replayed."""
    def final_check():
        if any(path.read_text() != content for path, content in installed.items()):
            raise MaintenanceBlocked("Installed files or configuration changed.")
        if w.draft() != expected or c.receiver_maintenance_active() or os.path.lexists(c.CFG / ".removal"):
            raise MaintenanceBlocked("Configuration changed or maintenance resumed.")
        if not all(w.active(name) for name in SERVICES):
            raise MaintenanceBlocked("Controller services unavailable.")
        maintenance_preflight(c, w, expected, w.active("pveups.service"))
        update_safety(c, w, expected)

    try:
        if w.draft() != expected:
            raise MaintenanceBlocked("Configuration changed.")
        statuses = json.loads(w.monitor_command("web-test-all-nodes", timeout=85))
        if (not expected["nodes"] or any(not n.get("hostkey") for n in expected["nodes"])
                or statuses != {n["ip"]: "live" for n in expected["nodes"]}):
            raise MaintenanceBlocked("Verify all pinned receivers in Proxmox management.")
        w.perform("enable_protection", dict(confirm="yes", revision=expected["revision"]),
                  before_arm=final_check)
        return "Protection restored after verification."
    except MaintenanceBlocked as exc:
        return "Automatic rearm blocked. " + str(exc)
    except w.DiagnosticError:
        return "Automatic rearm blocked. Check restricted receiver access and UPS diagnostics."
    except ValueError as exc:
        if type(exc) is ValueError and str(exc).startswith(("Receiver verification", "Coordinated cluster", "Incident storage", "Configuration changed", "Monitor startup", "Restore the managed")):
            return "Automatic rearm blocked. " + str(exc)
        return "Automatic rearm blocked. Review controller and policy validation."
    except Exception:
        return "Automatic rearm blocked. Review controller, policy, receiver and UPS readiness."


def upgrade(previous, target, *, signed_release=None, github=None, console_commit=None, config_digest=None):
    c = module("pveups")
    w = module("pveups-web")
    w.CORE = c
    c.root()
    c.vm_only()
    # The fixed, root-owned GitHub service supplies a live authorization
    # callback under the controller locks. No CLI argument selects this path.
    if github is not None:
        if (signed_release is not None or not os.environ.get("INVOCATION_ID")
                or not re.fullmatch("[0-9a-f]{40}", github[0])):
            raise MaintenanceBlocked("Invalid GitHub service authorization.")
        github[1]()
    if signed_release is None:
        if github is None:
            c.administrator()
        if os.path.lexists(c.CFG / ".signed-release.json"):
            raise MaintenanceBlocked("Signed installation must use the verified signed update path.")
    if (
        not supported_migration(previous, target)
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
    raw_config = config.read_text()
    if console_commit is not None and digest(raw_config) != config_digest:
        raise MaintenanceBlocked("Configuration changed during console update. Restart from a fresh check.")
    original = json.loads(raw_config)
    armed = original.get("protection") is True
    authorized = (github is not None and len(github) == 3 and github[2] is True
                  or signed_release is not None and signed_release.get("maintain_protection") is True
                  or console_commit is not None)
    if console_commit is not None and (github is not None or signed_release is not None
                                       or not re.fullmatch("[0-9a-f]{40}", console_commit)):
        raise MaintenanceBlocked("Invalid console update.")
    admission = copy.deepcopy(original)
    if armed:
        if (not authorized or not original.get("authorization") or not original.get("revision")
                or not original.get("monitor_enabled") or previous == target):
            raise MaintenanceBlocked("Authorize temporary disarm for a verified version upgrade.")
        c.validate(original)
        w.disarm(admission)
    maintenance_preflight(c, w, admission, running)
    d = migrate(original, enabled or running)
    for name in d.get("clusters", {}):
        spec = c.cluster_settings(d, name)
        if spec["mode"] == "coordinated" and spec.get("deadline", 180) < c.COORDINATED_MIN_DEADLINE:
            raise MaintenanceBlocked("Existing coordinated deadline below candidate minimum. "
                                     "Review and save at least %d seconds before upgrading." %
                                     c.COORDINATED_MIN_DEADLINE)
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
    if github is not None or console_commit is not None:
        checked(c.CFG / ".revision")
        changes[c.CFG / ".revision"] = (console_commit or github[0]) + "\n"
    if signed_release is not None:
        # Only the trusted, independently signature-verifying maintenance
        # bootstrap calls this keyword-only path; the console CLI never does.
        previous_state = c.CFG / ".signed-release.json"
        revision = c.CFG / ".revision"
        checked(previous_state)
        checked(revision)
        prior_signed = json.loads(previous_state.read_text())
        data = signed_release
        if (data.get("channel") != "production" or prior_signed.get("channel") != "production"
                or data["version"] != target or data["previous"] != previous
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
    backup = Path(tempfile.mkdtemp(prefix="pveups-pre-" + target + "-", dir=BACKUPS))
    print("Private rollback backup", backup, flush=True)
    services = ["pveups-web-broker.socket", "pveups-web.service"]

    def start(batch):
        w.cmd(["systemctl", "daemon-reload"])
        w.cmd(["nft", "-f", "-"], input=batch)
        w.cmd(["systemctl", "start", *services])

    def activate():
        if (github is not None or console_commit is not None) and any(path.read_text() != content for path, content in changes.items()):
            raise RuntimeError("Downloaded update differs from installed files.")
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
        invalidate_pending_indexes(c)
        start(restore)
        w.cmd(["systemctl", "enable" if enabled else "disable", "pveups.service"])
        if running:
            w.cmd(["systemctl", "start", "pveups.service"])

    try:
        # Recheck immediately before the first service stop; downloads and backup
        # preparation must not authorize installation on stale utility evidence.
        if github is not None:
            github[1]()
            signed_idle(w, original)
        if armed:
            update_safety(c, w, original, candidate=True)
        maintenance_preflight(c, w, admission, running)
        if json.loads(config.read_text()) != original:
            raise MaintenanceBlocked("Configuration changed before maintenance.")
        if armed:
            # Rollback and interrupted signed recovery may only restore OFF.
            admission["revision"] = secrets.token_hex(16)
            # The isolated probe already opened this lease as the monitor.
            # Do not interrupt an operation that won the race after preflight.
            with (c.STATE / "shutdown-controller-host.lock").open("rb") as lease:
                try:
                    fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise MaintenanceBlocked("A shutdown operation started during admission.") from None
                if json.loads(config.read_text()) != original or c.receiver_maintenance_active():
                    raise MaintenanceBlocked("Configuration or maintenance changed during admission.")
                c.put(config, json.dumps(admission, indent=2) + "\n", 0o640, c.group())
                original = admission
                w.cmd(["systemctl", "stop", "pveups.service"])
            w.reconcile(original)
            update_safety(c, w, original, candidate=True)
    except MaintenanceBlocked:
        raise
    if signed_release is not None:
        signed_idle(w, original)
        def final_admission():
            maintenance_preflight(c, w, original, running)
            signed_idle(w, original)

        record = prepare_recovery(c, w, changes, repair, backup, prior, enabled, running,
                                  signed_release, before_publish=final_admission)
        # No automatic rollback after an abrupt or ambiguous failure; the
        # persisted plan and gate remain available for the console operator.
        signed_idle(w, original)
        record = write_fence(c, w, record, "writing")
        _, _, plan = load_recovery(c, w)
        check_inventory(plan, "old")
        for path, content in changes.items():
            entry = plan["files"][str(path)]
            c.put(path, content, entry["mode"], entry["gid"])
        check_inventory(plan, "new")
        record = marker(c, record, "activating")
        remove_durable(c.CFG / WRITE_FENCE)
        activate()
        check_inventory(plan, "new")
        record = marker(c, record, "committed")
        finish_recovery(c, w, record, backup, plan, "committed")
    else:
        try:
            w.cmd(["systemctl", "stop", "pveups.service", *services])
            invalidate_pending_indexes(c)
            transaction(c, changes, backup, activate, recover, repair)
        except BaseException:
            if not w.active("pveups-web.service") or running and not w.active("pveups.service"):
                recover()
            raise
    if armed:
        # The caller first checks its release receipt and installed bytes.
        consumed = False
        def resume():
            nonlocal consumed
            if consumed:
                raise MaintenanceBlocked("Protection restoration already consumed.")
            consumed = True
            return finish_protection(c, w, d, changes)
        return resume
    # Refresh evidence only after the application transaction and signed
    # recovery inventory are finalized. Never rearm on connectivity failure.
    if d["nodes"]:
        try:
            statuses = w.refresh_receiver_statuses(w.draft())
            print("Post-update receiver verification: %d/%d ready." %
                  (sum(v == "live" for v in statuses.values()), len(statuses)))
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, sp.SubprocessError):
            print("Receiver verification incomplete; use Refresh all nodes in Proxmox management.")
    print("Upgrade complete. Protection is off. Review readiness before enabling it.")


if __name__ == "__main__":
    try:
        with contextlib.ExitStack() as stack:
            for path in ("/run/lock/pveups-web-broker.lock", "/run/pveups-web-broker.lock"):
                fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                stack.callback(os.close, fd)
                if os.fstat(fd).st_uid != 0:
                    raise RuntimeError("Unsafe broker lock.")
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if sys.argv[1:] == ["--recover"]:
                for path in (Path("/usr/local/libexec"), Path("/run/pveups-install.lock")):
                    flags = os.O_RDONLY | os.O_DIRECTORY if path.is_dir() else os.O_CREAT | os.O_RDWR
                    fd = os.open(path, flags | os.O_NOFOLLOW, 0o600)
                    stack.callback(os.close, fd)
                    if os.fstat(fd).st_uid != 0:
                        raise RuntimeError("Unsafe recovery lock.")
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                c = module("pveups")
                w = module("pveups-web")
                w.CORE = c
                c.root()
                c.vm_only()
                c.administrator()
                signed_idle(w)
                print("Signed update recovery:", recover_signed(c, w))
            elif len(sys.argv) == 6 and sys.argv[3] == "--maintain-protection":
                finish = upgrade(*sys.argv[1:3], console_commit=sys.argv[4], config_digest=sys.argv[5])
                if finish:
                    print(finish())
            elif len(sys.argv) == 3:
                upgrade(*sys.argv[1:])
            else:
                raise RuntimeError("Expected previous and target version or --recover.")
    except MaintenanceBlocked as exc:
        print("Update blocked:", str(exc), file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print(
            "Upgrade failed. Check service state from the console.", type(exc).__name__, file=sys.stderr
        )
        sys.exit(1)
