"""Explicit, trusted-console provisioning of optional UPS Control services.

Run from a reviewed checkout matching the installed core, using sudo from
a normal administrator. No Internet access, automatic key generation or
arbitrary web-supplied code. The default appliance installer stays unchanged.
"""
import argparse
import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LIB = Path("/usr/local/libexec")
UNITS = Path("/etc/systemd/system")
CFG = Path("/etc/pveups")
NCFG = Path("/etc/pveups-notify")
MSTATE = Path("/var/lib/pveups-maintenance")
NOTIFY = "pveups-notify"
MARK = NCFG / ".managed"
MAX_CONFIG = 65536
# Independently audited second checkpoint, not arbitrary historical inputs.
LEGACY_BOOTSTRAP_SHA = "906733a8f2fe0123261f665c582c5253baee15fd0234273772f12eb963b42597"
LEGACY_CORE_SHA = "8b55a28b86e3479e7fdc6b08189b7c7b8403a07afe46b8bfe274b5687a2e9a4f"


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def read_regular(path, *, root=False, limit=4*1024*1024):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                or root and (st.st_uid != 0 or st.st_mode & 0o022)):
            raise RuntimeError("Unsafe provisioning file.")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise RuntimeError("Provisioning file too large.")
    return data


def private_directory(path, mode=0o700, gid=0):
    if not path.exists():
        path.mkdir(mode=mode)
        os.chown(path, 0, gid)
        path.chmod(mode)
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_gid != gid or stat.S_IMODE(st.st_mode) != mode:
        raise RuntimeError("Unexpected optional service directory ownership or mode.")


@contextlib.contextmanager
def locks():
    with contextlib.ExitStack() as stack:
        fd = os.open(LIB, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for name in ("/run/pveups-install.lock", "/run/lock/pveups-web-broker.lock", "/run/pveups-web-broker.lock"):
            fd = os.open(name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            stack.callback(os.close, fd)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o022:
                raise RuntimeError("Unsafe maintenance lock.")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def run(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=45)


def installed_core():
    path = LIB / "pveups.py"
    if read_regular(path, root=True) != read_regular(ROOT / "src/pveups.py"):
        raise RuntimeError("Reviewed checkout must exactly match the installed controller core.")
    core = load(path, "installed_core")
    core.root()
    core.vm_only()
    core.administrator()
    if core.receiver_maintenance_active():
        raise RuntimeError("Maintenance recovery must be resolved before provisioning.")
    if not run("systemctl", "is-active", "--quiet", "pveups-firewall.service", check=False).returncode == 0:
        raise RuntimeError("Managed firewall must be active.")
    if (CFG / ".removal").exists():
        raise RuntimeError("Endpoint removal is incomplete.")
    return core


def current_config():
    data = json.loads(read_regular(CFG / "config.json", root=True, limit=MAX_CONFIG))
    if data.get("protection") or data.get("authorization"):
        raise RuntimeError("Disable automatic shutdown protection before optional service maintenance.")
    return data


def protected_addresses(config, settings):
    return {n["ip"] for n in config["ups"] + config["nodes"]} | {settings["bind"]}


def egress_entries(agent, destinations, protected):
    agent.firewall_rules(destinations, protected)
    return [dict(address=a, port=p) for a, p in sorted({
        (d["address"], d["port"]) for d in destinations.values() if d["enabled"]
    })]


def checked_target(path):
    if path.is_symlink():
        raise RuntimeError("Refusing a symlink in optional service installation.")
    if path.exists():
        read_regular(path, root=True)


def write_source(core, path, source, mode=0o644):
    checked_target(path)
    core.put(path, read_regular(source).decode(), mode, 0)


def notify_stop():
    # Stop the ingress first so it cannot reactivate the sender during changes.
    run("systemctl", "disable", "--now", "pveups-notify.socket", check=False)
    run("systemctl", "stop", "pveups-notify.service", check=False)
    for name in ("pveups-notify.socket", "pveups-notify.service"):
        state = run("systemctl", "show", "-p", "ActiveState", "--value", name, check=False).stdout.strip()
        if state not in ("inactive", "failed", ""):
            raise RuntimeError("Notification service did not stop.")


def notification_install(core, source):
    config = current_config()
    settings = json.loads(read_regular(Path("/etc/pveups-web/settings.json"), root=True))
    agent = load(ROOT / "src/pveups-notify.py", "candidate_notify")
    raw = read_regular(source, limit=MAX_CONFIG)
    raw_config = json.loads(raw)
    destinations = agent.validate_destinations(raw_config)
    entries = egress_entries(agent, destinations, protected_addresses(config, settings))
    # Validate before modifying users, files or network policy.
    core.notification_pairs(entries)
    managed = MARK.exists()
    if managed and read_regular(MARK, root=True) != b"pveups-notify-v1\n":
        raise RuntimeError("Unrecognized notification installation marker.")
    files = [LIB / "pveups-notify.py",
             UNITS / "pveups-notify.socket", UNITS / "pveups-notify.service"]
    modules = LIB / "pveups_modules"
    names = ("notifications.py", "notification_transport.py", "notification_worker.py")
    files.extend(modules / name for name in names)
    if not managed and (NCFG.exists() or NCFG.is_symlink() or any(p.exists() or p.is_symlink() for p in files)):
        raise RuntimeError("Unmanaged notification files already exist; inspect before provisioning.")
    try:
        user = pwd.getpwnam(NOTIFY)
        if not managed:
            raise RuntimeError("Unmanaged notification account already exists.")
    except KeyError:
        if managed:
            raise RuntimeError("Managed notification account is missing.")
        run("useradd", "--system", "--user-group", "--no-create-home",
            "--home-dir", "/var/lib/pveups-notify", "--shell", "/usr/sbin/nologin", NOTIFY)
        user = pwd.getpwnam(NOTIFY)
    if user.pw_uid == 0 or user.pw_shell != "/usr/sbin/nologin":
        raise RuntimeError("Unsafe notification service account.")
    private_directory(NCFG, 0o750, user.pw_gid)
    if not managed:
        core.put(MARK, "pveups-notify-v1\n", 0o600)
    notify_stop()
    # First revoke old egress. Errors leave notification delivery disabled.
    core.put(NCFG / "egress.json", "[]\n", 0o600)
    core.firewall_apply_config(config)
    try:
        private_directory(modules, 0o755)
        write_source(core, LIB / "pveups-notify.py", ROOT / "src/pveups-notify.py")
        for name in names:
            write_source(core, modules / name, ROOT / "src/pveups_modules" / name)
        units = load(ROOT / "src/pveups_modules/notification_service.py", "notify_units")
        for name, value in (("pveups-notify.socket", units.SOCKET_UNIT), ("pveups-notify.service", units.SERVICE_UNIT)):
            checked_target(UNITS / name)
            core.put(UNITS / name, value)
        core.put(NCFG / "config.json", json.dumps(raw_config, indent=2) + "\n", 0o640, user.pw_gid)
        core.put(NCFG / "egress.json", json.dumps(entries) + "\n", 0o600)
        core.firewall_apply_config(config)
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", "pveups-notify.socket")
    except BaseException:
        try:
            notify_stop()
        finally:
            core.put(NCFG / "egress.json", "[]\n", 0o600)
            core.firewall_apply_config(config)
        raise
    print("Notification ingress enabled. Delivery requires a valid configured TLS endpoint.")


def notification_disable(core):
    config = current_config()
    if read_regular(MARK, root=True) != b"pveups-notify-v1\n":
        raise RuntimeError("No managed notification service.")
    notify_stop()
    core.put(NCFG / "egress.json", "[]\n", 0o600)
    core.firewall_apply_config(config)
    print("Notifications disabled; private configuration and queue retained.")


def notification_artifacts():
    units = load(ROOT / "src/pveups_modules/notification_service.py", "notify_units")
    files = {UNITS / "pveups-notify.socket": units.SOCKET_UNIT.encode(),
             UNITS / "pveups-notify.service": units.SERVICE_UNIT.encode(),
             LIB / "pveups-notify.py": read_regular(ROOT / "src/pveups-notify.py")}
    for name in ("notifications.py", "notification_transport.py", "notification_worker.py"):
        files[LIB / "pveups_modules" / name] = read_regular(ROOT / "src/pveups_modules" / name)
    return files


def notification_unit_state(unit):
    fields = {}
    keys = ("LoadState", "ActiveState", "Job", "FragmentPath", "DropInPaths")
    result = run("systemctl", "show", *("--property=" + k for k in keys), unit.name, check=False)
    for line in result.stdout.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in keys or key in fields:
            raise RuntimeError("Unexpected notification unit inspection.")
        fields[key] = value
    if set(fields) != set(keys) or fields["DropInPaths"]:
        raise RuntimeError("Notification unit cannot be verified.")
    if fields["LoadState"] == "not-found" and not fields["FragmentPath"] and fields["ActiveState"] == "inactive" and fields["Job"] in ("", "0"):
        return "absent"
    if result.returncode == 0 and fields["LoadState"] == "loaded" and fields["FragmentPath"] == str(unit):
        return "idle" if fields["ActiveState"] == "inactive" and fields["Job"] in ("", "0") else "busy"
    raise RuntimeError("Unexpected effective notification unit.")


def notification_remove(core):
    """Remove only reviewed executable artifacts, retaining private queue/config."""
    config = current_config()
    if config.get("protection") is not False or config.get("manual_override"):
        raise RuntimeError("Disarm protection before optional service removal.")
    if read_regular(MARK, root=True) != b"pveups-notify-v1\n":
        raise RuntimeError("No managed notification service.")
    user = pwd.getpwnam(NOTIFY)
    if user.pw_uid == 0 or user.pw_shell != "/usr/sbin/nologin":
        raise RuntimeError("Unsafe notification service account.")
    private_directory(NCFG, 0o750, user.pw_gid)
    files = notification_artifacts()
    units = [p for p in files if p.parent == UNITS]
    for path, raw in files.items():
        if os.path.lexists(path):
            exact_provision_file(path, raw, 0o644)
    for unit in units:
        notification_unit_state(unit)
    # Revocation is durable before unit removal. No queue, account, config
    # or history deletion; an interrupted transmission stays uncertain.
    core.put(NCFG / "egress.json", "[]\n", 0o600)
    core.firewall_apply_config(config)
    for unit in units:
        if notification_unit_state(unit) != "absent":
            run("systemctl", "disable", "--now", unit.name, check=False)
            run("systemctl", "stop", unit.name)
        if notification_unit_state(unit) not in ("idle", "absent"):
            raise RuntimeError("Notification unit did not stop.")
    for path, raw in files.items():
        if os.path.lexists(path):
            exact_provision_file(path, raw, 0o644)
            path.unlink()
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    run("systemctl", "daemon-reload")
    if any(notification_unit_state(unit) != "absent" for unit in units):
        raise RuntimeError("Notification unit remains loaded.")
    print("Notification runtime removed; account, configuration, queue and managed marker retained. Re-provision explicitly.")


def trust_state(channel, version, commit, sequence):
    if channel not in ("development", "production"):
        raise RuntimeError("Invalid release channel.")
    if not re.fullmatch(r"[1-9][0-9]{0,3}\.[0-9]{1,4}\.[0-9]{1,4}", version):
        raise RuntimeError("Browser maintenance requires a supported v1 installation.")
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or type(sequence) is not int or not 0 <= sequence < 2**63:
        raise RuntimeError("Invalid installed revision or owner-approved baseline sequence.")
    return dict(schema=1, channel=channel, version=version, commit=commit, sequence=sequence)


def provision_plan(state, files):
    return dict(schema=1, baseline=state, files={
        str(path): dict(sha256=hashlib.sha256(raw).hexdigest(), mode=mode)
        for path,(raw,mode) in files.items()})


def exact_provision_file(path, raw, mode):
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_gid != 0
            or stat.S_IMODE(st.st_mode) != mode or st.st_nlink != 1
            or read_regular(path,root=True) != raw):
        raise RuntimeError("Existing provisioning file differs from reviewed plan.")


def resume_browser_provision(core, state, files, *, resume=False):
    """Only complete the identical initial trust plan; never reset trust."""
    marker = CFG / ".signed-provision.json"
    expected = provision_plan(state, files)
    encoded = (json.dumps(expected,sort_keys=True) + "\n").encode()
    if os.path.lexists(marker):
        if not resume:
            raise RuntimeError("Interrupted trust provisioning; explicitly resume the identical plan.")
        exact_provision_file(marker,encoded,0o600)
    else:
        if resume or os.path.lexists(MSTATE) or any(os.path.lexists(path) for path in files):
            raise RuntimeError("Existing trust state or missing resume plan; do not reset.")
        core.put(marker,encoded.decode(),0o600)
    # The marker predates all managed writes. Both update paths refuse it.
    private_directory(MSTATE)
    if any(MSTATE.iterdir()):
        raise RuntimeError("Unexpected maintenance state during initial provisioning.")
    # Refuse changed files before writing any missing item.
    for path,(raw,mode) in files.items():
        if os.path.lexists(path):
            exact_provision_file(path,raw,mode)
    for path,(raw,mode) in files.items():
        if not os.path.lexists(path):
            core.put(path,raw.decode("utf-8"),mode)
        exact_provision_file(path,raw,mode)
    run("systemctl","daemon-reload")
    unit=UNITS/"pveups-browser-update.service"
    effective=run("systemctl","show","--property=FragmentPath","--property=DropInPaths",
                  "--property=NeedDaemonReload","pveups-browser-update.service").stdout.splitlines()
    if set(effective)!={"FragmentPath="+str(unit),"DropInPaths=","NeedDaemonReload=no"}:
        raise RuntimeError("Unexpected effective maintenance unit.")
    for path,(raw,mode) in files.items():
        exact_provision_file(path,raw,mode)
    exact_provision_file(marker,encoded,0o600)
    marker.unlink()
    fd=os.open(CFG,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def browser_install(core, key_path, channel, sequence, *, resume=False):
    config=current_config()
    if config.get("protection") is not False or config.get("manual_override"):
        raise RuntimeError("Disarm and resolve manual authorization before initial trust setup.")
    version = read_regular(CFG / ".managed", root=True).decode().strip()
    commit = read_regular(CFG / ".revision", root=True).decode().strip()
    state = trust_state(channel, version, commit, sequence)
    key = read_regular(key_path, limit=8192)
    # Parse only a public Ed25519 key; do not accept or generate a private key.
    check = subprocess.run(["/usr/bin/openssl", "pkey", "-pubin", "-outform", "DER"],
                           input=key, capture_output=True, timeout=10)
    prefix = bytes.fromhex("302a300506032b6570032100")
    if check.returncode or len(check.stdout) != len(prefix)+32 or not check.stdout.startswith(prefix):
        raise RuntimeError("Expected an independently controlled Ed25519 public key.")
    key_target = CFG / "update-signing-public.pem"
    state_target = CFG / ".signed-release.json"
    unit = load(ROOT / "updates/browser-update-unit.py", "browser_unit")
    files = {
        state_target: ((json.dumps(state,sort_keys=True)+"\n").encode(),0o600),
        key_target: (key,0o600),
        LIB/"pveups-verify-release.py": (read_regular(ROOT/"updates/verify-release.py"),0o644),
        LIB/"pveups-browser-update.py": (read_regular(ROOT/"updates/browser-update.py"),0o644),
        UNITS/"pveups-browser-update.service": (unit.SERVICE_UNIT.encode(),0o644),
    }
    for path,(raw,_) in files.items():
        raw.decode("utf-8")
        if path.suffix == ".py":
            compile(raw,str(path),"exec")
    resume_browser_provision(core,state,files,resume=resume)
    print("Maintenance trust anchor provisioned. Stage an owner-signed release before using Update.")


def bootstrap_transition(old, new):
    if old == new:
        return False
    if hashlib.sha256(old).hexdigest()!=LEGACY_BOOTSTRAP_SHA:
        raise RuntimeError("Installed bootstrap is not an explicitly reviewed predecessor.")
    return True


def bootstrap_core():
    # Only this console action accepts the exact second-audit predecessor.
    path=LIB/"pveups.py"
    raw=read_regular(path,root=True)
    if raw!=read_regular(ROOT/"src/pveups.py") and hashlib.sha256(raw).hexdigest()!=LEGACY_CORE_SHA:
        raise RuntimeError("Installed core is not a reviewed bootstrap migration baseline.")
    core=load(path,"installed_bootstrap_core")
    core.root()
    core.vm_only()
    core.administrator()
    for name in (".removal",".receiver-maintenance.json",".update-recovery.json",".update-write-in-progress"):
        if os.path.lexists(CFG/name):
            raise RuntimeError("Existing maintenance fence; resolve first.")
    if run("systemctl","is-active","--quiet","pveups-firewall.service",check=False).returncode:
        raise RuntimeError("Managed firewall must be active.")
    return core


def browser_upgrade(core):
    """Trusted console only; one atomic file replacement, no trust reset."""
    config=current_config()
    if config.get("protection") is not False or config.get("manual_override"):
        raise RuntimeError("Disarm and resolve manual authorization before bootstrap maintenance.")
    st=MSTATE.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid or stat.S_IMODE(st.st_mode)!=0o700:
        raise RuntimeError("Unsafe existing maintenance state directory.")
    # Do not create or clear any authorization. Resolve ambiguous legacy state
    # independently rather than interpreting it as an untouched installation.
    if os.path.lexists(MSTATE/"request.json"):
        raise RuntimeError("Existing update authorization requires inspection.")
    if os.path.lexists(MSTATE/"operation.json"):
        operation=json.loads(read_regular(MSTATE/"operation.json",root=True,limit=MAX_CONFIG))
        if operation.get("state") not in ("completed","rolled_back","aborted"):
            raise RuntimeError("Existing update operation requires recovery.")
    if run("systemctl","show","--property=ActiveState","--value","pveups-browser-update.service").stdout.strip()!="inactive":
        raise RuntimeError("Browser maintenance service must be inactive.")
    version=read_regular(CFG/".managed",root=True).decode().strip()
    commit=read_regular(CFG/".revision",root=True).decode().strip()
    identity=read_regular(CFG/".signed-release.json",root=True,limit=MAX_CONFIG)
    state=json.loads(identity)
    if state!=trust_state(state["channel"],version,commit,state["sequence"]):
        raise RuntimeError("Existing signed release identity differs.")
    key=read_regular(CFG/"update-signing-public.pem",root=True,limit=8192)
    check=subprocess.run(["/usr/bin/openssl","pkey","-pubin","-outform","DER"],
                         input=key,capture_output=True,timeout=10)
    prefix=bytes.fromhex("302a300506032b6570032100")
    if check.returncode or len(check.stdout)!=len(prefix)+32 or not check.stdout.startswith(prefix):
        raise RuntimeError("Existing public trust anchor is invalid.")
    verifier=LIB/"pveups-verify-release.py"
    unit=UNITS/"pveups-browser-update.service"
    if read_regular(verifier,root=True)!=read_regular(ROOT/"updates/verify-release.py"):
        raise RuntimeError("Installed verifier differs from reviewed source.")
    expected_unit=load(ROOT/"updates/browser-update-unit.py","reviewed_browser_unit").SERVICE_UNIT
    if read_regular(unit,root=True)!=expected_unit.encode():
        raise RuntimeError("Installed maintenance service differs.")
    # Refuse hidden unit overrides; no unit or verifier changes are required.
    effective=run("systemctl","show","--property=FragmentPath","--property=DropInPaths",
                  "--property=NeedDaemonReload","pveups-browser-update.service").stdout.splitlines()
    if set(effective)!={"FragmentPath="+str(unit),"DropInPaths=","NeedDaemonReload=no"}:
        raise RuntimeError("Unexpected effective maintenance unit.")
    target=LIB/"pveups-browser-update.py"
    old=read_regular(target,root=True)
    new=read_regular(ROOT/"updates/browser-update.py")
    compile(new,str(target),"exec")
    if bootstrap_transition(old,new):
        core.put(target,new.decode("utf-8"),0o644)
    if read_regular(target,root=True)!=new or read_regular(CFG/".signed-release.json",root=True)!=identity or read_regular(CFG/"update-signing-public.pem",root=True)!=key:
        raise RuntimeError("Bootstrap or trust-state readback differs.")
    print("Recovery-aware bootstrap verified. Existing channel, sequence and public trust anchor preserved.")


def worker_review():
    config = current_config()
    if config.get("protection") is not False or config.get("manual_override"):
        raise RuntimeError("Disarm protection and clear readiness override before worker maintenance.")
    path = LIB / "pveups-web.py"
    if read_regular(path, root=True) != read_regular(ROOT / "src/pveups-web.py"):
        raise RuntimeError("Reviewed checkout must match installed web runtime.")
    web = load(path, "installed_web")
    job = web.read_manual_job()
    # Even an apparently expired queued job needs explicit reconciliation.
    # Never discard or revive pending/uncertain power authorization.
    if job and job.get("state") not in ("completed", "expired"):
        raise RuntimeError("Unresolved manual job; inspect evidence before maintenance.")
    unit = UNITS / web.MANUAL_WORKER_SERVICE
    if os.path.lexists(unit):
        exact_provision_file(unit, web.MANUAL_WORKER_UNIT.encode(), 0o644)
    return web, unit


def worker_unit_state(web, unit):
    """Require an idle, unmodified unit or a positively identified absent unit."""
    names = ("LoadState", "ActiveState", "SubState", "Job", "FragmentPath",
             "DropInPaths", "NeedDaemonReload")
    reply = run("systemctl", "show", *("--property=" + name for name in names),
                web.MANUAL_WORKER_SERVICE, check=False)
    fields = {}
    for line in reply.stdout.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in names or key in fields:
            raise RuntimeError("Unexpected worker unit inspection result.")
        fields[key] = value
    if set(fields) != set(names) or fields["ActiveState"] != "inactive" or fields["SubState"] != "dead" or fields["Job"] not in ("", "0") or fields["DropInPaths"]:
        raise RuntimeError("Manual worker active, queued or overridden; refuse maintenance.")
    if fields["LoadState"] == "not-found" and not fields["FragmentPath"]:
        return "absent"
    if reply.returncode == 0 and fields["LoadState"] == "loaded" and fields["FragmentPath"] == str(unit):
        return "stale" if fields["NeedDaemonReload"] != "no" else "loaded"
    raise RuntimeError("Unexpected effective manual worker unit.")


def manual_worker_install(core):
    web, unit = worker_review()
    state = worker_unit_state(web, unit)
    if state != "absent" and not os.path.lexists(unit):
        raise RuntimeError("Stale removed unit; finish removal before provisioning.")
    if not os.path.lexists(unit):
        core.put(unit, web.MANUAL_WORKER_UNIT)
    run("systemctl", "daemon-reload")
    exact_provision_file(unit, web.MANUAL_WORKER_UNIT.encode(), 0o644)
    if worker_unit_state(web, unit) != "loaded":
        raise RuntimeError("Manual worker effective unit verification failed.")
    print("Manual shutdown worker provisioned; no shutdown queued.")


def manual_worker_remove(core):
    web, unit = worker_review()
    # The caller holds the same broker locks used for queueing and consumption.
    # Do not stop a running worker, cancel a job, or remove any delivery record.
    worker_unit_state(web, unit)
    if os.path.lexists(unit):
        exact_provision_file(unit, web.MANUAL_WORKER_UNIT.encode(), 0o644)
        unit.unlink()
        fd = os.open(UNITS, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    # Repeating the command after an interrupted reload is safe.
    run("systemctl", "daemon-reload")
    if worker_unit_state(web, unit) != "absent":
        raise RuntimeError("Manual worker remains loaded; inspect trusted console.")
    print("Optional manual worker removed. Existing manual evidence retained; synchronous confirmation flow remains available.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    notify = actions.add_parser("notifications")
    notify.add_argument("config", type=Path)
    actions.add_parser("disable-notifications")
    actions.add_parser("remove-notifications")
    actions.add_parser("manual-worker")
    actions.add_parser("remove-manual-worker")
    upgrade = actions.add_parser("upgrade-browser-bootstrap")
    upgrade.add_argument("--confirm-reviewed-bootstrap",action="store_true",required=True)
    browser = actions.add_parser("browser-update")
    browser.add_argument("public_key", type=Path)
    browser.add_argument("--channel", choices=("development", "production"), required=True)
    browser.add_argument("--sequence", type=int, required=True)
    browser.add_argument("--resume", action="store_true", help="Resume only the identical interrupted initial plan.")
    args = parser.parse_args()
    if os.getuid() != 0:
        parser.exit(1, "Run using sudo from a normal administrator.\n")
    try:
        with locks():
            if os.path.lexists(CFG/".signed-provision.json") and not (args.action=="browser-update" and args.resume):
                raise RuntimeError("Interrupted initial trust setup; resume from trusted console.")
            if args.action == "upgrade-browser-bootstrap":
                browser_upgrade(bootstrap_core())
                return
            core = installed_core()
            if args.action == "notifications":
                notification_install(core, args.config)
            elif args.action == "disable-notifications":
                notification_disable(core)
            elif args.action == "remove-notifications":
                notification_remove(core)
            elif args.action == "manual-worker":
                manual_worker_install(core)
            elif args.action == "remove-manual-worker":
                manual_worker_remove(core)
            else:
                browser_install(core, args.public_key, args.channel, args.sequence, resume=args.resume)
    except Exception:
        parser.exit(1, "Optional service provisioning refused or failed. Inspect trusted console and managed files; no credentials are printed.\n")


if __name__ == "__main__":
    main()
