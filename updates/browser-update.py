"""Trusted offline-staged browser maintenance bootstrap.

This is a separately provisioned, root-owned component, not downloaded or
executed by a browser. The root administrator stages a signed candidate
using an independently obtained exact-main CI receipt. The browser can
request only the fixed apply service; all metadata and bytes are rechecked.
"""
import argparse
import contextlib
import fcntl
import hashlib
import pwd
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time

CFG = Path("/etc/pveups")
STATE = Path("/var/lib/pveups-maintenance")
LIB = Path("/usr/local/libexec")
SYSTEM = Path("/etc/systemd/system")
KEY = CFG / "update-signing-public.pem"
VERIFIER = LIB / "pveups-verify-release.py"
SERVICE = "pveups-browser-update.service"
MAX_JSON = 65536


class Blocked(RuntimeError):
    pass


def require_receiver_idle():
    for name in (".receiver-maintenance.json", ".update-recovery.json", ".update-write-in-progress", ".signed-provision.json"):
        try:
            (CFG / name).lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise Blocked("Cannot inspect maintenance fence.") from exc
        raise Blocked("Maintenance active; updates blocked.")


def checked_file(path, *, owner=0, limit=MAX_JSON):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022 or st.st_nlink != 1:
            raise Blocked("Unsafe maintenance file.")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise Blocked("Maintenance file exceeds size limit.")
        return data


def private_dir(path, owner=0):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o077:
        raise Blocked("Maintenance staging directory is not private.")


def load_module(path, name):
    checked_file(path, limit=4 * 1024 * 1024)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_json(path):
    return json.loads(checked_file(path))


def atomic_json(path, data):
    fd, name = tempfile.mkstemp(prefix=".maintenance-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(data, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        d = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(d)
        finally:
            os.close(d)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def installed():
    if os.path.lexists(CFG/".signed-provision.json"):
        raise Blocked("Initial signing trust setup incomplete; resume from trusted console.")
    version = checked_file(CFG / ".managed").decode().strip()
    commit = checked_file(CFG / ".revision").decode().strip()
    state = read_json(CFG / ".signed-release.json")
    if (not isinstance(state, dict) or set(state) != {"schema", "channel", "version", "commit", "sequence"}
            or type(state["schema"]) is not int or state["schema"] != 1
            or state["channel"] not in ("production",)
            or not isinstance(version, str) or not re.fullmatch(r"[1-9][0-9]{0,3}\.[0-9]{1,4}\.[0-9]{1,4}", version)
            or not re.fullmatch(r"[0-9a-f]{40}", commit)
            or state["version"] != version or state["commit"] != commit
            or type(state["sequence"]) is not int or not 0 <= state["sequence"] < 2**63):
        raise Blocked("Signed-update trust state has not been provisioned or no longer matches installation.")
    return state


def semver(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,3}\.[0-9]{1,4}\.[0-9]{1,4}", value):
        raise Blocked("Invalid signed version.")
    return tuple(map(int, value.split(".")))


def candidate_details(meta, current, clock):
    required = {"schema", "directory", "channel", "commit", "run_id", "sequence", "version",
                "previous", "previous_commit", "previous_sequence", "staged_at", "ci"}
    if not isinstance(meta, dict) or set(meta) != required or type(meta["schema"]) is not int or meta["schema"] != 1:
        raise Blocked("Invalid staged update metadata.")
    if not isinstance(meta["directory"], str) or not re.fullmatch(r"verified-[a-z0-9_]{8}", meta["directory"]):
        raise Blocked("Invalid staged update directory.")
    if (meta["channel"] != current["channel"] or meta["previous"] != current["version"]
            or meta["previous_commit"] != current["commit"] or meta["previous_sequence"] != current["sequence"]
            or type(meta["sequence"]) is not int or not current["sequence"] < meta["sequence"] < 2**63
            or not isinstance(meta["commit"], str) or not re.fullmatch(r"[0-9a-f]{40}", meta["commit"])
            or type(meta["run_id"]) is not int or not 0 < meta["run_id"] < 2**63
            or semver(meta["version"]) < semver(current["version"])):
        raise Blocked("Candidate does not match current channel/version/revision or would replay a release.")
    if type(meta["staged_at"]) not in (int, float) or not 0 <= clock - meta["staged_at"] <= 86400:
        raise Blocked("Staged update expired; restage from trusted console.")
    return meta


def verify_candidate(meta, current, verifier):
    candidate_details(meta, current, time.time())
    path = STATE / meta["directory"]
    verifier.verify_ci_record(meta["ci"], meta["commit"], meta["run_id"])
    manifest = verifier.verify_bundle(path, KEY, current["channel"], current["sequence"], meta["commit"], meta["run_id"])
    if any(manifest[k] != meta[k] for k in ("schema", "channel", "commit", "run_id", "sequence", "version")):
        raise Blocked("Signed manifest and staged metadata differ.")
    return path, manifest


def candidate_token(meta):
    return meta["commit"] + ":" + str(meta["sequence"])


def current_request(meta, config, request, now):
    if (not isinstance(request, dict) or set(request) not in ({"candidate", "revision", "at"}, {"candidate", "revision", "at", "armed"})
            or request["candidate"] != candidate_token(meta)
            or not config.get("revision") or request["revision"] != config["revision"]
            or request.get("armed", False) is not config.get("protection")
            or bool(config.get("authorization")) != config.get("protection")
            or type(request["at"]) not in (int, float) or not 0 <= now - request["at"] <= 120):
        raise Blocked("Browser authorization expired, changed or unavailable.")
    return request


def operation_state():
    path = STATE / "operation.json"
    if not path.exists():
        return None
    data = read_json(path)
    if data.get("state") not in ("running", "failed", "completed", "rolled_back", "aborted"):
        raise Blocked("Invalid maintenance operation record.")
    return data["state"]


def pending_request():
    path = STATE / "request.json"
    if not path.exists():
        return False
    data = read_json(path)
    return type(data.get("at")) in (int, float) and 0 <= time.time() - data["at"] <= 120


def status():
    try:
        require_receiver_idle()
    except Blocked:
        return dict(state="receiver_maintenance")
    try:
        private_dir(STATE)
        prior = operation_state()
        if prior in ("running", "failed"):
            return dict(state="inspect_console")
        if pending_request():
            return dict(state="queued")
        current = installed()
        verifier = load_module(VERIFIER, "trusted_release_verifier")
        meta = read_json(STATE / "candidate.json")
        if prior == "completed" and current["commit"] == meta["commit"]:
            return dict(state="applied", outcome=read_json(STATE / "operation.json").get("outcome", "Review protection status."))
        verify_candidate(meta, current, verifier)
        return dict(state="ready", version=meta["version"], commit=meta["commit"],
                    sequence=meta["sequence"], candidate=candidate_token(meta))
    except Exception:
        return dict(state="unavailable")


@contextlib.contextmanager
def maintenance_locks():
    with contextlib.ExitStack() as stack:
        # Serialize with the existing console updater, configuration broker
        # and installer. The root service waits briefly for the initiating
        # broker request to return, not indefinitely.
        fd = os.open(LIB, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        handles = [fd]
        for path in ("/run/pveups-install.lock", "/run/lock/pveups-web-broker.lock", "/run/pveups-web-broker.lock"):
            fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            stack.callback(os.close, fd)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
                raise Blocked("Unsafe maintenance lock.")
            handles.append(fd)
        end = time.monotonic() + 15
        for fd in handles:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= end:
                        raise Blocked("Another maintenance operation is active.")
                    time.sleep(0.25)
        yield


def stage(source, receipt, commit, run_id):
    # Explicit console-only root authorization; no browser upload or input
    # path. The trusted administrator obtains the receipt independently.
    if os.getuid() != 0 or not os.environ.get("SUDO_USER") or os.environ.get("SUDO_USER") == "root":
        raise Blocked("Stage from a normal trusted sudo administrator.")
    private_dir(STATE)
    with maintenance_locks():
        require_receiver_idle()
        if operation_state() in ("running", "failed") or pending_request():
            raise Blocked("Existing maintenance operation needs inspection or completion.")
        current = installed()
        verifier = load_module(VERIFIER, "trusted_release_verifier")
        ci = read_json(receipt)
        path, manifest = verifier.stage_verified_bundle(source, STATE, KEY, current["channel"], current["sequence"],
                                                        commit, run_id, ci)
        meta = {k: manifest[k] for k in ("schema", "channel", "commit", "run_id", "sequence", "version")}
        meta.update(directory=path.name, previous=current["version"], previous_commit=current["commit"],
                    previous_sequence=current["sequence"], staged_at=time.time(), ci=ci)
        candidate_details(meta, current, time.time())
        atomic_json(STATE / "candidate.json", meta)
        return status()


def authorize(candidate, revision):
    # Invoked only by the root broker, which already holds its mutation lock.
    # The independent service will re-check the exact authorization.
    if os.getuid() != 0:
        raise Blocked("Root broker authorization required.")
    private_dir(STATE)
    require_receiver_idle()
    if operation_state() in ("running", "failed") or pending_request():
        raise Blocked("An existing maintenance operation must be resolved.")
    current = installed()
    verifier = load_module(VERIFIER, "trusted_release_verifier")
    meta = read_json(STATE / "candidate.json")
    verify_candidate(meta, current, verifier)
    config = read_json(CFG / "config.json")
    request = dict(candidate=candidate, revision=revision, at=time.time(), armed=config.get("protection"))
    current_request(meta, config, request, time.time())
    atomic_json(STATE / "request.json", request)


def baseline_files():
    """Capture managed inventory hashes, never raw credential contents."""
    paths = [LIB / "pveups.py", LIB / "pveups-web.py",
             *(SYSTEM / name for name in ("pveups.service", "pveups-firewall.service",
                 "pveups-web.service", "pveups-web-broker.socket", "pveups-web-broker@.service")),
             *(CFG / name for name in ("config.json", ".managed", ".revision", ".signed-release.json"))]
    result = {}
    for path in paths:
        try:
            raw = checked_file(path, limit=4 * 1024 * 1024)
            st = path.lstat()
        except FileNotFoundError:
            if path.parent == CFG or os.path.lexists(path):
                raise
            result[str(path)] = None
        else:
            result[str(path)] = dict(sha256=hashlib.sha256(raw).hexdigest(),
                                    mode=stat.S_IMODE(st.st_mode), gid=st.st_gid)
    return result


def abort_preplan():
    """Resolve only a provably untouched recovery-protocol-aware attempt."""
    if os.getuid() != 0:
        raise Blocked("Trusted sudo administrator required.")
    try:
        uid = int(os.environ["SUDO_UID"])
        user = pwd.getpwuid(uid)
    except (KeyError, ValueError):
        raise Blocked("Trusted sudo administrator required.") from None
    if uid <= 0 or user.pw_name != os.environ.get("SUDO_USER") or user.pw_name in ("pveups", "pveups-monitor", "pveups-web"):
        raise Blocked("Trusted sudo administrator required.")
    private_dir(STATE)
    with maintenance_locks():
        require_receiver_idle()
        path = STATE / "operation.json"
        operation = read_json(path)
        required = {"state", "version", "commit", "at", "protocol", "previous", "baseline", "request"}
        if (not isinstance(operation, dict) or set(operation) != required
                or operation["state"] not in ("running", "failed") or operation["protocol"] != 1):
            raise Blocked("Operation requires full console recovery or legacy inspection.")
        if installed() != operation["previous"] or baseline_files() != operation["baseline"]:
            raise Blocked("Installed baseline changed; recovery refused.")
        request_path = STATE / "request.json"
        if os.path.lexists(request_path):
            if read_json(request_path) != operation["request"]:
                raise Blocked("Pending authorization differs.")
            request_path.unlink()
            fd = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        atomic_json(path, dict(operation, state="aborted"))
        return {"state": "aborted", "managed_files_changed": False}


def apply():
    if os.getuid() != 0:
        raise Blocked("Fixed maintenance service requires root.")
    private_dir(STATE)
    with maintenance_locks():
        require_receiver_idle()
        current = installed()
        verifier = load_module(VERIFIER, "trusted_release_verifier")
        meta = read_json(STATE / "candidate.json")
        path, _ = verify_candidate(meta, current, verifier)
        request = current_request(meta, read_json(CFG / "config.json"),
                                  read_json(STATE / "request.json"), time.time())
        migration = load_module(path / "updates/pveups-upgrade.py", "verified_pveups_upgrade")
        if getattr(migration, "RECOVERY_PROTOCOL", None) != 1:
            raise Blocked("Signed candidate lacks the durable recovery protocol.")
        # Persist before consuming the one-use authorization. An interrupted
        # or failed update requires console inspection, not automatic replay.
        last = STATE / "operation.json"
        if operation_state() in ("running", "failed"):
            raise Blocked("Prior update requires inspection from console.")
        operation = dict(state="running", version=meta["version"], commit=meta["commit"],
                         at=time.time(), protocol=1, previous=current, baseline=baseline_files(), request=request)
        atomic_json(last, operation)
        (STATE / "request.json").unlink()
        fd = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            finish = migration.upgrade(current["version"], meta["version"],
                                       signed_release=dict(meta, maintain_protection=request.get("armed", False)))
            if installed()["commit"] != meta["commit"] or installed()["sequence"] != meta["sequence"]:
                raise Blocked("Installed signed release marker did not match.")
            receipt = dict(state="completed", version=meta["version"], commit=meta["commit"], at=time.time())
            atomic_json(last, receipt)
            if finish:
                outcome = finish()
                print(outcome)
                try:
                    atomic_json(last, dict(receipt, outcome=outcome))
                except OSError:
                    print("Inspect the service journal for protection status.")
        except BaseException:
            if operation_state() not in ("completed", "rolled_back"):
                atomic_json(last, dict(operation, state="failed"))
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Offline staged UPS Control maintenance")
    subs = parser.add_subparsers(dest="action", required=True)
    subs.add_parser("status")
    subs.add_parser("apply")
    subs.add_parser("abort-preplan")
    approve = subs.add_parser("authorize")
    approve.add_argument("candidate")
    approve.add_argument("revision")
    prepare = subs.add_parser("stage")
    prepare.add_argument("source", type=Path)
    prepare.add_argument("receipt", type=Path)
    prepare.add_argument("commit")
    prepare.add_argument("run_id", type=int)
    args = parser.parse_args()
    try:
        if os.getuid() != 0:
            raise Blocked("Trusted root maintenance bootstrap required.")
        if args.action == "status":
            print(json.dumps(status()))
        elif args.action == "stage":
            print(json.dumps(stage(args.source, args.receipt, args.commit, args.run_id)))
        elif args.action == "authorize":
            authorize(args.candidate, args.revision)
        elif args.action == "abort-preplan":
            print(json.dumps(abort_preplan()))
        else:
            apply()
    except Exception:
        parser.exit(1, "Maintenance blocked or failed; inspect trusted console and operation state.\n")
