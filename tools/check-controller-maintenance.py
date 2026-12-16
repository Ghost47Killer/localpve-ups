"""Read-only controller maintenance preflight; never activate or clear a fence.

The console caller must independently verify host identity, physical power
state, no outstanding remote guest/power job, and the reviewed artifact digest.
A local pass is not a migration authorization.
"""
import argparse
import json
import os
from pathlib import Path
import pwd
import runpy
import stat
import time

ROOT = Path(__file__).resolve().parents[1]
MAX_JSON = 4 * 1024 * 1024
SAFE_DELIVERY = {"accepted", "readiness_failed", "not_sent", "expired", "preflight_failed"}


class ReviewRefused(ValueError):
    pass


def safe_json(path, owner, optional=False):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if optional:
            return None
        raise
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_nlink != 1 or st.st_mode & 0o022:
            raise ReviewRefused("Unsafe controller record.")
        raw = stream.read(MAX_JSON + 1)
    if len(raw) > MAX_JSON:
        raise ReviewRefused("Oversized controller record.")
    def unique(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ReviewRefused("Duplicate controller record field.")
            out[key] = value
        return out
    data = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ReviewRefused("Invalid controller record.")
    return data


def require_absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise ReviewRefused("Existing maintenance, removal or update request needs console review.")


def safe_directory(path, owner, private=False, optional=False):
    try:
        st = path.lstat()
    except FileNotFoundError:
        if optional:
            return False
        raise
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & (0o077 if private else 0o022):
        raise ReviewRefused("Unsafe controller directory.")
    return True


def check_deliveries(delivery):
    if not isinstance(delivery, dict) or not delivery:
        raise ReviewRefused("Missing operation delivery inventory.")
    for entry in delivery.values():
        if not isinstance(entry, dict) or entry.get("state") not in SAFE_DELIVERY:
            raise ReviewRefused("Unresolved shutdown delivery; independently reconcile before migration.")


def check_idle(state, web, update, monitor_owner, root_owner, cfg=None, core=None):
    def resolved(path, record):
        if cfg is None or core is None:
            return False
        try:
            return core["evidence_name"](path.name) and core["evidence_receipt"](cfg,path.name,record) is not None
        except (OSError,ValueError,RuntimeError,TypeError,KeyError) as exc:
            raise ReviewRefused("Invalid incident resolution evidence.") from exc
    # An offline compaction index is root-owned evidence that only terminal,
    # unreferenced operations were moved to a separate verified archive.
    # Maintenance does not require the external backup to remain mounted.
    if cfg is not None:
        import hashlib
        import re
        archived_ids=set()
        for path in sorted(cfg.glob("incident-archive-index-*.json")):
            index=safe_json(path,root_owner)
            manifest=index.get("manifest")
            if (set(index)!={"schema","archive","digest","manifest"} or index["schema"]!=1
                    or not isinstance(manifest,dict) or set(manifest)!={"schema","policy","files"}
                    or manifest["schema"]!=1 or manifest["policy"]!="terminal_unreferenced_only"
                    or not isinstance(manifest["files"],dict) or not 1<=len(manifest["files"])<=256):
                raise ReviewRefused("Invalid incident archive index.")
            digest=hashlib.sha256(json.dumps(manifest,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()
            if index["digest"]!=digest or path.name!="incident-archive-index-"+digest+".json":
                raise ReviewRefused("Incident archive index digest differs.")
            for name,entry in manifest["files"].items():
                match=re.fullmatch(r"(?:automatic-operation|manual-operation|incident-evidence|target-evidence-[0-9.]+)-([0-9a-f]{32})\.json",name)
                if (not match or not isinstance(entry,dict) or set(entry)!={"identity","sha256","size"}
                        or entry["identity"]!=match.group(1)
                        or not isinstance(entry["sha256"],str) or not re.fullmatch("[0-9a-f]{64}",entry["sha256"])
                        or type(entry["size"]) is not int or not 0<entry["size"]<=MAX_JSON):
                    raise ReviewRefused("Invalid incident archive member index.")
                archived_ids.add(entry["identity"])
        def references(value):
            if isinstance(value,dict):
                for key,item in value.items():
                    if key in ("id","incident_id","operation_id","outage_id") and isinstance(item,str):
                        yield item
                    elif key=="legacy_sources" and isinstance(item,list):
                        yield from (x for x in item if isinstance(x,str))
                    elif isinstance(item,(dict,list)):
                        yield from references(item)
            elif isinstance(value,list):
                for item in value:
                    yield from references(item)
        if archived_ids:
            for path in [state/"incident.json",state/"manual-operation.json",*state.glob("target-delivery-*.json")]:
                current=safe_json(path,monitor_owner,optional=True)
                if current is not None and archived_ids.intersection(references(current)):
                    raise ReviewRefused("Current state references compacted operation evidence; restore and independently reconcile.")
    job = safe_json(web / ".manual-job.json", root_owner, optional=True)
    if job is not None and job.get("state") not in ("completed", "expired"):
        raise ReviewRefused("Manual authorization or operation unresolved.")
    if safe_directory(update, root_owner, private=True, optional=True):
        require_absent(update / "request.json")
        operation = safe_json(update / "operation.json", root_owner, optional=True)
        if operation is not None and operation.get("state") not in ("completed", "rolled_back", "aborted"):
            raise ReviewRefused("Update operation unresolved.")
    names = sorted(state.glob("automatic-operation-*.json")) + sorted(state.glob("manual-operation-*.json"))
    for path in sorted(state.glob("target-delivery-*.json")) + sorted(state.glob("target-evidence-*.json")):
        evidence = safe_json(path, monitor_owner)
        original = state / ("target-delivery-"+str(evidence.get("address"))+".json")
        archived_receipt = (path.name.startswith("target-evidence-") and resolved(original,evidence))
        if evidence.get("state") not in SAFE_DELIVERY and not resolved(path,evidence) and not archived_receipt:
            raise ReviewRefused("Unresolved shared target evidence; independently reconcile before migration.")
    manual = state / "manual-operation.json"
    for path in [manual, *names]:
        journal = safe_json(path, monitor_owner, optional=path == manual)
        if journal is None or resolved(path,journal):
            continue
        if journal.get("status") != "finished":
            raise ReviewRefused("Shutdown journal is unfinished or interrupted.")
        check_deliveries(journal.get("nodes"))
    for path in sorted(state.glob("incident-evidence-*.json")):
        record = safe_json(path, monitor_owner)
        if not resolved(path,record):
            check_deliveries(record.get("delivery"))
    incident = safe_json(state / "incident.json", monitor_owner, optional=True)
    if incident is not None:
        records = incident.get("incidents", [])
        if not isinstance(records, list):
            raise ReviewRefused("Invalid incident history.")
        if incident.get("sent") is not None:
            records = [*records, incident["sent"]]
        for record in records:
            if not isinstance(record, dict):
                raise ReviewRefused("Invalid incident record.")
            identity=record.get("incident_id")
            archive=state / ("incident-evidence-"+str(identity)+".json")
            if not (isinstance(identity,str) and len(identity)==32 and resolved(archive,record)):
                check_deliveries(record.get("delivery"))


def inspect_snapshot(cfg, state, web, update, revision, enrollment, identity, core, *,
                     monitor_owner, root_owner=0, clock=time.time, expected_fence=None, absent_target=None):
    core["maintenance_record"](revision, enrollment, identity)
    safe_directory(cfg, root_owner)
    safe_directory(state, monitor_owner, private=True)
    safe_directory(web, root_owner)
    require_absent(cfg / ".removal")
    require_absent(cfg / ".update-recovery.json")
    require_absent(cfg / ".update-write-in-progress")
    if expected_fence is None:
        require_absent(cfg / ".receiver-maintenance.json")
    elif (expected_fence != core["maintenance_record"](expected_fence["revision"], enrollment, identity)
          or safe_json(cfg / ".receiver-maintenance.json", root_owner) != expected_fence):
        raise ReviewRefused("Active maintenance record does not match reviewed identity.")
    data = safe_json(cfg / "config.json", root_owner)
    if (data.get("protection") is not False or data.get("authorization")
            or data.get("monitor_mode") == "cluster" or data.get("manual_override")
            or data.get("revision") != revision):
        raise ReviewRefused("Disarm protection, clear pending authorization and review current revision.")
    nodes = data.get("nodes")
    if not isinstance(nodes, list) or any(not isinstance(n, dict) for n in nodes):
        raise ReviewRefused("Invalid node inventory.")
    matched = [n for n in nodes if n.get("enrollment_id") == enrollment]
    if absent_target is not None:
        if core["ip"](absent_target) != absent_target or matched or any(n.get("ip") == absent_target for n in nodes):
            raise ReviewRefused("Fresh enrollment requires a removed target and unused enrollment identity.")
        if any(u.get("ip") == absent_target for u in data.get("ups", [])):
            raise ReviewRefused("Fresh enrollment overlaps a UPS endpoint.")
    elif (len(matched) != 1 or matched[0].get("receiver") != "live" or not matched[0].get("hostkey")
            or type(matched[0].get("receiver_protocol", 1)) is not int
            or matched[0].get("receiver_protocol", 1) not in (1, 2)):
        raise ReviewRefused("Reviewed enrollment is missing, ambiguous or unverified.")
    check_idle(state, web, update, monitor_owner, root_owner, cfg, core)
    ups = data.get("ups")
    if not isinstance(ups, list) or not ups or any(not isinstance(u, dict) or not isinstance(u.get("ip"), str) for u in ups):
        raise ReviewRefused("Configure UPS monitoring and verify utility power before maintenance.")
    telemetry = safe_json(state / "telemetry.json", monitor_owner)
    now = clock()
    at, poll = telemetry.get("at"), data.get("poll")
    readings = telemetry.get("readings")
    if (type(at) not in (int, float) or type(poll) is not int or not 5 <= poll <= 60
            or not 0 <= now - at < max(25, poll * 3 + 10)
            or not data.get("generation") or telemetry.get("generation") != data["generation"]
            or not isinstance(readings, dict)
            or not all(core["utility_reading"](readings.get(u["ip"])) for u in ups)):
        raise ReviewRefused("Fresh utility power required for every configured UPS.")
    # No credentials, pins, address or raw journal contents in output.
    return {"status": "local_preflight_pass", "revision": revision, "enrollment": enrollment,
            "identity": identity, "utility_power": True, "migration_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("revision", "enrollment", "identity"):
        parser.add_argument("--" + key, required=True)
    args = parser.parse_args()
    try:
        c = runpy.run_path(str(ROOT / "src/pveups.py"))
        c["root"]()
        c["vm_only"]()
        c["administrator"]()
        owner = pwd.getpwnam(c["MON"]).pw_uid
        lease = c["MaintenanceLease"](c["CFG"], "/run/pveups-web-broker.lock",
                                      c["STATE"] / "shutdown-controller-host.lock", shutdown_owner=owner)
        with lease.exclusive():
            result = inspect_snapshot(c["CFG"], c["STATE"], Path("/etc/pveups-web"),
                                      Path("/var/lib/pveups-maintenance"), args.revision,
                                      args.enrollment, args.identity, c, monitor_owner=owner)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        # Do not print malformed JSON (may contain configuration credentials).
        parser.exit(1, "Controller preflight refused: " +
                    (str(exc) if type(exc) is ReviewRefused else type(exc).__name__) + "\n")


if __name__ == "__main__":
    main()
