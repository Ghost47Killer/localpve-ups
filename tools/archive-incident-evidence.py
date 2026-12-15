"""Offline export and conservative compaction of resolved incident evidence.

No transport, no service stop/start, no automatic deletion. The administrator
must disarm protection and stop the monitor before using this command.
Uncertain/interrupted groups are intentionally not eligible for compaction,
even when a reconciliation receipt exists.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import time
import tempfile

ROOT=Path(__file__).resolve().parents[1]
MAX_FILES=256
MAX_BYTES=64*1024*1024
MAX_RECORD=4*1024*1024
MIN_AGE=7*86400
SAFE={"accepted","readiness_failed","not_sent","expired","preflight_failed"}
IDENTITY=re.compile(r"[0-9a-f]{32}")
ARCHIVE_NAME=re.compile(r"incident-archive-[0-9a-f]{64}")
FILE_NAME=re.compile(r"(?:automatic-operation|manual-operation|incident-evidence|target-evidence-[0-9.]+)-([0-9a-f]{32})\.json")


def canonical(data):
    return json.dumps(data,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_file(path, owner, max_bytes=MAX_RECORD):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=owner or info.st_nlink!=1
                or stat.S_IMODE(info.st_mode)!=0o600 or info.st_size>max_bytes):
            raise ValueError("Unsafe evidence or archive member: "+path.name)
        raw=stream.read(max_bytes+1)
    if len(raw)>max_bytes:
        raise ValueError("Oversized evidence member.")
    return raw,info


def write_new(path, raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def secure_directory(path):
    path=Path(path)
    if not path.is_absolute() or ".." in path.parts or path==Path("/"):
        raise ValueError("Use an absolute dedicated archive directory.")
    for p in (*reversed(path.parents),path):
        s=p.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:
            raise ValueError("Archive directory chain must be root-owned and not writable by others.")
    if stat.S_IMODE(path.stat().st_mode)!=0o700:
        raise ValueError("Archive directory must have mode 0700.")
    return path


def external_directory(path, state, cfg):
    p=secure_directory(path)
    if p.stat().st_dev in (state.stat().st_dev,cfg.stat().st_dev):
        raise ValueError("Use a separate mounted filesystem, not controller state/config storage.")
    return p


def add_refs(value, refs):
    # Protect references conservatively, including synthetic legacy identities.
    if isinstance(value,dict):
        for key,item in value.items():
            if key in ("id","incident_id","operation_id","outage_id") and isinstance(item,str) and IDENTITY.fullmatch(item):
                refs.add(item)
            elif key=="legacy_sources" and isinstance(item,list):
                refs.update(x for x in item if isinstance(x,str) and IDENTITY.fullmatch(x))
            elif isinstance(item,(dict,list)):
                add_refs(item,refs)
    elif isinstance(value,list):
        for item in value:
            add_refs(item,refs)


def resolved_record(name, record, identity):
    if name.startswith(("automatic-operation-","manual-operation-")):
        entries=record.get("nodes")
        return (record.get("id")==identity and record.get("status")=="finished"
                and isinstance(entries,dict) and bool(entries)
                and all(isinstance(n,dict) and n.get("state") in SAFE for n in entries.values()))
    if name.startswith("incident-evidence-"):
        entries=record.get("delivery")
        return (record.get("incident_id")==identity and isinstance(entries,dict) and bool(entries)
                and all(isinstance(n,dict) and n.get("state") in SAFE for n in entries.values()))
    if name.startswith("target-evidence-"):
        return (record.get("operation_id")==identity and record.get("state") in SAFE
                and (record.get("recovered") is True or record.get("state")!="accepted")
                and name=="target-evidence-"+str(record.get("address"))+"-"+identity+".json")
    return False


def active_references(ctl):
    refs=set()
    for path in [ctl.state/"incident.json",ctl.state/"manual-operation.json",
                 *sorted(ctl.state.glob("target-delivery-*.json"))]:
        if os.path.lexists(path):
            record=ctl.r["safe_json"](path,ctl.owner)
            add_refs(record,refs)
    for mode in ("automatic", "manual"):
        directory = ctl.state / (mode + "-pending")
        if not os.path.lexists(directory):
            continue
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != ctl.owner or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Unsafe pending operation index.")
        for path in directory.iterdir():
            if path.name == "ready.json":
                continue
            if re.fullmatch(r"\.incident-[a-z0-9_]+", path.name):
                continue
            if not re.fullmatch(r"[0-9a-f]{32}\.json", path.name):
                raise ValueError("Invalid pending operation index member.")
            identity = path.stem
            if ctl.r["safe_json"](path, ctl.owner) != {"schema": 1, "mode": mode, "id": identity}:
                raise ValueError("Pending operation index identity differs.")
            refs.add(identity)
    return refs


def inventory(ctl, identities=None):
    """Caller has exclusive monitor/manual/controller admission and config locks."""
    refs=active_references(ctl)
    groups={}
    for path in sorted(ctl.state.iterdir()):
        match=FILE_NAME.fullmatch(path.name)
        if match and (identities is None or match.group(1) in identities):
            groups.setdefault(match.group(1),[]).append(path)
    result={}
    total_bytes=total_files=0
    for identity,paths in sorted(groups.items()):
        if identity in refs or len(paths)>MAX_FILES-total_files:
            continue
        # Do not retain the entire historical database in RAM just to choose
        # a bounded export. Limit each group as well as the selected batch.
        members={}
        group_bytes=0
        eligible=True
        for path in paths:
            raw,info=private_file(path,ctl.owner)
            record=ctl.r["safe_json"](path,ctl.owner)
            # Exact byte read and parsed record must be the same snapshot.
            if json.loads(raw)!=record:
                raise ValueError("Evidence changed while reading.")
            if (time.time()-info.st_mtime<MIN_AGE or not resolved_record(path.name,record,identity)
                    or total_bytes+group_bytes+len(raw)>MAX_BYTES):
                eligible=False
                break
            group_bytes+=len(raw)
            members[path.name]=dict(sha256=digest(raw),size=len(raw),raw=raw,
                                    identity=identity)
        if eligible:
            result[identity]=members
            total_bytes+=group_bytes
            total_files+=len(members)
        if total_files>=MAX_FILES or total_bytes>=MAX_BYTES:
            break
    return result


def selected_groups(groups):
    selected={}
    size=0
    for identity,members in sorted(groups.items()):
        needed=sum(x["size"] for x in members.values())
        if len(selected)+len(members)>MAX_FILES or size+needed>MAX_BYTES:
            continue
        selected.update(members)
        size+=needed
    return selected


def manifest_for(selected):
    return dict(schema=1,policy="terminal_unreferenced_only",
                files={name:{k:v for k,v in entry.items() if k!="raw"}
                       for name,entry in sorted(selected.items())})


def verify_bundle(bundle):
    secure_directory(bundle)
    raw,_=private_file(bundle/"manifest.json",0)
    manifest=json.loads(raw)
    if (not isinstance(manifest,dict) or set(manifest)!={"schema","policy","files"}
            or manifest["schema"]!=1 or manifest["policy"]!="terminal_unreferenced_only"
            or not isinstance(manifest["files"],dict)
            or not 1<=len(manifest["files"])<=MAX_FILES
            or raw!=canonical(manifest)
            or bundle.name!="incident-archive-"+digest(raw)):
        raise ValueError("Invalid archive manifest.")
    if {p.name for p in bundle.iterdir()} != {"manifest.json",*manifest["files"]}:
        raise ValueError("Archive inventory differs from manifest.")
    total=0
    for name,entry in manifest["files"].items():
        match=FILE_NAME.fullmatch(name)
        if (not match or not isinstance(entry,dict)
                or set(entry)!={"identity","sha256","size"}
                or entry["identity"]!=match.group(1)):
            raise ValueError("Invalid archived member identity.")
        content,_=private_file(bundle/name,0)
        if len(content)!=entry["size"] or digest(content)!=entry["sha256"]:
            raise ValueError("Archive member digest differs.")
        if not resolved_record(name,json.loads(content),entry["identity"]):
            raise ValueError("Archive includes unresolved evidence.")
        total+=len(content)
    if total>MAX_BYTES:
        raise ValueError("Archive exceeds bounded batch capacity.")
    return manifest,digest(raw)


@contextlib.contextmanager
def offline(ctl):
    """No monitor/manual writers; locks are nonblocking, never stop services."""
    helper=runpy.run_path(str(ROOT/"tools/controller-receiver-maintenance.py"))
    with ctl.locked(),contextlib.ExitStack() as stack:
        data=ctl.config()
        if (data.get("protection") is not False or data.get("authorization")
                or data.get("manual_override") or ctl.c["receiver_maintenance_active"]()
                or os.path.lexists(ctl.cfg/".removal")):
            raise ValueError("Disarm protection and clear maintenance/removal/authorization first.")
        for name in ("monitor.lock","manual-operation.lock"):
            path=ctl.state/name
            helper["safe_lock"](path,ctl.owner,ctl.gid)
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            stack.callback(os.close,fd)
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=ctl.owner or st.st_nlink!=1 or st.st_mode&0o022:
                raise ValueError("Unsafe admission lock.")
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        job=ctl.r["safe_json"](Path("/etc/pveups-web")/".manual-job.json",0,optional=True)
        if job is not None and job.get("state") not in ("completed","expired"):
            raise ValueError("Pending or unresolved manual job.")
        update=Path("/var/lib/pveups-maintenance")
        if ctl.r["safe_directory"](update,0,private=True,optional=True):
            ctl.r["require_absent"](update/"request.json")
            operation=ctl.r["safe_json"](update/"operation.json",0,optional=True)
            if operation is not None and operation.get("state") not in ("completed","rolled_back","aborted"):
                raise ValueError("Update operation unresolved.")
        yield


def export(ctl,directory):
    selected=selected_groups(inventory(ctl))
    if not selected:
        return dict(exported=0,reason="No eligible terminal, unreferenced records at least seven days old.")
    manifest=manifest_for(selected)
    raw=canonical(manifest)
    identity=digest(raw)
    bundle=directory/("incident-archive-"+identity)
    if os.path.lexists(bundle):
        if verify_bundle(bundle)!=(manifest,identity):
            raise ValueError("Existing archive differs.")
    else:
        staging=Path(tempfile.mkdtemp(prefix=".incident-export-",dir=directory))
        # On an interruption, preserve the private partial export for review.
        for name,entry in selected.items():
            write_new(staging/name,entry["raw"])
        write_new(staging/"manifest.json",raw)
        sync_dir(staging)
        if os.path.lexists(bundle):
            raise ValueError("Archive appeared during export.")
        os.rename(staging,bundle)
        sync_dir(directory)
        verify_bundle(bundle)
    return dict(exported=len(selected),archive=str(bundle),digest=identity,
                deleted=0,bytes=sum(e["size"] for e in selected.values()))


@contextlib.contextmanager
def archived_owner(ctl, operation_id):
    """Hold a verified inactive ownership inode until compaction completes."""
    path = ctl.state / ("operation-owner-" + operation_id + ".lock")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        yield None
        return
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != ctl.owner
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size != 0):
            raise ValueError("Unsafe operation ownership record.")
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not os.path.samestat(info, path.lstat()):
            raise ValueError("Operation ownership inode changed.")
        yield path


def compact(ctl,bundle,expected):
    if not ARCHIVE_NAME.fullmatch(bundle.name):
        raise ValueError("Invalid archive directory name.")
    manifest,archive_digest=verify_bundle(bundle)
    if archive_digest!=expected:
        raise ValueError("Reviewed archive digest differs.")
    index=ctl.cfg/("incident-archive-index-"+archive_digest+".json")
    index_data=dict(schema=1,archive=str(bundle),digest=archive_digest,manifest=manifest)
    prior=ctl.r["safe_json"](index,0,optional=True)
    if prior is not None and prior!=index_data:
        raise ValueError("Archive index differs.")
    identities = {e["identity"] for e in manifest["files"].values()}
    if identities & active_references(ctl):
        raise ValueError("Archive operation is now referenced by active/recent state.")
    groups=inventory(ctl,identities)
    # Check even previously compacted groups: restored or new local records
    # may not be silently ignored during a repeated compaction.
    for path in ctl.state.iterdir():
        match=FILE_NAME.fullmatch(path.name)
        if match and match.group(1) in identities and path.name not in manifest["files"]:
            raise ValueError("Operation group changed since export.")
    wanted={}
    for name,entry in manifest["files"].items():
        path=ctl.state/name
        if not os.path.lexists(path):
            if prior is None:
                raise ValueError("Missing local record before first compaction.")
            continue
        members=groups.get(entry["identity"],{})
        if name not in members or members[name]["sha256"]!=entry["sha256"]:
            raise ValueError("Record is now active, unresolved or changed.")
        wanted[name]=members[name]
    for operation_id in {entry["identity"] for entry in wanted.values()}:
        if set(groups[operation_id])!={name for name,entry in wanted.items() if entry["identity"]==operation_id}:
            raise ValueError("Operation group changed since export.")
    # The complete archive is verified again before durable index publication.
    if verify_bundle(bundle)!=(manifest,archive_digest):
        raise ValueError("Archive changed during review.")
    # Admission exclusions are held by the CLI, and ownership locks add
    # per-operation exclusion. A partially deleted group remains resumable.
    with contextlib.ExitStack() as stack:
        owners = [stack.enter_context(archived_owner(ctl, operation_id))
                  for operation_id in sorted(identities)]
        if prior is None:
            ctl.c["put"](index,json.dumps(index_data,sort_keys=True)+"\n",0o600)
        for name,entry in wanted.items():
            raw,_=private_file(ctl.state/name,ctl.owner)
            if digest(raw)!=entry["sha256"]:
                raise ValueError("Local evidence changed before compaction.")
            (ctl.state/name).unlink()
            sync_dir(ctl.state)
        removed=0
        for path in owners:
            if path is not None:
                path.unlink()
                sync_dir(ctl.state)
                removed+=1
    return dict(compacted=len(wanted),archive=str(bundle),digest=archive_digest,
                reclaimed_bytes=sum(e["size"] for e in wanted.values()),
                ownership_files_removed=removed,unresolved_deleted=0)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    plan=sub.add_parser("plan")
    ex=sub.add_parser("export")
    ex.add_argument("directory",type=Path)
    co=sub.add_parser("compact")
    co.add_argument("bundle",type=Path)
    co.add_argument("digest")
    co.add_argument("--confirm-verified-backup",action="store_true",required=True)
    args=parser.parse_args()
    ctl=runpy.run_path(str(ROOT/"tools/controller-receiver-maintenance.py"))["Controller"]()
    with offline(ctl):
        if args.action=="plan":
            selected=selected_groups(inventory(ctl))
            result=dict(eligible_files=len(selected),eligible_bytes=sum(e["size"] for e in selected.values()),
                        files=sorted(selected),automatic_deletion=False)
        elif args.action=="export":
            result=export(ctl,external_directory(args.directory,ctl.state,ctl.cfg))
        else:
            external_directory(args.bundle.parent,ctl.state,ctl.cfg)
            result=compact(ctl,args.bundle,args.digest)
        print(json.dumps(result,sort_keys=True))


if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,RuntimeError,KeyError,TypeError) as exc:
        raise SystemExit("Incident archival refused: "+str(exc))
