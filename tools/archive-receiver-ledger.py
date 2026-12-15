"""Console-only archival of resolved v2 request records with permanent deduplication.

No SSH, power command, live configuration mutation or automatic eviction.
Keep the controller disarmed and reconcile real host outcomes independently.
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
import sys
import tempfile
import time
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[1]
STATE=Path("/var/lib/pveups-host-v2")
HELPER=Path("/usr/local/libexec/pveups-receiver-v2-root")
MIN_AGE=7*86400
MAX_ARCHIVE=512*1024


def canonical(data):
    return json.dumps(data,sort_keys=True,separators=(",",":"),allow_nan=False).encode()+b"\n"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def sync(directory):
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_bytes(path,owner,limit=MAX_ARCHIVE):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
        st=os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=owner or st.st_nlink!=1
                or stat.S_IMODE(st.st_mode)!=0o600):
            raise ValueError("Unsafe private archive.")
        raw=stream.read(limit+1)
    if len(raw)>limit:
        raise ValueError("Archive size exceeded.")
    return raw


@contextlib.contextmanager
def locked(directory,owner):
    st=directory.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=owner or stat.S_IMODE(st.st_mode)!=0o700:
        raise ValueError("Unsafe receiver ledger directory.")
    fd=os.open(directory/"requests.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    with os.fdopen(fd,"rb") as stream:
        st=os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=owner or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600:
            raise ValueError("Unsafe receiver request lock.")
        fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
        sync(directory)
        yield


def eligible(records,now):
    return {i:r for i,r in records.items() if r["state"]=="accepted" and now-r["expires"]>=MIN_AGE}


def archive_bytes(records,now,host_pin):
    selected=eligible(records,now)
    if not selected:
        raise ValueError("No eligible accepted records at least seven days old.")
    raw=canonical(dict(schema=1,host=host_pin,records=selected))
    if len(raw)>MAX_ARCHIVE:
        raise ValueError("Archive exceeds maximum size.")
    return raw


def archive_directory(directory,owner):
    path=directory/"archive"
    try:
        path.mkdir(mode=0o700)
        sync(directory)
    except FileExistsError:
        pass
    st=path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=owner or stat.S_IMODE(st.st_mode)!=0o700:
        raise ValueError("Unsafe receiver archive directory.")
    return path


def review_identity(host_pin,ident,record):
    if not re.fullmatch(r"[0-9a-f]{32}",ident):
        raise ValueError("Invalid request identity.")
    return digest(canonical(dict(host=host_pin,id=ident,record=record)))


def review_reason(reason):
    if not isinstance(reason,str) or not 1<=len(reason.strip())<=512 or any(ord(x)<32 or ord(x)>126 for x in reason):
        raise ValueError("Use a short printable independent review reason.")
    return reason.strip()


def unresolved_export(directory,owner,records,now,host_pin,ident,review_digest,reason):
    record=records.get(ident)
    if (not record or record["state"] not in ("intent","uncertain")
            or now-record["expires"]<MIN_AGE or review_identity(host_pin,ident,record)!=review_digest):
        raise ValueError("Unresolved record not eligible or changed since inspection.")
    raw=canonical(dict(schema=2,host=host_pin,records={ident:record},
                       review=dict(digest=review_digest,reason=review_reason(reason),
                                   disposition="operator_reviewed_no_pending_jobs",at=int(now))))
    return write_archive(directory,owner,raw)


def export(directory,owner,records,now,host_pin):
    return write_archive(directory,owner,archive_bytes(records,now,host_pin))


def write_archive(directory,owner,raw):
    if len(raw)>MAX_ARCHIVE:
        raise ValueError("Archive exceeds maximum size.")
    identity=digest(raw)
    dest=archive_directory(directory,owner)/("ledger-"+identity+".json")
    if os.path.lexists(dest):
        if private_bytes(dest,owner)!=raw:
            raise ValueError("Existing archive differs.")
        return dest,identity
    fd,name=tempfile.mkstemp(prefix=".ledger-",dir=dest.parent)
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(name,dest)
        os.unlink(name)
        sync(dest.parent)
    finally:
        if os.path.lexists(name):
            os.unlink(name)
    if private_bytes(dest,owner)!=raw:
        raise ValueError("Archive readback differs.")
    return dest,identity


def compact(directory,owner,protocol,identity,host_pin,now,*,reviewed=False):
    if not re.fullmatch(r"[0-9a-f]{64}",identity):
        raise ValueError("Invalid archive digest.")
    path=archive_directory(directory,owner)/("ledger-"+identity+".json")
    raw=private_bytes(path,owner)
    if digest(raw)!=identity:
        raise ValueError("Archive digest differs.")
    data=json.loads(raw)
    if (not isinstance(data,dict) or type(data.get("schema")) is not int
            or data.get("schema") not in (1,2) or data.get("host")!=host_pin
            or not isinstance(data.get("records"),dict) or not data["records"] or canonical(data)!=raw):
        raise ValueError("Invalid archive identity or format.")
    reviewed_archive=data["schema"]==2
    if set(data)!=({"schema","host","records","review"} if reviewed_archive else {"schema","host","records"}):
        raise ValueError("Unexpected archive fields.")
    if reviewed_archive:
        if not reviewed or len(data["records"])!=1:
            raise ValueError("Explicit unresolved-review compaction required.")
        ident,record=next(iter(data["records"].items()))
        review=data["review"]
        if (not isinstance(review,dict) or set(review)!={"digest","reason","disposition","at"}
                or review["disposition"]!="operator_reviewed_no_pending_jobs"
                or type(review["at"]) is not int or not 0<=review["at"]<=now
                or review["digest"]!=review_identity(host_pin,ident,record)
                or review_reason(review["reason"])!=review["reason"]
                or not isinstance(record,dict) or record.get("state") not in ("intent","uncertain")
                or type(record.get("expires")) is not int or review["at"]-record["expires"]<MIN_AGE):
            raise ValueError("Invalid unresolved review receipt.")
    elif reviewed:
        raise ValueError("Use ordinary compaction for an accepted-record archive.")
    records,retired=protocol["read_ledger_state"](directory/"requests.json",owner)
    remaining=dict(records)
    new_retired=set(retired)
    current=({i:r for i,r in records.items() if r["state"] in ("intent","uncertain") and now-r["expires"]>=MIN_AGE}
             if reviewed_archive else eligible(records,now))
    for ident,record in data["records"].items():
        if not re.fullmatch(r"[0-9a-f]{32}",ident):
            raise ValueError("Invalid archived identity.")
        if ident in retired and ident not in records:
            continue  # Repeated compaction after a completed atomic replacement.
        if ident not in current or current[ident]!=record:
            raise ValueError("Archived record changed or is not eligible.")
        del remaining[ident]
        new_retired.add(ident)
    if len(new_retired)>protocol["MAX_RETIRED"]:
        raise ValueError("Permanent deduplication capacity exhausted; do not reset ledger.")
    if remaining!=records:
        # The same atomic write removes full records and preserves every
        # identity. A crash cannot create a gap in duplicate suppression.
        protocol["save_ledger"](directory,remaining,new_retired)
    checked,checked_retired=protocol["read_ledger_state"](directory/"requests.json",owner)
    if checked!=remaining or checked_retired!=new_retired:
        raise ValueError("Ledger readback differs.")
    return dict(compacted=len(records)-len(remaining),capacity=protocol["ledger_summary"](checked,checked_retired))


def verify_local_drain():
    # Reuse the actual migration console's process and systemd-job inspection.
    # Keep the receiver request lock held during both observations. This is
    # local evidence only; the operator must independently verify controller
    # dispatch is disarmed and that no remote or guest operations remain.
    host=runpy.run_path(str(ROOT/"tools/host-receiver-migration.py"))["Host"]
    v=runpy.run_path(str(ROOT/"tools/verify-receiver-v2.py"))
    context=SimpleNamespace(run=lambda args:v["checked"](v["local_runner"],args))
    context.drain_sample=lambda:host.drain_sample(context)
    host.drain(context)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    actions=parser.add_subparsers(dest="action",required=True)
    actions.add_parser("status")
    exp=actions.add_parser("export")
    exp.add_argument("--confirm-disarmed",action="store_true",required=True)
    comp=actions.add_parser("compact")
    comp.add_argument("digest")
    comp.add_argument("--confirm-disarmed",action="store_true",required=True)
    comp.add_argument("--confirm-verified-backup",action="store_true",required=True)
    inspect=actions.add_parser("inspect-unresolved")
    inspect.add_argument("id")
    review=actions.add_parser("review-unresolved")
    review.add_argument("id")
    review.add_argument("digest")
    review.add_argument("--reason",required=True)
    finish=actions.add_parser("compact-reviewed")
    finish.add_argument("digest")
    finish.add_argument("--confirm-verified-backup",action="store_true",required=True)
    for action in (review,finish):
        action.add_argument("--confirm-disarmed",action="store_true",required=True)
        action.add_argument("--confirm-controller-and-host-review",action="store_true",required=True)
    args=parser.parse_args()
    try:
        core=runpy.run_path(str(ROOT/"src/pveups.py"))
        core["root"]()
        core["host_only"]()
        pre=runpy.run_path(str(ROOT/"tools/preflight-receiver-v2.py"))
        gen=runpy.run_path(str(ROOT/"tools/build-receiver-v2.py"))["artifacts"]()
        # Older helper versions cannot read the extended ledger schema. Refuse
        # to write until the exact reviewed compatible helper is installed.
        v=runpy.run_path(str(ROOT/"tools/verify-receiver-v2.py"))
        v["exact_file"](HELPER,0o755,pre["regular_bytes"],gen["pveups-receiver-v2-root"].encode())
        host_pin=pre["fingerprint"](pre["regular_bytes"](Path("/etc/ssh/ssh_host_ed25519_key.pub"),0).decode())
        protocol=runpy.run_path(str(ROOT/"src/pveups_modules/receiver_protocol.py"))
        if v["checked"](v["local_runner"],["/usr/bin/timedatectl","show","-p","NTPSynchronized","--value"])!="yes":
            raise ValueError("Host clock synchronization is required.")
        with locked(STATE,0):
            records,retired=protocol["read_ledger_state"](STATE/"requests.json",0)
            now=time.time()
            if args.action=="status":
                result=dict(capacity=protocol["ledger_summary"](records,retired),
                            eligible=len(eligible(records,now)),
                            unresolved_ids=sorted(i for i,r in records.items() if r["state"]!="accepted"))
            elif args.action=="export":
                path,identity=export(STATE,0,records,now,host_pin)
                result=dict(archive=str(path),digest=identity,records=len(eligible(records,now)))
            elif args.action=="inspect-unresolved":
                record=records.get(args.id)
                if not record or record["state"] not in ("intent","uncertain"):
                    raise ValueError("No matching unresolved request.")
                result=dict(id=args.id,record=record,digest=review_identity(host_pin,args.id,record),
                            eligible=now-record["expires"]>=MIN_AGE)
            elif args.action=="review-unresolved":
                verify_local_drain()
                path,identity=unresolved_export(STATE,0,records,now,host_pin,args.id,args.digest,args.reason)
                result=dict(archive=str(path),digest=identity,physical_poweroff_verified=False)
            elif args.action=="compact-reviewed":
                verify_local_drain()
                result=compact(STATE,0,protocol,args.digest,host_pin,time.time(),reviewed=True)
                result["physical_poweroff_verified"]=False
            else:
                result=compact(STATE,0,protocol,args.digest,host_pin,now)
            print(json.dumps(result,sort_keys=True,indent=2))
    except (OSError,ValueError,RuntimeError,KeyError,TypeError) as exc:
        parser.exit(1,"Receiver ledger maintenance refused: "+(str(exc) if type(exc) is ValueError else type(exc).__name__)+"\n")


if __name__=="__main__":
    main()
