"""Explicit local administrative evidence reconciliation. No power commands.

Receipts certify an operator's independent console review, not a transport ACK
or physical proof. Original evidence stays intact. Never run on a live release
before the candidate has been independently audited and accepted.
"""
import argparse
import json
import os
from pathlib import Path
import runpy
import stat
import time

ROOT=Path(__file__).resolve().parents[1]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    sub.add_parser("status")
    inspect=sub.add_parser("inspect")
    inspect.add_argument("file")
    resolve=sub.add_parser("resolve")
    resolve.add_argument("file")
    resolve.add_argument("digest")
    resolve.add_argument("--reason",required=True)
    resolve.add_argument("--confirm-host-console",action="store_true",required=True)
    resolve.add_argument("--release-target",action="store_true",
                         help="Explicitly release only the reviewed current target latch, not automatic authorization.")
    args=parser.parse_args()
    ctl=runpy.run_path(str(ROOT/"tools/controller-receiver-maintenance.py"))["Controller"]()
    c=ctl.c
    operator=c["administrator"]().pw_name
    with ctl.locked():
        data=ctl.config()
        if args.action=="status":
            count=0
            size=0
            for path in ctl.state.iterdir():
                if c["evidence_name"](path.name):
                    st=path.lstat()
                    if stat.S_ISREG(st.st_mode):
                        count+=1
                        size+=st.st_size
            v=os.statvfs(ctl.state)
            print(json.dumps(dict(evidence_files=count,evidence_bytes=size,
                                  filesystem_available_bytes=v.f_bavail*v.f_frsize,
                                  filesystem_available_inodes=v.f_favail,
                                  capacity_warning=v.f_bavail*v.f_frsize<64*1024*1024 or v.f_favail<256,
                                  automatic_eviction=False)))
            return
        if not c["evidence_name"](args.file):
            raise ValueError("Unknown evidence filename.")
        record=ctl.r["safe_json"](ctl.state/args.file,ctl.owner)
        identity=c["evidence_digest"](args.file,record)
        if args.action=="inspect":
            print(json.dumps(dict(file=args.file,digest=identity,record=record),indent=2,sort_keys=True))
            return
        if identity!=args.digest:
            raise ValueError("Evidence changed after inspection; inspect again.")
        if not 1<=len(args.reason.strip())<=512 or any(ord(x)<32 for x in args.reason):
            raise ValueError("Use a short printable console review reason.")
        if (data.get("protection") is not False or data.get("authorization")
                or data.get("manual_override") or c["receiver_maintenance_active"]()
                or os.path.lexists(ctl.cfg/".removal")):
            raise ValueError("Disarm protection and resolve maintenance/removal/authorization first.")
        job=ctl.r["safe_json"](Path("/etc/pveups-web")/".manual-job.json",0,optional=True)
        if job is not None and job.get("state") not in ("completed","expired"):
            raise ValueError("Pending manual job; reconcile job first.")
        update=Path("/var/lib/pveups-maintenance")
        if ctl.r["safe_directory"](update,0,private=True,optional=True):
            ctl.r["require_absent"](update/"request.json")
            operation=ctl.r["safe_json"](update/"operation.json",0,optional=True)
            if operation is not None and operation.get("state")!="completed":
                raise ValueError("Update operation unresolved.")
        if data.get("ups"):
            telemetry=ctl.r["safe_json"](ctl.state/"telemetry.json",ctl.owner)
            if (telemetry.get("generation")!=data.get("generation")
                    or not 0<=time.time()-telemetry["at"]<max(25,data["poll"]*3+10)
                    or not all(c["utility_reading"](telemetry["readings"].get(u["ip"])) for u in data["ups"])):
                raise ValueError("Fresh utility power required before reconciliation.")
        receipt=dict(schema=1,digest=identity,file=args.file,operator=operator,reason=args.reason.strip(),
                     at=time.time(),revision=data["revision"],release=False,
                     disposition="independently_reviewed_no_pending_remote_jobs")
        if args.release_target:
            if args.file!="target-delivery-"+str(record.get("address"))+".json":
                raise ValueError("Release applies only to the current target record.")
            node=ctl.node(data,record["address"])
            if not node.get("enrollment_id"):
                raise ValueError("Current enrollment identity required.")
            # Never waive automatic recovery with no measured power.
            if not data.get("ups") and record.get("mode")!="manual":
                raise ValueError("Automatic target release requires measured utility power.")
            receipt.update(release=True,release_enrollment=node["enrollment_id"])
        if ctl.config()!=data or ctl.r["safe_json"](ctl.state/args.file,ctl.owner)!=record:
            raise ValueError("Configuration or evidence changed; review again.")
        path=ctl.cfg/("incident-resolution-"+identity+".json")
        if os.path.lexists(path):
            existing=c["evidence_receipt"](ctl.cfg,args.file,record)
            if existing.get("release")!=receipt["release"] or existing.get("release_enrollment")!=receipt.get("release_enrollment"):
                raise ValueError("Existing receipt has a different disposition; retain it and seek console review.")
            receipt=existing
        else:
            c["put"](path,json.dumps(receipt,sort_keys=True)+"\n",0o640,ctl.gid)
        print(json.dumps(dict(receipt=receipt,protection=False,physical_poweroff_verified_by_application=False)))


if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,RuntimeError,KeyError,TypeError) as exc:
        raise SystemExit("Reconciliation refused: "+str(exc))
