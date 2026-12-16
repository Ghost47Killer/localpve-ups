"""Revoke a removed v2 receiver on its trusted Proxmox console.

Keep the entire request ledger, account, helper, restricted sudo rule,
migration evidence and a private copy of the exact authorized public key.
Never reinstall, reset, delete request identities or issue a power command.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy

ROOT=Path(__file__).resolve().parents[1]
STATE=Path("/var/lib/pveups-host-v2")


def retire(c, verify, pre, archive, migration, identity):
    marker=STATE/"retirement.json"
    auth=c["AUTHKEY"]
    def check(revoked):
        return verify["inspect_host"](
            identity["source"],identity["target"],identity["host_pin"],
            identity["key_pin"],revoked=revoked)
    def checked_key(raw):
        verify["check_key"](raw,identity["source"],identity["key_pin"],pre["fingerprint"])
        return raw
    with migration["maintenance_lock"](), archive["locked"](STATE,0):
        if os.path.lexists(STATE/"reenrollment-generation-transition.json"):
            raise ValueError("Host generation transition needs exact recovery.")
        if os.path.lexists(marker):
            plan=json.loads(archive["private_bytes"](marker,0))
            if (not isinstance(plan,dict) or set(plan)!={"schema","identity","key","key_sha256","phase"}
                    or plan["schema"]!=1 or plan["identity"]!=identity
                    or plan["phase"] not in ("planned","retired")):
                raise ValueError("Existing retirement plan differs.")
            raw=checked_key(plan["key"].encode("ascii"))
            if hashlib.sha256(raw).hexdigest()!=plan["key_sha256"]:
                raise ValueError("Retirement key evidence differs.")
        else:
            if not os.path.lexists(auth):
                raise ValueError("Missing enrollment key without a retirement plan.")
            check(False)
            raw=checked_key(verify["exact_file"](auth,0o644,pre["regular_bytes"]))
            plan=dict(schema=1,identity=identity,key=raw.decode("ascii"),
                      key_sha256=hashlib.sha256(raw).hexdigest(),phase="planned")
            c["put"](marker,json.dumps(plan,sort_keys=True)+"\n",0o600)
        if os.path.lexists(auth):
            if plan["phase"]=="retired":
                raise ValueError("Retired receiver key unexpectedly restored; inspect console.")
            check(False)
            if verify["exact_file"](auth,0o644,pre["regular_bytes"])!=raw:
                raise ValueError("Enrollment key changed.")
            auth.unlink()
            archive["sync"](auth.parent)
        else:
            check(True)
        # No new restricted SSH login is possible. Hold the request lock and
        # wait for existing sessions/jobs to drain; never terminate them.
        runner=lambda args: verify["checked"](verify["local_runner"],args)
        migration["drain"](runner)
        result=check(True)
        plan["phase"]="retired"
        c["put"](marker,json.dumps(plan,sort_keys=True)+"\n",0o600)
        return dict(status="access_revoked",ledger_preserved=True,
                    ledger_unresolved=result["ledger_unresolved"],
                    ledger_capacity=result["ledger_capacity"],
                    physical_poweroff_verified=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("source","target","host-fingerprint","controller-key-fingerprint"):
        parser.add_argument("--"+name,required=True)
    parser.add_argument("--confirm-controller-removed",action="store_true",required=True)
    parser.add_argument("--confirm-remote-idle",action="store_true",required=True)
    args=parser.parse_args()
    c=runpy.run_path(str(ROOT/"src/pveups.py"))
    c["root"]()
    c["host_only"]()
    for pin in (args.host_fingerprint,args.controller_key_fingerprint):
        if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}",pin):
            parser.error("Use independently verified Ed25519 fingerprints.")
    identity=dict(source=c["ip"](args.source),target=c["ip"](args.target),
                  host_pin=args.host_fingerprint,key_pin=args.controller_key_fingerprint)
    verify=runpy.run_path(str(ROOT/"tools/verify-receiver-v2.py"))
    pre=runpy.run_path(str(ROOT/"tools/preflight-receiver-v2.py"))
    archive=runpy.run_path(str(ROOT/"tools/archive-receiver-ledger.py"))
    migration=runpy.run_path(str(ROOT/"tools/host-receiver-migration.py"))
    try:
        print(json.dumps(retire(c,verify,pre,archive,migration,identity),sort_keys=True,indent=2))
    except Exception:
        parser.exit(1,"Receiver retirement refused or interrupted. Preserve the ledger and key evidence; inspect trusted consoles before resuming.\n")


if __name__=="__main__":
    main()
