"""Manage the separate read-only monitoring API token from trusted console."""
import argparse
import grp
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets

ROOT=Path(__file__).resolve().parents[1]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("issue","revoke"))
    parser.add_argument("--confirm",action="store_true",required=True)
    args=parser.parse_args()
    try:
        ctl=runpy.run_path(str(ROOT/"tools/controller-receiver-maintenance.py"))["Controller"]()
        web=runpy.run_path(str(ROOT/"src/pveups-web.py"))
        path=web["WCFG"]/"monitoring-api.json"
        gid=grp.getgrnam(web["WEB"]).gr_gid
        with ctl.locked():
            if os.path.lexists(path):
                web["read_monitoring_token"](path,0,gid)
            if args.action=="revoke":
                path.unlink(missing_ok=True)
                ctl.c["maintenance_sync"](path.parent)
                print("Read-only monitoring API token revoked.")
                return
            epoch=web["monitoring_admin_epoch"](web["auth_record"]())
            token=secrets.token_hex(32)
            record=dict(schema=1,digest=hashlib.sha256(token.encode()).hexdigest(),admin_epoch=epoch)
            ctl.c["put"](path,json.dumps(record)+"\n",0o640,gid)
            if web["read_monitoring_token"](path,0,gid)!=record:
                raise ValueError("Token readback failed.")
        print("Read-only monitoring token (shown once; store privately): "+token)
    except Exception:
        parser.exit(1,"Monitoring token operation refused; inspect trusted console.\n")

if __name__=="__main__":
    main()
