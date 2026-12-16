"""Bounded read-only raw UPS history export from the trusted controller console."""
import argparse
import csv
import ipaddress
import json
import os
from pathlib import Path
import runpy
import sqlite3
import stat
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
MAX_ROWS = 10000
MAX_SPAN = 90 * 86400


def raw_page(path, owner, address, start, end, after=None, limit=MAX_ROWS):
    address = str(ipaddress.IPv4Address(address))
    if (type(start) is not int or type(end) is not int or not 0 <= start <= end < 2**53
            or end-start > MAX_SPAN or type(limit) is not int or not 1 <= limit <= MAX_ROWS
            or after is not None and (type(after) is not int or not start <= after <= end)):
        raise ValueError("Invalid export window or cursor.")
    st = path.parent.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o077:
        raise ValueError("Unsafe history directory.")
    if not os.path.lexists(path):
        return [], None
    for name in (path, Path(str(path)+"-wal"), Path(str(path)+"-shm")):
        if not os.path.lexists(name):
            continue
        st = name.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_nlink != 1 or st.st_mode & 0o022:
            raise ValueError("Unsafe history database artifact.")
    db = sqlite3.connect(path.as_uri()+"?mode=ro", uri=True, timeout=.25)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        deadline = time.monotonic()+1
        db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
        rows = db.execute("""SELECT at,source,charge,runtime,load,voltage FROM samples
            WHERE address=? AND at>=? AND at<=? AND at>? ORDER BY at LIMIT ?""",
            (address,start,end,start-1 if after is None else after,limit+1)).fetchall()
    finally:
        db.close()
    more = len(rows)>limit
    rows = rows[:limit]
    previous = start-1 if after is None else after
    for row in rows:
        at,source,charge,runtime,load,voltage=row
        if type(at) is not int or not previous<at<=end or source not in ("utility","battery","other","unknown"):
            raise ValueError("Invalid stored history sample.")
        for value, maximum in ((charge,100),(runtime,10080),(load,200),(voltage,1000)):
            if value is not None and (type(value) is not int or not 0<=value<=maximum):
                raise ValueError("Invalid stored history metric.")
        if source=="unknown" and any(v is not None for v in row[2:]):
            raise ValueError("Invalid unknown history sample.")
        previous=at
    return rows, rows[-1][0] if more else None


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ups", required=True)
    parser.add_argument("--start", type=int, required=True, help="Inclusive UTC epoch seconds.")
    parser.add_argument("--end", type=int, required=True, help="Inclusive UTC epoch seconds.")
    parser.add_argument("--after", type=int, help="Exclusive cursor returned by preceding page.")
    parser.add_argument("--limit", type=int, default=MAX_ROWS)
    args=parser.parse_args()
    try:
        ctl=runpy.run_path(str(ROOT/"tools/controller-receiver-maintenance.py"))["Controller"]()
        address=str(ipaddress.IPv4Address(args.ups))
        if address not in {u["ip"] for u in ctl.config()["ups"]}:
            raise ValueError("Select a configured UPS.")
        path=ctl.c["history_database_path"](ctl.state,ctl.cfg,ctl.owner)
        rows,cursor=raw_page(path,ctl.owner,address,args.start,args.end,args.after,args.limit)
        writer=csv.writer(sys.stdout)
        writer.writerow(("timestamp_utc_epoch","source","charge_percent","runtime_minutes","load_percent","input_voltage"))
        writer.writerows(rows)
        print(json.dumps(dict(rows=len(rows),next_after=cursor,complete=cursor is None,
                              snapshot="one page; retention may change between pages")),file=sys.stderr)
    except (OSError, ValueError, RuntimeError, sqlite3.Error, KeyError):
        parser.exit(1,"Raw history export refused or unavailable. Inspect the trusted console.\n")


if __name__=="__main__":
    main()
