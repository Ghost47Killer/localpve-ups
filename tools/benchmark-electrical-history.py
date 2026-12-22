"""Offline synthetic fast-poll electrical history benchmark (no devices/services).

Build a disposable database with 20 UPS addresses, 14 days of 4.25-second
transition samples and 30-second reused electrical measurements. Run queries
in separate processes against the same database and controller source.
This is opt-in: it can create up to 1 GiB of database plus transient WAL.
"""
import argparse
import json
import resource
import runpy
import statistics
import time
from pathlib import Path

END = 1800000000
START = END - 14 * 86400
DEVICES = tuple(f"192.0.2.{i}" for i in range(1, 21))
SESSION = "a" * 32


def build(core, path, voltage_devices):
    if path.exists():
        raise ValueError("Refusing to overwrite an existing database")
    h = runpy.run_path(str(core))
    began = time.monotonic()
    store = h["HistoryStore"](path)
    count = 0
    try:
        # Irregular integer 4/5-second timestamps from the actual 4.25-second
        # polling period; source toggles each poll to force transition retention.
        ticks = (END-START)*4//17+1
        per_batch = 20000
        for offset in range(0, ticks, per_batch):
            stop = min(ticks, offset+per_batch)
            end = START+(stop-1)*17//4
            def samples():
                for index in range(offset,stop):
                    at = START+index*17//4
                    observed = at-at%30
                    source = "battery" if index%2 else "utility"
                    for pos,address in enumerate(DEVICES):
                        voltage = (120,observed,SESSION) if pos < voltage_devices else (None,None,None)
                        yield (at,address,source,98,55,10,119,300,observed,SESSION,*voltage)
            store.append(samples(),end,14)
            count += len(DEVICES)*(stop-offset)
        actual = store.db.execute("SELECT rows FROM history_count").fetchone()[0]
        power = store.db.execute("SELECT count(*) FROM power_samples").fetchone()[0]
        voltage = store.db.execute("SELECT count(*) FROM voltage_samples").fetchone()[0]
        expected_voltage=count//len(DEVICES)*voltage_devices
        if actual != count or power != count or voltage != expected_voltage:
            raise AssertionError((actual,power,voltage,count,expected_voltage))
        store.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        print(json.dumps(dict(action="build",rows=actual,power_rows=power,voltage_rows=voltage,
                              database_bytes=path.stat().st_size,wall_seconds=round(time.monotonic()-began,3),
                              voltage_devices=voltage_devices,
                              peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)))
    finally:
        store.close()


def query(core,path,window,repeat,ordinary):
    h = runpy.run_path(str(core))
    if ordinary:
        # Measure ordinary read path without optional electrical work only.
        h["history_read"].__globals__["history_power_read"] = lambda *a,**k: None
    duration = []
    power = []
    for _ in range(repeat):
        began=time.monotonic()
        data=h["history_read"](path,DEVICES[0],window,END,retention=14)
        duration.append(time.monotonic()-began)
        if not data["rows"] or data["diagnostics"]["address_oldest"]!=START:
            raise AssertionError("Ordinary 14-day data missing")
        payload=data.get("power")
        power.append(dict(covered_seconds=payload["covered_seconds"],
                          output_kwh=payload["output_kwh"]) if payload else None)
    print(json.dumps(dict(action="query",window_hours=window,ordinary_only=ordinary,
                          repeat=repeat,median_seconds=round(statistics.median(duration),4),
                          max_seconds=round(max(duration),4),peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                          power=power,ordinary_rows=len(data["rows"]),database_rows=data["diagnostics"]["total_rows"])))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=("build","query"))
    parser.add_argument("--core",type=Path,default=Path(__file__).resolve().parents[1]/"src/pveups.py")
    parser.add_argument("--database",type=Path,required=True)
    parser.add_argument("--window",type=int,choices=(1,24,336),default=336)
    parser.add_argument("--repeat",type=int,default=3)
    parser.add_argument("--ordinary",action="store_true")
    parser.add_argument("--voltage-devices",type=int,default=4,help="0–20 devices with output voltage telemetry; all 20 still record watts; 20 may hit the existing 1 GiB cap")
    args=parser.parse_args()
    if not 1<=args.repeat<=10:
        parser.error("repeat must be 1–10")
    if not 0<=args.voltage_devices<=len(DEVICES):
        parser.error("voltage-devices must be 0–20")
    if args.mode=="build":
        build(args.core,args.database,args.voltage_devices)
    else:
        query(args.core,args.database,args.window,args.repeat,args.ordinary)
