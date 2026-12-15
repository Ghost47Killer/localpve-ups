"""Closed history response validation and CSV formatting."""
import csv
import io

HISTORY_WINDOWS = (1, 6, 24, 168, 720, 2160)


def checked_history(data, address):
    if not isinstance(data, dict) or data.get("address") != address:
        raise ValueError("Invalid history response.")
    start, end, width = (data.get(k) for k in ("start","end","bucket_seconds"))
    if (any(type(v) is not int for v in (start,end,width)) or not 0 <= start <= end < 2**53
            or not 1 <= width <= 10800 or end-start > 90*86400):
        raise ValueError("Invalid history range.")
    rows = data.get("rows")
    if not isinstance(rows, list) or len(rows) > 721:
        raise ValueError("Invalid history rows.")
    prior = -1
    clean = []
    for row in rows:
        if not isinstance(row,list) or len(row) != 6:
            raise ValueError("Invalid history row.")
        at, source, *values = row
        if (type(at) is not int or not start <= at <= end or at <= prior
                or source not in ("utility","battery","other","unknown")
                or any(v is not None and (type(v) is not int or not 0 <= v <= limit)
                       for v,limit in zip(values,(100,10080,200,1000)))
                or source == "unknown" and any(v is not None for v in values)):
            raise ValueError("Invalid history value.")
        clean.append(row)
        prior = at
    return dict(address=address,start=start,end=end,bucket_seconds=width,rows=clean)


def history_csv(data):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(("timestamp_utc_epoch","source","charge_percent","runtime_minutes","load_percent","input_voltage"))
    writer.writerows(data["rows"])
    return out.getvalue()
