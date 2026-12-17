"""Closed history response validation and CSV formatting."""
import csv
import io

HISTORY_WINDOWS = (1, 6, 24, 168, 336, 720, 2160)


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
    result=dict(address=address,start=start,end=end,bucket_seconds=width,rows=clean)
    diag=data.get("diagnostics")
    if diag is not None:
        fields={"total_rows","max_rows","oldest","newest","address_oldest","address_newest",
                "estimated_days","configured_days","dropped_session"}
        if (not isinstance(diag,dict) or set(diag)!=fields
                or type(diag["total_rows"]) is not int or not 0<=diag["total_rows"]<=6000000
                or diag["max_rows"]!=6000000
                or any(v is not None and (type(v) is not int or not 0<=v<2**53)
                       for v in (diag["oldest"],diag["newest"],diag["address_oldest"],diag["address_newest"],diag["dropped_session"]))
                or diag["configured_days"] is not None and (type(diag["configured_days"]) is not int or not 1<=diag["configured_days"]<=90)
                or diag["estimated_days"] is not None and (type(diag["estimated_days"]) not in (int,float) or not 0<=diag["estimated_days"]<=250000)):
            raise ValueError("Invalid history diagnostics.")
        result["diagnostics"]=diag
    if "output_voltage" in data:
        voltage = data["output_voltage"]
        if not isinstance(voltage,list) or len(voltage)!=len(clean):
            raise ValueError("Invalid output voltage history.")
        for row,point in zip(clean,voltage):
            if (not isinstance(point,list) or len(point)!=2 or type(point[0]) is not int
                    or point[0]!=row[0] or point[1] is not None and
                    (type(point[1]) is not int or not 0<=point[1]<=1000 or row[1]=="unknown")):
                raise ValueError("Invalid output voltage sample.")
        result["output_voltage"]=voltage
    if "power" in data:
        result["power"] = checked_power_history(data["power"],start,end)
    return result


def checked_power_history(power,start,end):
    if (not isinstance(power,dict) or set(power)!={"schema","covered_seconds","output_kwh","points"}
            or type(power["schema"]) is not int or power["schema"]!=1
            or not 0<end-start<=14*86400 or type(power["covered_seconds"]) is not int
            or not 0<=power["covered_seconds"]<=end-start
            or not isinstance(power["points"],list) or not 1<=len(power["points"])<=720):
        raise ValueError("Invalid electrical history.")
    def number(v, maximum):
        return type(v) in (int,float) and 0<=v<=maximum
    prior, covered, energy = start, 0, 0.0
    for row in power["points"]:
        if not isinstance(row,list) or len(row)!=10:
            raise ValueError("Invalid electrical history bucket.")
        lo,hi,seconds,average,kwh,minimum,maximum,valid,missing,continuous=row
        if (type(lo) is not int or type(hi) is not int or lo!=prior or not lo<hi<=end
                or type(seconds) is not int or not 0<=seconds<=hi-lo
                or type(continuous) is not bool or continuous!=(seconds==hi-lo)
                or any(type(n) is not int or not 0<=n<=241936 for n in (valid,missing))
                or (valid==0)!=(minimum is None and maximum is None)
                or valid and (type(minimum) is not int or type(maximum) is not int
                              or not 0<=minimum<=maximum<=10000000)
                or (seconds==0 and (average is not None or kwh is not None))
                or seconds and (not number(average,10000000) or not number(kwh,10000000*(hi-lo)/3600000)
                                or abs(kwh-average*seconds/3600000)>1e-6)):
            raise ValueError("Invalid electrical history value.")
        prior=hi
        covered+=seconds
        energy+=kwh or 0
    total=power["output_kwh"]
    if (prior!=end or covered!=power["covered_seconds"]
            or covered==0 and total is not None
            or covered and (not number(total,10000000*(end-start)/3600000) or abs(total-energy)>1e-5)):
        raise ValueError("Invalid electrical history totals.")
    return power


def history_power_csv(data):
    out=io.StringIO()
    writer=csv.writer(out)
    writer.writerow(("start_utc_epoch","end_utc_epoch","covered_seconds","average_output_watts",
                     "estimated_output_kwh","minimum_measured_watts","peak_measured_watts",
                     "valid_samples","missing_samples","continuous"))
    writer.writerows(data["power"]["points"])
    return out.getvalue()


def history_power_panel(data,query):
    power=data.get("power")
    if power is None:
        return '<section><h2>Output energy</h2><p class="muted">No measured wattage history in this window. Electrical summaries support ranges up to 14 days. Older readings without watts are not estimated.</p></section>'
    points=power["points"]
    span=data["end"]-data["start"]
    peak=max((r[6] for r in points if r[6] is not None),default=None)
    maximum=max(1,peak or 0,max((r[3] or 0 for r in points),default=0))
    total=power["output_kwh"]
    out='<section><h2>Measured output power and estimated energy</h2><div class="history-current"><strong>'+esc("—" if total is None else f"{total:.3f} kWh")+'</strong><small>UPS output only · '+esc(f"{100*power['covered_seconds']/span:.1f}% time coverage")+' · Peak measured: '+esc("—" if peak is None else str(peak)+" W")+'</small></div>'
    out+='<p class="muted">Energy integrates only adjacent valid measured samples from the same monitoring session, with gaps at most 180 seconds. No extrapolation or utility-bill estimate. Bars show covered-time average; faded bars indicate partial coverage; dots show observed peak watts.</p><a href="/pveups-history?'+esc(query)+'&amp;format=power">Export electrical CSV</a>'
    out+='<svg class="history-plot" viewBox="0 0 720 183" width="100%" role="img" aria-label="Measured output watts"><defs><clipPath id="history-clip-power"><rect x="56" y="12" width="648" height="148"/></clipPath></defs>'
    for ratio in (0,.25,.5,.75,1):
        yy=160-148*ratio
        out+=f'<path d="M56 {yy:.2f} H704" stroke="currentColor" opacity=".16"/><text x="49" y="{yy+4:.2f}" text-anchor="end" font-size="10" fill="currentColor">{ratio*maximum:g}</text>'
    out+='<g clip-path="url(#history-clip-power)"><g data-history-plot="">'
    for lo,hi,seconds,average,kwh,low,high,valid,missing,continuous in points:
        x=56+648*(lo-data["start"])/span
        width=648*(hi-lo)/span
        if average is not None:
            height=148*average/maximum
            out+=f'<rect x="{x:.2f}" y="{160-height:.2f}" width="{width:.2f}" height="{height:.2f}" fill="#36c5ad" opacity="{1 if continuous else .42}"/>'
        if high is not None:
            out+=f'<ellipse cx="{x+width/2:.2f}" cy="{160-148*high/maximum:.2f}" rx="2.5" ry="2.5" fill="currentColor"/>'
    return out+'</g></g><text data-history-edge="start" x="56" y="177" font-size="10" fill="currentColor">Start</text><text data-history-edge="end" x="704" y="177" text-anchor="end" font-size="10" fill="currentColor">End</text></svg></section>'


def history_csv(data):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(("timestamp_utc_epoch","source","charge_percent","runtime_minutes","load_percent","input_voltage"))
    writer.writerows(data["rows"])
    return out.getvalue()


def history_segments(data, metric):
    """Plot only observed readings; break at missing values and sampling gaps."""
    if metric not in (2,3,4,5):
        raise ValueError("Invalid history metric.")
    gap = max(120, 2*data["bucket_seconds"])
    segments, current = [], []
    for row in data["rows"]:
        at, value = row[0], row[metric]
        if row[1] == "unknown" or value is None or (current and at-current[-1][0] > gap):
            if current:
                segments.append(current)
                current = []
        if row[1] != "unknown" and value is not None:
            current.append((at,value))
    if current:
        segments.append(current)
    return segments


def history_svg(data, metric, maximum, label):
    """Numeric SVG only; caller provides a fixed trusted label and axis maximum."""
    start, end = data["start"], data["end"]
    def x(at):
        return 56 + 648*(at-start)/max(1,end-start)
    def y(value):
        return 12 + 148*(1-value/maximum)
    clip = "history-clip-" + str(metric)
    out = '<svg class="history-plot" viewBox="0 0 720 183" width="100%" role="img" aria-label="' + esc(label) + '">'
    out += '<defs><clipPath id="' + clip + '"><rect x="56" y="12" width="648" height="148"/></clipPath></defs>'
    for ratio in (0, .25, .5, .75, 1):
        yy = y(ratio*maximum)
        out += f'<path d="M56 {yy:.2f} H704" stroke="currentColor" opacity=".16"/><text x="49" y="{yy+4:.2f}" text-anchor="end" font-size="10" fill="currentColor">{ratio*maximum:g}</text>'
    out += '<g clip-path="url(#' + clip + ')"><g data-history-plot="">'
    for row in data["rows"]:
        if row[1] in ("battery","unknown"):
            color = "#d97706" if row[1]=="battery" else "#94a3b8"
            out += f'<path d="M{x(row[0]):.2f} 12 V160" stroke="{color}" opacity=".22" vector-effect="non-scaling-stroke"/>'
    for segment in history_segments(data,metric):
        if len(segment)==1:
            at,val=segment[0]
            out += f'<ellipse cx="{x(at):.2f}" cy="{y(val):.2f}" rx="2.5" ry="2.5" fill="#36c5ad"/>'
        else:
            points = " ".join(f"{x(at):.2f},{y(val):.2f}" for at,val in segment)
            out += '<polyline points="'+points+'" fill="none" stroke="#36c5ad" stroke-width="2" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>'
    out += '</g></g><text data-history-edge="start" x="56" y="177" font-size="10" fill="currentColor">Start</text><text data-history-edge="end" x="704" y="177" text-anchor="end" font-size="10" fill="currentColor">End</text></svg>'
    return out


def checked_history_events(data,address):
    if not isinstance(data,dict) or set(data)!={"address","start","end","events","truncated"} or data["address"]!=address:
        raise ValueError("Invalid history events.")
    start,end=data["start"],data["end"]
    rows=data["events"]
    if (type(start) is not int or type(end) is not int or not 0<=start<=end<2**53
            or end-start>90*86400 or type(data["truncated"]) is not bool
            or not isinstance(rows,list) or len(rows)>512):
        raise ValueError("Invalid history event range.")
    states=("utility","battery","other","unknown")
    prior=-1
    for row in rows:
        if not isinstance(row,list) or len(row)!=6:
            raise ValueError("Invalid history event.")
        at,source,charge,runtime,previous,previous_source=row
        if (type(at) is not int or not start<=at<=end or at<=prior or source not in states
                or any(v is not None and (type(v) is not int or not 0<=v<=maximum)
                       for v,maximum in ((charge,100),(runtime,10080)))
                or source=="unknown" and (charge is not None or runtime is not None)
                or (previous is None)!=(previous_source is None)
                or previous is not None and (type(previous) is not int or not start<=previous<at or previous_source not in states)):
            raise ValueError("Invalid history event value.")
        prior=at
    return data


def history_event_label(row):
    at,source,charge,runtime,previous,previous_source=row
    if previous is None:
        return "First retained observation in range"
    if at-previous>120:
        return "Observation after data gap (power state during gap unknown)"
    if source=="unknown":
        return "Reading unavailable"
    if previous_source=="unknown":
        return "Reading available again (intervening power state unknown)"
    if source=="battery":
        return "Observed battery power"
    if source=="utility":
        return "Observed utility power"
    return "Observed other UPS output source"
