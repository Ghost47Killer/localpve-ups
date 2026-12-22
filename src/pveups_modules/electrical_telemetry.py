"""Optional electrical telemetry primitives; no installed polling or dispatch.

RFC1628 output true power is watts, output current is tenths of RMS amps.
Only measured complete output-line inventories produce an aggregate.
No outlet-group or per-feed measurements are inferred.
"""
from fractions import Fraction

PREFIX = ".1.3.6.1.2.1.33.1."
MAX_LINES = 16
MAX_WATTS = 10000000
MAX_SAMPLES = 20 * 14 * 24 * 60 * 12
OUTPUT_LINES_OID = PREFIX + "4.3.0"
OUTPUT_FREQUENCY_OID = PREFIX + "4.2.0"


def line_count(value):
    if type(value) is not int or not 1 <= value <= MAX_LINES:
        raise ValueError("Unsupported output line inventory.")
    return value


def output_line_oids(count):
    count = line_count(count)
    return [PREFIX + f"4.4.1.{field}.{index}"
            for index in range(1, count+1) for field in (2, 3, 4, 5)]


def bounded(value, maximum):
    return value if type(value) is int and 0 <= value <= maximum else None


def decode_output(count, values, frequency=None):
    count = line_count(count)
    if not isinstance(values, (list,tuple)) or len(values) != count*4:
        raise ValueError("Incomplete output line inventory.")
    lines=[]
    for index in range(count):
        voltage,current,watts,load=values[4*index:4*index+4]
        lines.append(dict(line=index+1, voltage_v=bounded(voltage,1000),
                          current_deci_a=bounded(current,100000),
                          true_watts=bounded(watts,MAX_WATTS),
                          load_percent=bounded(load,200)))
    watts=[row["true_watts"] for row in lines]
    total=sum(watts) if all(v is not None for v in watts) else None
    if total is not None and total>MAX_WATTS:
        total=None
    return dict(schema=1, output_true_watts=total, output_frequency_deci_hz=bounded(frequency,1000),
                lines=lines, outlet_groups=None, diagnostic_only=True)


def read_output_candidate(read_scalar, read_batch):
    """Bounded read-only callback contract; recheck line count after sampling."""
    count=line_count(read_scalar(OUTPUT_LINES_OID))
    values=read_batch(output_line_oids(count))
    if line_count(read_scalar(OUTPUT_LINES_OID))!=count:
        raise ValueError("Output line inventory changed during sampling.")
    try:
        frequency=read_scalar(OUTPUT_FREQUENCY_OID)
    except (RuntimeError,OSError,ValueError):
        frequency=None
    return decode_output(count,values,frequency)


def power_intervals(samples, start, end, max_gap=90):
    """Integrate only adjacent valid samples within a bounded gap.

    Input: strictly increasing (integer UTC epoch seconds, measured watts or
    None) pairs for ONE UPS and generation. Include adjacent boundary samples
    when available. No interpolation over missing rows or unobserved gaps.
    Results are exact rational watt-seconds and covered seconds.
    """
    if (type(start) is not int or type(end) is not int or not 0<=start<end<2**53
            or end-start>14*86400 or type(max_gap) is not int or not 1<=max_gap<=180):
        raise ValueError("Invalid bounded energy interval.")
    previous=None
    count=0
    energy=Fraction(0)
    covered=0
    peak=None
    for sample in samples:
        count+=1
        if count>MAX_SAMPLES or not isinstance(sample,(tuple,list)) or len(sample)!=2:
            raise ValueError("Invalid bounded sample stream.")
        at,watts=sample
        if type(at) is not int or not 0<=at<2**53 or (previous is not None and at<=previous[0]):
            raise ValueError("Nonmonotonic or duplicate power timestamp.")
        watts=bounded(watts,MAX_WATTS)
        if watts is not None and start<=at<end:
            peak=watts if peak is None else max(peak,watts)
        if previous is not None:
            before,old=previous
            delta=at-before
            lo,hi=max(start,before),min(end,at)
            if lo<hi and delta<=max_gap and old is not None and watts is not None:
                w0=Fraction(old)+Fraction((watts-old)*(lo-before),delta)
                w1=Fraction(old)+Fraction((watts-old)*(hi-before),delta)
                energy+=(w0+w1)*Fraction(hi-lo,2)
                covered+=hi-lo
        previous=at,watts
    return dict(watt_seconds=energy,covered_seconds=covered,window_seconds=end-start,peak_sample_watts=peak)


def summarize_power(samples,start,end,max_gap=90):
    result=power_intervals(samples,start,end,max_gap)
    covered=result["covered_seconds"]
    seconds=result["window_seconds"]
    return dict(output_kwh=float(result["watt_seconds"]/3600000) if covered else None,
                covered_seconds=covered,window_seconds=seconds,coverage=covered/seconds,
                peak_sample_watts=result["peak_sample_watts"],method="bounded-trapezoidal-estimate",
                full_window=covered==seconds)


def aggregate_aligned_output(inventory, readings):
    """Sum simultaneous complete UPS output samples, NOT facility consumption.

    Cascaded or shared loads can double-count power. Caller must establish
    independent measurement scope; no aggregate is returned for missing units.
    """
    if (not isinstance(inventory,list) or not 1<=len(inventory)<=20
            or any(not isinstance(a,str) or not a for a in inventory)
            or len(set(inventory))!=len(inventory) or not isinstance(readings,dict)
            or set(readings)!=set(inventory)):
        raise ValueError("Invalid aligned measurement inventory.")
    values=[bounded(readings[a],MAX_WATTS) for a in inventory]
    return sum(values) if all(v is not None for v in values) else None

# Pure graph helpers only. Integration must reuse the existing HistoryStore
# and HistoryWriter; no parallel database or polling service is authorized.
ELECTRICAL_RETENTION = 14 * 86400
ELECTRICAL_SLOT_SECONDS = 30

ELECTRICAL_GRAPH_MAX_POINTS=720
ELECTRICAL_GRAPH_MAX_ROWS=ELECTRICAL_RETENTION*4//17+17


def validate_graph_window(start,end,bucket_seconds,max_gap):
    if (type(start) is not int or type(end) is not int or not 0<=start<end<2**53
            or end-start>ELECTRICAL_RETENTION or type(max_gap) is not int
            or not 1<=max_gap<=180):
        raise ValueError("Invalid electrical graph window.")
    duration=end-start
    if bucket_seconds is None:
        minimum=(duration+ELECTRICAL_GRAPH_MAX_POINTS-1)//ELECTRICAL_GRAPH_MAX_POINTS
        bucket_seconds=max(30,((minimum+29)//30)*30)
    if (type(bucket_seconds) is not int or not 30<=bucket_seconds<=ELECTRICAL_RETENTION
            or (duration+bucket_seconds-1)//bucket_seconds>ELECTRICAL_GRAPH_MAX_POINTS):
        raise ValueError("Electrical graph point budget exceeded.")
    return bucket_seconds


def power_graph(samples,start,end,*,bucket_seconds=None,max_gap=90,session_boundaries=False):
    """One bounded streaming pass. Buckets expose coverage and sample extrema.

    A partially covered bucket never claims a continuous line. Its mean is
    over covered seconds only, not the full requested bucket duration.
    """
    width=validate_graph_window(start,end,bucket_seconds,max_gap)
    bins=[dict(start=lo,end=min(end,lo+width),energy=Fraction(0),covered=0,
               minimum=None,maximum=None,samples=0,missing=0)
          for lo in range(start,end,width)]
    previous=None
    count=0
    for sample in samples:
        count+=1
        if count>ELECTRICAL_GRAPH_MAX_ROWS or not isinstance(sample,(list,tuple)) or len(sample)!=(3 if session_boundaries else 2):
            raise ValueError("Electrical graph sample budget exceeded.")
        at,watts=sample[:2]
        session=sample[2] if session_boundaries else None
        if type(at) is not int or not 0<=at<2**53 or (previous is not None and at<=previous[0]):
            raise ValueError("Invalid electrical graph sample order.")
        watts=bounded(watts,MAX_WATTS)
        if start<=at<end:
            row=bins[(at-start)//width]
            if watts is None:
                row["missing"]+=1
            else:
                row["samples"]+=1
                row["minimum"]=watts if row["minimum"] is None else min(row["minimum"],watts)
                row["maximum"]=watts if row["maximum"] is None else max(row["maximum"],watts)
        if previous is not None:
            before,old,prior_session=previous
            delta=at-before
            lo,hi=max(start,before),min(end,at)
            if lo<hi and delta<=max_gap and old is not None and watts is not None and session==prior_session:
                while lo<hi:
                    row=bins[(lo-start)//width]
                    stop=min(hi,row["end"])
                    # Preserve exact trapezoidal arithmetic while avoiding
                    # unnecessary Fraction allocations for complete segments
                    # and flat power (the normal repeated-measurement case).
                    if old == watts:
                        row["energy"] += old*(stop-lo)
                    elif lo == before and stop == at:
                        row["energy"] += Fraction((old+watts)*delta,2)
                    else:
                        w0=Fraction(old)+Fraction((watts-old)*(lo-before),delta)
                        w1=Fraction(old)+Fraction((watts-old)*(stop-before),delta)
                        row["energy"]+=(w0+w1)*Fraction(stop-lo,2)
                    row["covered"]+=stop-lo
                    lo=stop
        previous=at,watts,session
    points=[]
    total_energy=Fraction(0)
    total_covered=0
    for row in bins:
        covered=row["covered"]
        duration=row["end"]-row["start"]
        total_energy+=row["energy"]
        total_covered+=covered
        points.append(dict(start=row["start"],end=row["end"],covered_seconds=covered,
                           average_watts=float(row["energy"]/covered) if covered else None,
                           output_kwh=float(row["energy"]/3600000) if covered else None,
                           minimum_sample_watts=row["minimum"],maximum_sample_watts=row["maximum"],
                           valid_samples=row["samples"],missing_samples=row["missing"],
                           continuous=covered==duration))
    return dict(schema=1,start=start,end=end,bucket_seconds=width,
                output_kwh=float(total_energy/3600000) if total_covered else None,
                covered_seconds=total_covered,window_seconds=end-start,
                coverage=total_covered/(end-start),points=points,
                method="bounded-trapezoidal-estimate")


def electrical_graph_csv(graph):
    """Bounded export of this graph only; no raw secrets or configuration."""
    import csv
    import io
    fields=("start","end","covered_seconds","average_watts","output_kwh",
            "minimum_sample_watts","maximum_sample_watts","valid_samples","missing_samples","continuous")
    points=graph["points"]
    if not isinstance(points,list) or not 1<=len(points)<=ELECTRICAL_GRAPH_MAX_POINTS:
        raise ValueError("Electrical graph export point budget exceeded.")
    stream=io.StringIO(newline="")
    writer=csv.writer(stream,lineterminator="\n")
    writer.writerow(fields)
    for row in points:
        if not isinstance(row,dict) or set(row)!=set(fields):
            raise ValueError("Invalid electrical graph export row.")
        values=[row[k] for k in fields]
        if any(v is not None and type(v) not in (int,float,bool) for v in values):
            raise ValueError("Invalid electrical graph export value.")
        writer.writerow(values)
    return stream.getvalue()

