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
