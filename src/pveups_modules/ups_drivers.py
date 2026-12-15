"""Explicit read-only vendor UPS adapters; no automatic fallback or power command.

PowerNet-MIB (APC) and CPS-MIB (CyberPower), read-only scalar objects.
TimeTicks are centiseconds. Only unambiguous online/on-battery states
and known normal/low battery statuses are translated.
"""

UPS_DRIVERS = ("rfc1628", "apc-powernet", "cyberpower")
VENDOR_PREFIXES = {"apc-powernet": ".1.3.6.1.4.1.318.1.1.1.",
                   "cyberpower": ".1.3.6.1.4.1.3808.1.1.1."}


def ups_driver(ups):
    name=ups.get("driver","rfc1628")
    if name not in UPS_DRIVERS:
        raise RuntimeError("Unsupported UPS telemetry driver.")
    return name


def vendor_oids(driver):
    prefix=VENDOR_PREFIXES[driver]
    runtime="2.2.3" if driver=="apc-powernet" else "2.2.4"
    return [prefix+oid+".0" for oid in ("2.1.1","2.1.2",runtime,"2.2.1","4.1.1")]


def vendor_reading(driver,values,validate):
    if driver not in VENDOR_PREFIXES or not isinstance(values,(tuple,list)) or len(values)!=5:
        raise RuntimeError("Incomplete vendor UPS reading.")
    if any(type(v) is not int or not 0<=v<4294967295 for v in values):
        raise RuntimeError("Invalid or sentinel vendor UPS value.")
    status,elapsed,runtime,charge,output=values
    # APC fault and absent-battery, and CyberPower absent-battery, are
    # NOT the RFC1628 depleted enum. Do not silently translate them.
    if status not in (2,3) or output not in (2,3):
        raise RuntimeError("Vendor UPS state is ambiguous or unsupported.")
    if status==2 and charge==0:
        raise RuntimeError("Zero capacity with normal status may be unsupported.")
    if output==2 and elapsed:
        raise RuntimeError("Vendor utility state contradicts battery elapsed time.")
    return validate(dict(battery_status=status,seconds=elapsed//100,
                         runtime=runtime//6000,charge=charge,source=3 if output==2 else 5))


def vendor_metric_specs(driver):
    prefix=VENDOR_PREFIXES[driver]
    scale=1 if driver=="apc-powernet" else 10
    return [(name,prefix+oid+".0",factor,maximum) for name,oid,factor,maximum in
            (("input_voltage","3.2.1",scale,1000),("output_voltage","4.2.1",scale,1000),
             ("load","4.2.3",1,200))]
