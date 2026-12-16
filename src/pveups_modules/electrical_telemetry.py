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

# Standalone optional store, not yet started by the monitor. A separate
# database permits migration without altering the existing shutdown/history DB.
import ipaddress
import os
from pathlib import Path
import re
import sqlite3
import stat

ELECTRICAL_RETENTION = 14 * 86400
ELECTRICAL_SLOT_SECONDS = 30
ELECTRICAL_MAX_ROWS = 20 * (ELECTRICAL_RETENTION // ELECTRICAL_SLOT_SECONDS + 1)
ELECTRICAL_MAX_BYTES = 128 * 1024 * 1024
ELECTRICAL_MIN_FREE = 256 * 1024 * 1024


def electrical_address(value):
    if not isinstance(value,str):
        raise ValueError("Invalid electrical sample address.")
    address=str(ipaddress.IPv4Address(value))
    if address!=value:
        raise ValueError("Invalid electrical sample address.")
    return address


def electrical_generation(value):
    if not isinstance(value,str) or not re.fullmatch("[0-9a-f]{32}",value):
        raise ValueError("Invalid electrical inventory generation.")
    return value


def electrical_timestamp(value):
    if type(value) is not int or not 0<=value<2**53:
        raise ValueError("Invalid electrical timestamp.")
    return value


def electrical_headroom(path):
    info=os.statvfs(path.parent)
    return (info.f_bavail*info.f_frsize>=ELECTRICAL_MIN_FREE and
            (info.f_files==0 or info.f_favail>=128))


class ElectricalHistory:
    """Bounded 30-second per-address samples, exact observed time and generation.

    The service owner must supply a private state directory. All writes are
    optional; errors must not be allowed to alter shutdown or recovery state.
    """

    def __init__(self,path):
        self.path=Path(path)
        parent=self.path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.geteuid() or parent.st_mode&0o077:
            raise ValueError("Electrical history requires a private state directory.")
        for suffix in ("","-wal","-shm","-journal"):
            candidate=Path(str(self.path)+suffix)
            if os.path.lexists(candidate):
                st=candidate.lstat()
                if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or st.st_mode&0o077:
                    raise ValueError("Unsafe electrical history file.")
        if not electrical_headroom(self.path):
            raise OSError("Electrical history paused to preserve storage headroom.")
        if not self.path.exists():
            fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            os.close(fd)
        self.db=sqlite3.connect(str(self.path),timeout=0.25)
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.execute("PRAGMA wal_autocheckpoint=128")
            self.db.execute("PRAGMA journal_size_limit=4194304")
            pages=self.db.execute("PRAGMA page_size").fetchone()[0]
            self.db.execute("PRAGMA max_page_count=%d"%(ELECTRICAL_MAX_BYTES//pages))
            version=self.db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0,1):
                raise ValueError("Unsupported electrical history schema.")
            with self.db:
                self.db.execute("""CREATE TABLE IF NOT EXISTS electrical_samples(
                    address TEXT NOT NULL, slot INTEGER NOT NULL, at INTEGER NOT NULL,
                    generation TEXT NOT NULL, watts INTEGER,
                    PRIMARY KEY(address,slot)) WITHOUT ROWID""")
                self.db.execute("CREATE INDEX IF NOT EXISTS electrical_at ON electrical_samples(at)")
                self.db.execute("CREATE INDEX IF NOT EXISTS electrical_generation ON electrical_samples(address,generation,at)")
                self.db.execute("PRAGMA user_version=1")
            if self.db.execute("PRAGMA page_count").fetchone()[0]*pages>ELECTRICAL_MAX_BYTES:
                raise OSError("Electrical database exceeds its size budget.")
        except BaseException:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def submit(self,at,generation,readings):
        at=electrical_timestamp(at)
        generation=electrical_generation(generation)
        if not isinstance(readings,dict) or not 1<=len(readings)<=20:
            raise ValueError("Invalid electrical sample inventory.")
        rows=[(electrical_address(a),at//ELECTRICAL_SLOT_SECONDS,at,generation,
               bounded(watts,MAX_WATTS)) for a,watts in readings.items()]
        if not electrical_headroom(self.path):
            raise OSError("Electrical history paused to preserve storage headroom.")
        # The WAL limit is a checkpoint target, not an absolute SQLite bound.
        # Pause instead of writing through a pinned-reader backlog.
        wal=Path(str(self.path)+"-wal")
        if wal.exists() and wal.stat().st_size>16*1024*1024:
            self.db.execute("PRAGMA wal_checkpoint(PASSIVE)")
            if wal.stat().st_size>16*1024*1024:
                raise OSError("Electrical history WAL backlog requires review.")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            newest=self.db.execute("SELECT MAX(at) FROM electrical_samples").fetchone()[0]
            if newest is not None and at<newest:
                raise ValueError("Electrical history clock moved backwards.")
            self.db.execute("DELETE FROM electrical_samples WHERE at<?",(max(0,at-ELECTRICAL_RETENTION),))
            # At most one observation per address in a 30s slot. Do not
            # overwrite earlier samples or combine two generations in a slot.
            prior=self.db.total_changes
            self.db.executemany("INSERT OR IGNORE INTO electrical_samples(address,slot,at,generation,watts) VALUES(?,?,?,?,?)",rows)
            inserted=self.db.total_changes-prior
            if self.db.execute("SELECT COUNT(*) FROM electrical_samples").fetchone()[0]>ELECTRICAL_MAX_ROWS:
                raise OSError("Electrical history row budget reached.")
            self.db.commit()
            return inserted
        except BaseException:
            self.db.rollback()
            raise

    def summary(self,address,generation,start,end,max_gap=90):
        address=electrical_address(address)
        generation=electrical_generation(generation)
        start,end=electrical_timestamp(start),electrical_timestamp(end)
        if not 0<=start<end or end-start>ELECTRICAL_RETENTION or type(max_gap) is not int or not 1<=max_gap<=180:
            raise ValueError("Invalid electrical summary interval.")
        # Include boundary neighbors, and retain missing samples as gaps.
        # Other generations are explicit gaps rather than being bridged.
        rows=self.db.execute("""SELECT at,CASE WHEN generation=? THEN watts ELSE NULL END
            FROM electrical_samples WHERE address=? AND at>=? AND at<=? ORDER BY at""",
            (generation,address,max(0,start-max_gap),min(2**53-1,end+max_gap)))
        return summarize_power(rows,start,end,max_gap)

