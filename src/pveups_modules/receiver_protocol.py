"""Candidate v2 receiver protocol. Fixed commands; no shell interpretation.

This module is deliberately not installed on existing Proxmox receivers.
The eventual root-owned helper must be reachable only through the restricted
SSH enrollment and a fixed sudo command, with no caller-controlled arguments.
"""
import fcntl
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

MAX_TTL = 30
MAX_SKEW = 5
MAX_RECORDS = 2048
MAX_STATE = 4 * 1024 * 1024
MAX_RETIRED = 65536
VERBS = {
    "poweroff": ("/usr/bin/systemctl", "poweroff"),
    "guest-stop": ("/usr/bin/systemd-run", "--unit=pveups-guest-stop.service",
                   "--collect", "--no-block", "/usr/bin/pvenode", "stopall",
                   "--force-stop", "0", "--timeout", "120"),
}


class Refused(ValueError):
    pass


def encode_request(verb, ident, now, ttl=MAX_TTL):
    if type(ttl) is not int or not 1 <= ttl <= MAX_TTL:
        raise Refused("Invalid request lifetime.")
    issued = int(now)
    request = f"pveups-v2 {verb} {ident} {issued} {issued+ttl}"
    parse_request(request, issued)
    return request


def parse_request(raw, now):
    if type(now) not in (int, float) or not math.isfinite(now) or now < 0:
        raise Refused("Invalid receiver clock.")
    if not isinstance(raw,str) or len(raw)>160:
        raise Refused("Invalid request.")
    match = re.fullmatch(r"pveups-v2 (poweroff|guest-stop) ([0-9a-f]{32}) ([0-9]{1,12}) ([0-9]{1,12})",raw)
    if not match:
        raise Refused("Invalid request.")
    verb, ident, issued, expires = match.groups()
    issued, expires = int(issued), int(expires)
    if not 1 <= expires-issued <= MAX_TTL or issued > now+MAX_SKEW or now >= expires:
        raise Refused("Request expired or clock mismatch.")
    return dict(verb=verb,id=ident,issued=issued,expires=expires)


def private_state(path, owner):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o077:
        raise Refused("Unsafe receiver state directory.")


def read_ledger_state(path, owner, *, allow_missing=False):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_nlink != 1 or st.st_mode & 0o077:
                raise Refused("Unsafe receiver ledger.")
            raw = stream.read(MAX_STATE+1)
    except FileNotFoundError:
        # Never infer that a previously enrolled receiver has no request
        # history just because its durable ledger disappeared.
        if allow_missing:
            return {}, set()
        raise Refused("Receiver ledger missing; console recovery required.") from None
    if len(raw)>MAX_STATE:
        raise Refused("Receiver ledger exceeds limit.")
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:
                raise Refused("Duplicate ledger key.")
            result[key]=value
        return result
    data=json.loads(raw,object_pairs_hook=unique)
    retired=set()
    if isinstance(data,dict) and "schema" in data:
        if set(data)!={"schema","records","retired"} or type(data["schema"]) is not int or data["schema"]!=2:
            raise Refused("Invalid receiver ledger schema.")
        ids=data["retired"]
        if (not isinstance(ids,list) or len(ids)>MAX_RETIRED
                or any(not isinstance(i,str) or not re.fullmatch(r"[0-9a-f]{32}",i) for i in ids)
                or len(set(ids))!=len(ids) or ids!=sorted(ids)):
            raise Refused("Invalid retired request identities.")
        retired=set(ids)
        data=data["records"]
    if not isinstance(data,dict) or len(data)>MAX_RECORDS or retired.intersection(data):
        raise Refused("Invalid receiver ledger.")
    for ident,record in data.items():
        if (not re.fullmatch(r"[0-9a-f]{32}",ident) or not isinstance(record,dict)
                or set(record)!={"verb","issued","expires","state"}
                or record["verb"] not in VERBS or record["state"] not in ("intent","accepted","uncertain")
                or type(record["issued"]) is not int or type(record["expires"]) is not int
                or not 0<=record["issued"]<record["expires"]<10**12
                or not 1<=record["expires"]-record["issued"]<=MAX_TTL):
            raise Refused("Invalid receiver record.")
    return data,retired


def read_ledger(path, owner):
    """Compatibility view for existing local diagnostics."""
    return read_ledger_state(path,owner)[0]


def ledger_summary(records, retired=()):
    """Read-only capacity diagnostics. No expiry-based deletion or replay."""
    counts = {state: 0 for state in ("accepted", "intent", "uncertain")}
    for record in records.values():
        counts[record["state"]] += 1
    return dict(records=len(records), capacity=MAX_RECORDS,
                remaining=max(0, MAX_RECORDS-len(records)),
                warning=len(records)*100 >= MAX_RECORDS*80,
                full=len(records)>=MAX_RECORDS, unresolved=counts["intent"]+counts["uncertain"],
                states=counts, retired=len(retired), retired_capacity=MAX_RETIRED,
                retired_remaining=MAX_RETIRED-len(retired), retired_warning=len(retired)*100>=MAX_RETIRED*80)


def save_ledger(directory, data, retired=()):
    retired=set(retired)
    if len(retired)>MAX_RETIRED or retired.intersection(data) or any(
            not isinstance(i,str) or not re.fullmatch(r"[0-9a-f]{32}",i) for i in retired):
        raise Refused("Invalid retired request identities.")
    # Keep the legacy format until first explicit compaction. Thereafter a
    # single atomic replacement binds active records and immutable identities.
    document=dict(schema=2,records=data,retired=sorted(retired)) if retired else data
    raw=json.dumps(document,sort_keys=True,separators=(",",":")).encode()
    if len(data)>MAX_RECORDS or len(raw)>MAX_STATE:
        raise Refused("Receiver ledger exceeds limit.")
    fd,name=tempfile.mkstemp(prefix=".requests-",dir=directory)
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name,directory/"requests.json")
        dfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def execute_request(raw, directory, *, clock=time.time, monotonic=time.monotonic,
                    runner=subprocess.run, owner=0):
    """Persist intent before executing. Repeated IDs never re-execute.

    A timeout or crash after intent is ambiguous even if the host is reachable.
    Full ledger fails closed: no automatic eviction of request IDs.
    """
    if os.getuid()!=owner:
        raise Refused("Unexpected receiver identity.")
    started=monotonic()
    arrival=clock()
    request=parse_request(raw,arrival)
    if type(started) not in (int,float) or not math.isfinite(started):
        raise Refused("Invalid receiver monotonic clock.")
    # A backward wall-clock adjustment must not renew the lifetime observed
    # at entry. Keep the wire expiry check as well as this local upper bound.
    cutoff=started+request["expires"]-arrival

    def check_expiry():
        parse_request(raw,clock())
        current=monotonic()
        if (type(current) not in (int,float) or not math.isfinite(current)
                or not started<=current<cutoff):
            raise Refused("Request execution window expired.")

    directory=Path(directory)
    private_state(directory,owner)
    fd=os.open(directory/"requests.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    with os.fdopen(fd,"a+b") as lock:
        st=os.fstat(lock.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=owner or st.st_nlink!=1 or st.st_mode&0o077:
            raise Refused("Unsafe receiver lock.")
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return "PVEUPS_V2_BUSY"
        records,retired=read_ledger_state(directory/"requests.json",owner)
        ident=request["id"]
        if ident in retired:
            # Retired identities can never execute, even with changed metadata
            # or a rolled-back clock. Full outcome remains in the offline archive.
            return "PVEUPS_V2_UNCERTAIN"
        old=records.get(ident)
        metadata={k:request[k] for k in ("verb","issued","expires")}
        if old:
            if any(old[k]!=v for k,v in metadata.items()):
                raise Refused("Request identity collision.")
            return "PVEUPS_V2_ACCEPTED" if old["state"]=="accepted" else "PVEUPS_V2_UNCERTAIN"
        if len(records)>=MAX_RECORDS:
            raise Refused("Receiver ledger full; console review required.")
        check_expiry()
        records[ident]=dict(metadata,state="intent")
        save_ledger(directory,records,retired)
        # Recheck after filesystem sync, just before the fixed executable.
        # The check cannot revoke a command already accepted by the OS.
        try:
            check_expiry()
        except Refused:
            records[ident]["state"]="uncertain"
            save_ledger(directory,records,retired)
            return "PVEUPS_V2_UNCERTAIN"
        try:
            result=runner(VERBS[request["verb"]],stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                          timeout=8,check=False,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
            state="accepted" if result.returncode==0 else "uncertain"
        except (OSError,subprocess.SubprocessError):
            state="uncertain"
        records[ident]["state"]=state
        save_ledger(directory,records,retired)
        return "PVEUPS_V2_ACCEPTED" if state=="accepted" else "PVEUPS_V2_UNCERTAIN"
