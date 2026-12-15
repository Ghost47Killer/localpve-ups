"""Explicit v2 receiver client; no fallback to the old power commands."""
import math
import re
import secrets
import time

V2_CLOCK_SKEW = 5
V2_TTL = 15


def receiver_protocol(node):
    value=node.get("receiver_protocol",1)
    if type(value) is not int or value not in (1,2):
        raise ValueError("Invalid receiver protocol.")
    return value


def v2_capability(node, transport, clock=time.time):
    start=clock()
    result=transport(node,"capabilities-v2")
    end=clock()
    if not isinstance(result,tuple) or len(result)!=2 or result[0]!=0 or not isinstance(result[1],str):
        return False
    match=re.fullmatch(r"PVEUPS_CAP_GRACEFUL_V2 ([0-9]{1,12})",result[1])
    return bool(match and 0<=end-start<=10 and start-V2_CLOCK_SKEW<=int(match[1])<=end+V2_CLOCK_SKEW)


def power_wire(node,command,deadline=None,*,clock=time.time,monotonic=time.monotonic,token=secrets.token_hex):
    if receiver_protocol(node)==1 or command not in ("pveups-poweroff-v1","guest-stop-v1"):
        return command
    ttl=V2_TTL
    if deadline is not None:
        # Allow for clock uncertainty before a remote execution cutoff.
        ttl=min(ttl,math.floor(deadline-monotonic()-V2_CLOCK_SKEW))
    if ttl<1:
        return None
    issued=int(clock())
    if not 0<=issued<10**12-30:
        return None
    ident=token(16)
    if not re.fullmatch(r"[0-9a-f]{32}",ident):
        raise ValueError("Invalid request identity.")
    verb="poweroff" if command=="pveups-poweroff-v1" else "guest-stop"
    return f"pveups-v2 {verb} {ident} {issued} {issued+ttl}"


def accepted_power(node,result,guest=False):
    if receiver_protocol(node)==2:
        return result==(0,"PVEUPS_V2_ACCEPTED")
    return result==(0,"PVEUPS_GUEST_STOP_ACCEPTED_V1" if guest else "PVEUPS_ACCEPTED_V1")
