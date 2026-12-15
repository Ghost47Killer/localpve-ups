"""Console-to-console migration ticket. No remote administrative access.

The ticket is a digest-bound handoff, NOT a signed remote attestation.
Administrators must transfer it and the receipt over trusted consoles and
verify the controller fence is active before each host action.
"""
import hashlib
import ipaddress
import json
import re
import runpy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(data):
    return hashlib.sha256(canonical(data)).hexdigest()


def artifacts():
    g = runpy.run_path(str(ROOT / "tools/build-receiver-v2.py"))["artifacts"]()
    c = runpy.run_path(str(ROOT / "src/pveups.py"))
    return dict(v1_shell=hashlib.sha256(c["RECEIVER"].encode()).hexdigest(),
                v1_rule=hashlib.sha256(c["SUDO_RULE"].encode()).hexdigest(),
                **{k: hashlib.sha256(v.encode()).hexdigest() for k,v in g.items()})


def validate_ticket(t):
    if not isinstance(t, dict) or set(t) != {"schema","source","target","host_pin","key_pin",
            "revision","enrollment","config_sha256","protocol_explicit","artifacts"}:
        raise ValueError("Invalid migration ticket.")
    if type(t["schema"]) is not int or t["schema"] != 1 or type(t["protocol_explicit"]) is not bool:
        raise ValueError("Invalid migration ticket schema.")
    for k in ("source","target"):
        if not isinstance(t[k],str) or str(ipaddress.IPv4Address(t[k])) != t[k]:
            raise ValueError("Invalid migration address.")
    if t["source"] == t["target"]:
        raise ValueError("Controller and host addresses must differ.")
    for k in ("host_pin","key_pin"):
        if not isinstance(t[k],str) or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}",t[k]):
            raise ValueError("Invalid pinned Ed25519 identity.")
    for k,length in (("revision",32),("enrollment",32),("config_sha256",64)):
        if not isinstance(t[k],str) or not re.fullmatch("[0-9a-f]{"+str(length)+"}",t[k]):
            raise ValueError("Invalid reviewed migration identity.")
    if t["artifacts"] != artifacts():
        raise ValueError("Checkout receiver artifacts differ from reviewed ticket.")
    return t


def read_input(stream):
    raw=stream.read(65537)
    if len(raw)>65536:
        raise ValueError("Oversized console handoff.")
    def unique(pairs):
        out={}
        for k,v in pairs:
            if k in out:
                raise ValueError("Duplicate handoff field.")
            out[k]=v
        return out
    data=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(data,dict):
        raise ValueError("Expected console handoff object.")
    return data
