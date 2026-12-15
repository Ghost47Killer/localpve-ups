"""Console-only dual-signed Ed25519 trust rotation; no key generation or release install."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess

ROOT=Path(__file__).resolve().parents[1]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def public_der(raw):
    result=subprocess.run(["/usr/bin/openssl","pkey","-pubin","-outform","DER"],
                          input=raw,capture_output=True,timeout=10)
    prefix=bytes.fromhex("302a300506032b6570032100")
    if result.returncode or len(result.stdout)!=44 or not result.stdout.startswith(prefix):
        raise ValueError("Expected Ed25519 public key.")
    return result.stdout


def rotation_plan(p,v,raw,old,new,old_sig,new_sig):
    if public_der(old)==public_der(new):
        raise ValueError("New key must be distinct.")
    v["verify_signature"](old,raw,old_sig)
    v["verify_signature"](new,raw,new_sig)
    data=json.loads(raw,object_pairs_hook=v["unique_object"])
    fields={"schema","kind","channel","version","commit","previous_sequence","sequence","old_key_sha256","new_key_sha256"}
    if (not isinstance(data,dict) or set(data)!=fields or type(data["schema"]) is not int
            or data["schema"]!=1 or data["kind"]!="pveups-ed25519-rotation"
            or data["old_key_sha256"]!=digest(old) or data["new_key_sha256"]!=digest(new)):
        raise ValueError("Invalid rotation manifest.")
    previous=p["trust_state"](data["channel"],data["version"],data["commit"],data["previous_sequence"])
    following=p["trust_state"](data["channel"],data["version"],data["commit"],data["sequence"])
    if following["sequence"]<=previous["sequence"]:
        raise ValueError("Rotation sequence must increase.")
    return dict(schema=1,kind="dual-signed-key-rotation",previous=previous,following=following,
                old_key_sha256=digest(old),new_key_sha256=digest(new),manifest_sha256=digest(raw),
                old_signature_sha256=digest(old_sig),new_signature_sha256=digest(new_sig))


def encode(data):
    return (json.dumps(data,sort_keys=True)+"\n").encode()


def apply(p,core,plan,old,new,resume=False):
    cfg=p["CFG"]
    marker=cfg/".signed-provision.json"
    anchor=cfg/"update-signing-public.pem"
    identity=cfg/".signed-release.json"
    read=p["read_regular"]
    exact=p["exact_provision_file"]
    version=read(cfg/".managed",root=True).decode().strip()
    commit=read(cfg/".revision",root=True).decode().strip()
    if (version,commit)!=(plan["previous"]["version"],plan["previous"]["commit"]):
        raise ValueError("Installed identity changed.")
    state_raw=read(identity,root=True,limit=65536)
    current=json.loads(state_raw)
    key=read(anchor,root=True,limit=8192)
    exact(identity,state_raw,0o600)
    exact(anchor,key,0o600)
    if digest(old)!=plan["old_key_sha256"] or digest(new)!=plan["new_key_sha256"]:
        raise ValueError("Rotation key bytes differ.")
    encoded=encode(plan)
    if os.path.lexists(marker):
        if not resume:
            raise ValueError("Explicit resume of identical rotation required.")
        exact(marker,encoded,0o600)
        if not ((current==plan["previous"] and key in (old,new))
                or (current==plan["following"] and key==new)):
            raise ValueError("Unexpected interrupted rotation state.")
    else:
        if resume or current!=plan["previous"] or key!=old:
            raise ValueError("Rotation does not match current trust anchor and sequence.")
        core.put(marker,encoded.decode(),0o600)
        exact(marker,encoded,0o600)
    # The existing incomplete-provision fence blocks both updater paths.
    # Repeating this exact transaction after either atomic write is safe.
    if key!=new:
        core.put(anchor,new.decode("ascii"),0o600)
    exact(anchor,new,0o600)
    if current!=plan["following"]:
        core.put(identity,encode(plan["following"]).decode(),0o600)
    exact(identity,encode(plan["following"]),0o600)
    exact(marker,encoded,0o600)
    marker.unlink()
    fd=os.open(cfg,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def review_environment(p):
    core=p["installed_core"]()
    web,unit=p["worker_review"]()
    p["worker_unit_state"](web,unit)
    state=p["MSTATE"]
    p["private_directory"](state)
    if os.path.lexists(state/"request.json"):
        raise ValueError("Update authorization unresolved.")
    if os.path.lexists(state/"operation.json"):
        op=json.loads(p["read_regular"](state/"operation.json",root=True,limit=65536))
        if op.get("state") not in ("completed","rolled_back","aborted"):
            raise ValueError("Update operation unresolved.")
    files={p["LIB"]/"pveups-verify-release.py":(ROOT/"updates/verify-release.py").read_bytes(),
           p["LIB"]/"pveups-browser-update.py":(ROOT/"updates/browser-update.py").read_bytes(),
           p["UNITS"]/"pveups-browser-update.service":runpy.run_path(str(ROOT/"updates/browser-update-unit.py"))["SERVICE_UNIT"].encode()}
    for path,raw in files.items():
        p["exact_provision_file"](path,raw,0o644)
    unit=p["UNITS"]/"pveups-browser-update.service"
    effective=p["run"]("systemctl","show","--property=FragmentPath","--property=DropInPaths",
                       "--property=NeedDaemonReload","--property=ActiveState","--property=Job",
                       unit.name).stdout.splitlines()
    if set(effective) not in ({"FragmentPath="+str(unit),"DropInPaths=","NeedDaemonReload=no","ActiveState=inactive","Job="},
                              {"FragmentPath="+str(unit),"DropInPaths=","NeedDaemonReload=no","ActiveState=inactive","Job=0"}):
        raise ValueError("Update service is not idle and exact.")
    return core


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("manifest","old-public-key","new-public-key","old-signature","new-signature"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--confirm-reviewed-rotation",action="store_true",required=True)
    parser.add_argument("--resume",action="store_true")
    args=parser.parse_args()
    p=runpy.run_path(str(ROOT/"tools/provision-optional.py"))
    v=runpy.run_path(str(ROOT/"updates/verify-release.py"))
    try:
        if os.getuid()!=0:
            raise ValueError("Trusted sudo administrator required.")
        read=p["read_regular"]
        raw=read(args.manifest,limit=16384)
        old=read(args.old_public_key,limit=8192)
        new=read(args.new_public_key,limit=8192)
        plan=rotation_plan(p,v,raw,old,new,read(args.old_signature,limit=64),read(args.new_signature,limit=64))
        with p["locks"]():
            core=review_environment(p)
            apply(p,core,plan,old,new,resume=args.resume)
        print(json.dumps(dict(rotated=True,sequence=plan["following"]["sequence"],
                              commit=plan["following"]["commit"],new_key_sha256=digest(new))))
    except Exception:
        parser.exit(1,"Signing-key rotation refused or interrupted. Preserve the trust fence and both public keys/signatures; inspect trusted console.\n")


if __name__=="__main__":
    main()
