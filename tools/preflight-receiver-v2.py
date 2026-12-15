"""Read-only migration preflight for a reviewed v1 Proxmox enrollment.

No writes to host configuration, no package installs, no SSH reload, no
shutdown, no automatic migration. Run only from a reviewed checkout.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import runpy
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MAX_FILE = 1024*1024


def owned(path, owner, directory=False):
    st=path.lstat()
    if ((not stat.S_ISDIR(st.st_mode) if directory else not stat.S_ISREG(st.st_mode))
            or st.st_uid!=owner or st.st_mode&0o022 or (not directory and st.st_nlink!=1)):
        raise ValueError("Unexpected managed path type, ownership or permissions: "+str(path))
    return st


def regular_bytes(path, owner):
    owned(path,owner)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
        st=os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=owner or st.st_nlink!=1 or st.st_mode&0o022:
            raise ValueError("Unsafe managed file.")
        data=stream.read(MAX_FILE+1)
    if len(data)>MAX_FILE:
        raise ValueError("Oversized managed file.")
    return data


def fingerprint(public_key):
    parts=public_key.split()
    if len(parts)<2 or parts[0]!="ssh-ed25519":
        raise ValueError("Expected Ed25519 host key.")
    raw=base64.b64decode(parts[1],validate=True)
    prefix=b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
    if not raw.startswith(prefix) or len(raw)!=len(prefix)+32:
        raise ValueError("Malformed Ed25519 host key.")
    return "SHA256:"+base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def check_layout(paths, source, receiver, rule, owner=0):
    home,keys,authorized,shell,sudo,marker=(paths[k] for k in ("home","keys","authorized","shell","sudo","marker"))
    for directory in (home,keys,shell.parent,sudo.parent):
        owned(directory,owner,True)
    if set(home.iterdir())!={keys,marker} or set(keys.iterdir())!={authorized}:
        raise ValueError("Unexpected enrollment directory contents.")
    if regular_bytes(marker,owner)!=(source+"\n").encode():
        raise ValueError("Controller source differs from enrollment.")
    text=regular_bytes(authorized,owner).decode()
    pattern=rf'from="{re.escape(source)}",restrict,command="pveups-receiver" ssh-ed25519 [A-Za-z0-9+/]+={{0,2}}(?: [^\r\n]*)?\n'
    if not re.fullmatch(pattern,text):
        raise ValueError("Unexpected authorized key policy.")
    if regular_bytes(shell,owner)!=receiver.encode() or regular_bytes(sudo,owner)!=rule.encode():
        raise ValueError("Only the exact reviewed v1 enrollment is eligible; no automatic overwrite.")
    for path in paths["absent"]:
        if path.exists() or path.is_symlink():
            raise ValueError("Existing legacy/v2 migration artifact: "+str(path))
    return {"receiver_sha256":hashlib.sha256(receiver.encode()).hexdigest(),
            "sudo_sha256":hashlib.sha256(rule.encode()).hexdigest()}


def capture(*args):
    return subprocess.run(args,text=True,capture_output=True,check=True,timeout=15,
                          env=dict(os.environ,LC_ALL="C")).stdout.strip()


def preflight(source,target,expected):
    c=runpy.run_path(str(ROOT/"src/pveups.py"))
    c["root"]()
    c["host_only"]()
    source,target=c["ip"](source),c["ip"](target)
    if source==target:
        raise ValueError("Controller and host addresses must differ.")
    addresses={line.split()[3].split("/")[0] for line in capture("ip","-4","-o","addr","show").splitlines() if len(line.split())>=4}
    if target not in addresses:
        raise ValueError("Target address is not assigned to this host.")
    identity=fingerprint(regular_bytes(Path("/etc/ssh/ssh_host_ed25519_key.pub"),0).decode())
    if identity!=expected:
        raise ValueError("Host identity differs from controller's pinned fingerprint.")
    home=c["HB"]
    paths=dict(home=home,keys=c["KEYDIR"],authorized=c["AUTHKEY"],shell=c["SHELL"],sudo=c["RULE"],marker=home/".managed",
               absent=(c["MATCH"],c["ARM"],Path("/usr/local/libexec/pveups-receiver-v2-root"),
                       Path("/var/lib/pveups-host-v2"),Path("/etc/sudoers.d/pveups-v2")))
    result=check_layout(paths,source,c["RECEIVER"],c["SUDO_RULE"])
    # Reuse the exact installed v1 effective SSH and sudo checks, with no
    # destructive commands. This may emit the existing sudo listing.
    os.environ["LC_ALL"]="C"
    c["host_verify"](source)
    if capture("timedatectl","show","-p","NTPSynchronized","--value")!="yes":
        raise ValueError("Host clock synchronization not confirmed.")
    user=pwd.getpwnam(c["HOST"])
    process=subprocess.run(["pgrep","-u",str(user.pw_uid)],capture_output=True,timeout=5)
    if process.returncode!=1:
        raise ValueError("Receiver account has active processes or process check failed.")
    generator=runpy.run_path(str(ROOT/"tools/build-receiver-v2.py"))
    artifacts=generator["artifacts"]()
    with tempfile.TemporaryDirectory(prefix="pveups-v2-preflight-") as tmp:
        path=Path(tmp)/"candidate"
        path.write_text(artifacts["pveups-v2.sudoers"])
        path.chmod(0o440)
        capture("visudo","-cf",str(path))
        subprocess.run(["/bin/sh","-n"],input=artifacts["pveups-receiver"],text=True,check=True,timeout=5)
    result.update(source=source,target=target,host_fingerprint=identity,
                  candidate_sha256={name:hashlib.sha256(data.encode()).hexdigest() for name,data in artifacts.items()},
                  status="preflight_pass",clock_synchronized=True)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source",required=True)
    parser.add_argument("--target",required=True)
    parser.add_argument("--host-fingerprint",required=True)
    args=parser.parse_args()
    try:
        print(json.dumps(preflight(args.source,args.target,args.host_fingerprint),indent=2,sort_keys=True))
        print("Read-only preflight passed. Controller must also be disarmed, idle and independently clock-verified; this does not authorize migration.")
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        parser.exit(1,"Migration preflight refused: "+str(exc)+"\n")


if __name__=="__main__":
    main()
