"""Controller console commands for production-intended receiver maintenance.

Run only from an independently reviewed checkout matching the installed
candidate. No power commands. The operator transfers the ticket and receipt
through trusted consoles; the receipt is not a cryptographic remote attestation.
"""
import argparse
import contextlib
import copy
import fcntl
import json
import os
from pathlib import Path
import pwd
import runpy
import stat
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
WEB=Path("/etc/pveups-web")
UPDATE=Path("/var/lib/pveups-maintenance")
BROKER=Path("/run/pveups-web-broker.lock")
LIB=Path("/usr/local/libexec")


def cmd(args, timeout=60):
    return subprocess.run(args,check=True,text=True,capture_output=True,timeout=timeout,
                          env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"},
                          stdin=subprocess.DEVNULL).stdout.strip()


def safe_lock(path, owner, gid):
    # Publish a correctly owned inode before anyone can acquire it.
    if not os.path.lexists(path):
        fd,name=tempfile.mkstemp(prefix=".pveups-lock-",dir=path.parent)
        try:
            os.fchmod(fd,0o600)
            os.fchown(fd,owner,gid)
            os.fsync(fd)
            try:
                os.link(name,path)
            except FileExistsError:
                pass
        finally:
            os.close(fd)
            os.unlink(name)
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=owner or st.st_nlink!=1 or st.st_mode&0o022:
        raise ValueError("Unsafe existing maintenance lock.")


class Controller:
    def __init__(self):
        self.c=runpy.run_path(str(ROOT/"src/pveups.py"))
        self.c["root"]()
        self.c["vm_only"]()
        self.c["administrator"]()
        self.r=runpy.run_path(str(ROOT/"tools/check-controller-maintenance.py"))
        self.t=runpy.run_path(str(ROOT/"tools/receiver-maintenance-ticket.py"))
        self.pre=runpy.run_path(str(ROOT/"tools/preflight-receiver-v2.py"))
        self.cfg,self.state=self.c["CFG"],self.c["STATE"]
        self.plan=self.cfg/".receiver-maintenance-plan.json"
        self.owner=pwd.getpwnam(self.c["MON"]).pw_uid
        self.gid=self.c["group"]()
        # Never activate a fence against an old installed runtime that ignores it.
        for name in ("pveups.py","pveups-web.py"):
            if self.pre["regular_bytes"](LIB/name,0)!=(ROOT/"src"/name).read_bytes():
                raise ValueError("Installed runtime differs from reviewed checkout. Install candidate in test environment first.")
        self.r["safe_directory"](self.cfg,0)
        self.r["safe_directory"](self.state,self.owner,private=True)
        self.r["safe_directory"](WEB,0)
        self.r["safe_directory"](LIB,0)
        self.r["safe_directory"](Path("/run"),0)
        # Debian commonly uses a root-owned sticky /run/lock directory (1777).
        # Sticky semantics protect the root-owned lock inode from other users;
        # safe_lock and the subsequent open still refuse links and wrong owners.
        legacy=Path("/run/lock").lstat()
        if (not stat.S_ISDIR(legacy.st_mode) or legacy.st_uid!=0
                or (legacy.st_mode&0o022 and not legacy.st_mode&stat.S_ISVTX)):
            raise ValueError("Unsafe legacy lock directory.")

    @contextlib.contextmanager
    def locked(self):
        # Same order as the signed updater, followed by the shutdown lease.
        with contextlib.ExitStack() as stack:
            fd=os.open(LIB,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            stack.callback(os.close,fd)
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            for path in (Path("/run/pveups-install.lock"),Path("/run/lock/pveups-web-broker.lock")):
                safe_lock(path,0,0)
                fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                stack.callback(os.close,fd)
                st=os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o022:
                    raise ValueError("Unsafe maintenance lock.")
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            shutdown=self.state/"shutdown-controller-host.lock"
            safe_lock(BROKER,0,0)
            safe_lock(shutdown,self.owner,self.gid)
            lease=self.c["MaintenanceLease"](self.cfg,BROKER,shutdown,shutdown_owner=self.owner)
            with lease.exclusive():
                yield lease

    def config(self):
        return self.r["safe_json"](self.cfg/"config.json",0)

    def node(self,data,target):
        matches=[n for n in data["nodes"] if n["ip"]==target]
        if len(matches)!=1 or not matches[0].get("hostkey"):
            raise ValueError("Expected one pinned enrolled node.")
        return matches[0]

    def source(self,target):
        route=json.loads(cmd(["/usr/sbin/ip","-j","-4","route","get",target]))
        if len(route)!=1:
            raise ValueError("Ambiguous controller source route.")
        return self.c["ip"](route[0].get("prefsrc") or route[0].get("src") or "")

    def pins(self,data,node):
        target=node["ip"]
        expected="".join(n["ip"]+" "+n["hostkey"]+"\n" for n in data["nodes"] if n.get("hostkey"))
        if self.pre["regular_bytes"](self.cfg/"known_hosts",0)!=expected.encode():
            raise ValueError("Known-host pins differ from configured enrollment.")
        key=self.c["keypath"](target)
        st=key.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_gid!=self.gid
                or (st.st_uid,stat.S_IMODE(st.st_mode)) not in ((0,0o440),(self.owner,0o400))):
            raise ValueError("Unsafe enrolled private key.")
        public=cmd(["/usr/sbin/runuser","-u",self.c["MON"],"--","/usr/bin/ssh-keygen","-y","-f",str(key)])
        return self.pre["fingerprint"](node["hostkey"]),self.pre["fingerprint"](public)

    def verify(self,target,version):
        if cmd(["/usr/bin/timedatectl","show","-p","NTPSynchronized","--value"])!="yes":
            raise ValueError("Controller clock is not synchronized.")
        result=cmd(["/usr/sbin/runuser","-u",self.c["MON"],"--","/usr/bin/python3","-I",
                    str(self.c["APP"]),"receiver-maintenance-verify-internal",target,str(version)])
        if result!="live":
            raise ValueError("Pinned receiver did not pass read-only protocol verification.")

    def review(self,data,ticket,identity,record=None):
        node=self.node(data,ticket["target"])
        if node.get("enrollment_id")!=ticket["enrollment"] or self.source(node["ip"])!=ticket["source"]:
            raise ValueError("Enrollment or route changed.")
        if self.pins(data,node)!=(ticket["host_pin"],ticket["key_pin"]):
            raise ValueError("Pinned identity changed.")
        self.r["inspect_snapshot"](self.cfg,self.state,WEB,UPDATE,data["revision"],
            ticket["enrollment"],identity,self.c,monitor_owner=self.owner,expected_fence=record)
        if self.config()!=data:
            raise ValueError("Configuration changed during review.")
        return True

    def begin(self,target):
        with self.locked() as lease:
            data=self.config()
            node=self.node(data,self.c["ip"](target))
            if self.c["receiver_protocol"](node)!=1:
                raise ValueError("Only an existing v1 receiver is eligible.")
            host_pin,key_pin=self.pins(data,node)
            ticket=self.t["validate_ticket"](dict(schema=1,target=node["ip"],source=self.source(node["ip"]),
                host_pin=host_pin,key_pin=key_pin,revision=data["revision"],enrollment=node["enrollment_id"],
                config_sha256=self.t["digest"](data),protocol_explicit="receiver_protocol" in node,
                artifacts=self.t["artifacts"]()))
            identity=self.t["digest"](ticket)
            self.review(data,ticket,identity)
            self.verify(node["ip"],1)
            prior=self.r["safe_json"](self.plan,0,optional=True)
            if prior is not None and prior!=ticket:
                # Retain the previous root-only plan; never overwrite unresolved state.
                archive=self.cfg/(".receiver-maintenance-"+self.t["digest"](prior)+".json")
                if os.path.lexists(archive):
                    if self.r["safe_json"](archive,0)!=prior:
                        raise ValueError("Previous maintenance plan archive differs.")
                else:
                    self.c["put"](archive,json.dumps(prior,sort_keys=True)+"\n",0o600)
            self.c["put"](self.plan,json.dumps(ticket,sort_keys=True)+"\n",0o600)
            lease.begin(ticket["revision"],ticket["enrollment"],identity,
                        lambda _: self.review(data,ticket,identity))
            return dict(identity=identity,ticket=ticket)

    def active_ticket(self,lease):
        record=lease.read()
        ticket=self.t["validate_ticket"](self.r["safe_json"](self.plan,0))
        identity=self.t["digest"](ticket)
        if record!=self.c["maintenance_record"](ticket["revision"],ticket["enrollment"],identity):
            raise ValueError("Maintenance fence and ticket differ.")
        return ticket,identity,record

    def status(self):
        with self.locked() as lease:
            if not self.c["maintenance_blocked"](self.cfg):
                return dict(active=False)
            ticket,identity,_=self.active_ticket(lease)
            return dict(active=True,identity=identity,ticket=ticket)

    def finish(self,receipt):
        with self.locked() as lease:
            ticket,identity,record=self.active_ticket(lease)
            if set(receipt)!={"identity","protocol","phase","host_pin","ledger_unresolved"}:
                raise ValueError("Invalid host console receipt.")
            version=receipt["protocol"]
            if (receipt["identity"]!=identity or receipt["host_pin"]!=ticket["host_pin"]
                    or type(version) is not int or version not in (1,2)
                    or receipt["phase"] not in ({2:("complete",),1:("rolled_back","untouched")}[version])
                    or type(receipt["ledger_unresolved"]) is not int or receipt["ledger_unresolved"]!=0):
                raise ValueError("Host receipt does not establish a matching resolved terminal state.")
            current=self.config()
            original=copy.deepcopy(current)
            original["revision"]=ticket["revision"]
            n=self.node(original,ticket["target"])
            if ticket["protocol_explicit"]:
                n["receiver_protocol"]=1
            else:
                n.pop("receiver_protocol",None)
            if self.t["digest"](original)!=ticket["config_sha256"]:
                raise ValueError("Reviewed controller configuration changed.")
            updated=copy.deepcopy(original)
            updated["revision"]=self.t["digest"](dict(identity=identity,protocol=version))[:32]
            self.node(updated,ticket["target"])["receiver_protocol"]=version
            if current not in (original,updated):
                raise ValueError("Unexpected controller state.")
            self.review(current,ticket,identity,record)
            self.verify(ticket["target"],version)
            if current!=updated:
                self.c["put"](self.cfg/"config.json",json.dumps(updated,indent=2)+"\n",0o640,self.gid)
            def release_guard(_):
                if self.config()!=updated:
                    return False
                self.review(updated,ticket,identity,record)
                self.verify(ticket["target"],version)
                return True
            lease.release(ticket["revision"],ticket["enrollment"],identity,release_guard)
            return dict(protocol=version,revision=updated["revision"],protection=False,active=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    begin=sub.add_parser("begin")
    begin.add_argument("target")
    begin.add_argument("--confirm",action="store_true",required=True)
    sub.add_parser("status")
    finish=sub.add_parser("finish")
    finish.add_argument("--confirm-host-console",action="store_true",required=True,
                        help="Confirm the receipt was independently obtained at the intended host console and remote jobs are resolved.")
    args=parser.parse_args()
    try:
        c=Controller()
        result=c.begin(args.target) if args.action=="begin" else c.status() if args.action=="status" else c.finish(c.t["read_input"](sys.stdin))
        print(json.dumps(result,sort_keys=True))
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        parser.exit(1,"Maintenance refused; inspect controller and host consoles. "+(str(exc) if type(exc) is ValueError else type(exc).__name__)+"\n")


if __name__=="__main__":
    main()
