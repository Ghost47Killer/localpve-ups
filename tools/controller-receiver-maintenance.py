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




def fresh_plan_validate(c, plan):
    import re
    if (not isinstance(plan, dict) or set(plan) != {"schema","target","source","host_pin",
            "retired_key_pin","revision","enrollment","config_sha256","artifacts"}
            or type(plan["schema"]) is not int or plan["schema"] != 1):
        raise ValueError("Invalid fresh enrollment plan.")
    for field in ("target","source"):
        if c.c["ip"](plan[field]) != plan[field]:
            raise ValueError("Invalid fresh enrollment address.")
    if plan["target"] == plan["source"]:
        raise ValueError("Controller cannot enroll itself.")
    for field in ("host_pin","retired_key_pin"):
        if not isinstance(plan[field],str) or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}",plan[field]):
            raise ValueError("Expected independently verified Ed25519 fingerprints.")
    for field,length in (("revision",32),("enrollment",32),("config_sha256",64)):
        if not isinstance(plan[field],str) or not re.fullmatch("[0-9a-f]{"+str(length)+"}",plan[field]):
            raise ValueError("Invalid fresh enrollment identity.")
    if plan["artifacts"] != c.t["artifacts"]():
        raise ValueError("Reviewed receiver artifacts differ.")
    return plan


def fresh_review(c, data, plan, identity, fence=None):
    if c.t["digest"](data)!=plan["config_sha256"] or c.source(plan["target"])!=plan["source"]:
        raise ValueError("Reviewed configuration or source route changed.")
    c.r["inspect_snapshot"](c.cfg,c.state,WEB,UPDATE,plan["revision"],plan["enrollment"],
        identity,c.c,monitor_owner=c.owner,expected_fence=fence,absent_target=plan["target"])
    c.r["safe_directory"](c.cfg/"keys",0)
    key=c.c["keypath"](plan["target"])
    if key.parent!=c.cfg/"keys":
        raise ValueError("Unexpected live key path.")
    for path in (key,key.with_name(key.name+".pub")):
        c.r["require_absent"](path)
    expected="".join(n["ip"]+" "+n["hostkey"]+"\n" for n in data["nodes"] if n.get("hostkey"))
    if c.pre["regular_bytes"](c.cfg/"known_hosts",0)!=expected.encode():
        raise ValueError("Known-host pins differ from remaining inventory.")
    if c.config()!=data:
        raise ValueError("Configuration changed during review.")
    return True


def stage_fresh_key(c, plan):
    """Root-private candidate; never writes the live key directory."""
    directory=c.cfg/(".fresh-receiver-"+plan["enrollment"])
    if not os.path.lexists(directory):
        directory.mkdir(mode=0o700)
        c.c["maintenance_sync"](c.cfg)
    c.r["safe_directory"](directory,0,private=True)
    key,pub=directory/"identity",directory/"identity.pub"
    entries=set(directory.iterdir())
    if not entries:
        cmd(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-C","pveups-fresh-enrollment","-f",str(key)])
    elif entries!={key,pub}:
        raise ValueError("Interrupted key generation; keep fence and inspect private directory.")
    for path in (key,pub):
        st=path.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1
                or (path==key and stat.S_IMODE(st.st_mode)!=0o600) or st.st_mode&0o022):
            raise ValueError("Unsafe staged controller key.")
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    c.c["maintenance_sync"](directory)
    public=c.c["keyline"](cmd(["/usr/bin/ssh-keygen","-y","-f",str(key)]))
    if c.c["keyline"](c.pre["regular_bytes"](pub,0).decode())!=public:
        raise ValueError("Staged key pair differs.")
    pin=c.pre["fingerprint"](public)
    if pin==plan["retired_key_pin"]:
        raise ValueError("Retired key must never be reused.")
    return dict(source=plan["source"],target=plan["target"],host_pin=plan["host_pin"],
                key_pin=pin,public_key=public,enrollment=plan["enrollment"])


def begin_fresh(c, target, host_pin, retired_key_pin, *, key_stage=stage_fresh_key, reviewer=fresh_review):
    """Offline candidate; not yet exposed through the operational CLI."""
    import secrets
    target=c.c["ip"](target)
    path=c.cfg/".fresh-receiver-plan.json"
    with c.locked() as lease:
        require_fresh_open(c)
        data=c.config()
        plan=c.r["safe_json"](path,0,optional=True)
        if plan is None:
            for name in (".fresh-receiver-publication.json", ".fresh-receiver-verified.json"):
                if os.path.lexists(c.cfg/name):
                    raise ValueError("Unarchived fresh enrollment record.")
            if c.c["maintenance_blocked"](c.cfg):
                raise ValueError("Another maintenance fence is active.")
            plan=fresh_plan_validate(c,dict(schema=1,target=target,source=c.source(target),
                host_pin=host_pin,retired_key_pin=retired_key_pin,revision=data["revision"],
                enrollment=secrets.token_hex(16),config_sha256=c.t["digest"](data),artifacts=c.t["artifacts"]()))
            identity=c.t["digest"](plan)
            reviewer(c,data,plan,identity)
            c.c["put"](path,json.dumps(plan,sort_keys=True)+"\n",0o600)
        else:
            plan=fresh_plan_validate(c,plan)
            if (plan["target"],plan["host_pin"],plan["retired_key_pin"])!=(target,host_pin,retired_key_pin):
                raise ValueError("Existing fresh enrollment plan differs.")
            identity=c.t["digest"](plan)
        expected=c.c["maintenance_record"](plan["revision"],plan["enrollment"],identity)
        if c.c["maintenance_blocked"](c.cfg):
            if lease.read()!=expected:
                raise ValueError("Active fence differs from fresh enrollment.")
            reviewer(c,data,plan,identity,expected)
        else:
            lease.begin(plan["revision"],plan["enrollment"],identity,
                lambda _: reviewer(c,data,plan,identity))
        if lease.read()!=expected:
            raise ValueError("Fresh enrollment fence missing.")
        reviewer(c,data,plan,identity,expected)
        handoff=key_stage(c,plan)
        if (not isinstance(handoff,dict) or set(handoff)!={"source","target","host_pin","key_pin","public_key","enrollment"}
                or any(handoff[k]!=plan[k] for k in ("source","target","host_pin","enrollment"))
                or handoff["key_pin"]==plan["retired_key_pin"]
                or c.pre["fingerprint"](handoff["public_key"])!=handoff["key_pin"]):
            raise ValueError("Fresh controller key handoff differs.")
        reject_historical_key(c,handoff["key_pin"],plan["enrollment"])
        reviewer(c,data,plan,identity,expected)
        return dict(status="fresh_key_staged",identity=identity,revision=plan["revision"],
                    handoff=handoff,protection=False,active=True,activation_authorized=False)




def fresh_context(c, lease, *, terminal=False):
    if not terminal:
        require_fresh_open(c)
    plan=fresh_plan_validate(c,c.r["safe_json"](c.cfg/".fresh-receiver-plan.json",0))
    identity=c.t["digest"](plan)
    fence=c.c["maintenance_record"](plan["revision"],plan["enrollment"],identity)
    if lease.read()!=fence:
        raise ValueError("Fresh enrollment fence differs.")
    return plan,identity,fence


def fresh_publication_plan(c, plan, receipt, hostkey, handoff):
    import re
    if (not isinstance(receipt,dict) or set(receipt)!={"status","enrollment","key_pin","stage_sha256",
            "ledger_sha256","shutdown_access_enabled"}
            or receipt["status"]!="staged_key_absent" or receipt["shutdown_access_enabled"] is not False
            or receipt["enrollment"]!=plan["enrollment"] or receipt["key_pin"]!=handoff["key_pin"]
            or any(not isinstance(receipt[k],str) or not re.fullmatch("[0-9a-f]{64}",receipt[k])
                   for k in ("stage_sha256","ledger_sha256"))):
        raise ValueError("Invalid staged host receipt.")
    hostkey=c.c["keyline"](hostkey)
    if c.pre["fingerprint"](hostkey)!=plan["host_pin"]:
        raise ValueError("Host public key differs from independently reviewed pin.")
    stage=runpy.run_path(str(ROOT/"tools/stage-receiver-v2-reenrollment.py"))
    ticket=dict(schema=1,stage_sha256=receipt["stage_sha256"],
                controller_revision=plan["revision"],enrollment=plan["enrollment"])
    ticket["fence_identity"]=stage["activation_identity"](ticket["stage_sha256"],ticket["controller_revision"],ticket["enrollment"])
    # A newly enrolled remote node starts without automatic protection or
    # cluster membership. Old evidence is not modified or released.
    node=dict(ip=plan["target"],name=plan["target"],local=False,hostkey=hostkey,
              receiver="live",receiver_protocol=2,enrollment_id=plan["enrollment"],
              cluster="",late_guests=False,policy_mode="disabled",ups_ips=[],ups_policy="any",stage=1)
    return dict(schema=1,controller_fence=c.t["digest"](plan),ticket=ticket,
                stage_receipt=receipt,node=node)


def authorize_fresh(c, receipt, hostkey, *, reviewer=fresh_review, key_stage=stage_fresh_key):
    """Bind an actual host stage receipt while the durable fence remains held."""
    with c.locked() as lease:
        plan,identity,fence=fresh_context(c,lease)
        data=c.config()
        reviewer(c,data,plan,identity,fence)
        handoff=key_stage(c,plan)
        publication=fresh_publication_plan(c,plan,receipt,hostkey,handoff)
        updated=fresh_updated_config(c,data,plan,publication)
        c.c["validate"](updated)
        path=c.cfg/".fresh-receiver-publication.json"
        prior=c.r["safe_json"](path,0,optional=True)
        if prior is not None and prior!=publication:
            raise ValueError("Existing publication plan differs.")
        if prior is None:
            c.c["put"](path,json.dumps(publication,sort_keys=True)+"\n",0o600)
        reviewer(c,data,plan,identity,fence)
        return dict(status="host_activation_reviewed",controller_fence=identity,
                    ticket=publication["ticket"],protection=False,active=True)


def fresh_updated_config(c, original, plan, publication):
    if c.t["digest"](original)!=plan["config_sha256"]:
        raise ValueError("Original controller configuration differs.")
    updated=copy.deepcopy(original)
    updated["nodes"].append(copy.deepcopy(publication["node"]))
    updated["revision"]=c.t["digest"](dict(fresh=publication))[:32]
    return updated


def validate_activation_receipt(publication, receipt):
    ticket=publication["ticket"]
    stage=publication["stage_receipt"]
    expected=dict(status="restricted_key_published",enrollment=ticket["enrollment"],
                  fence_identity=ticket["fence_identity"],key_pin=stage["key_pin"],
                  ledger_sha256=stage["ledger_sha256"],controller_must_remain_fenced=True,
                  physical_poweroff_verified=False)
    if receipt!=expected or any(type(receipt[k]) is not bool for k in
                               ("controller_must_remain_fenced","physical_poweroff_verified")):
        raise ValueError("Actual matching host activation receipt required.")


def fresh_inventory_review(c, current, plan, publication, identity, fence):
    node=publication["node"]
    updated=copy.deepcopy(current)
    updated["revision"]=c.t["digest"](dict(fresh=publication))[:32]
    # Reconstruct exact original by removing only the appended reviewed node.
    original=copy.deepcopy(current)
    if current.get("revision")==updated["revision"]:
        if not original["nodes"] or original["nodes"][-1]!=node:
            raise ValueError("Published node inventory differs.")
        original["nodes"].pop()
        original["revision"]=plan["revision"]
    desired=fresh_updated_config(c,original,plan,publication)
    if current not in (original,desired) or c.source(plan["target"])!=plan["source"]:
        raise ValueError("Controller configuration or route changed.")
    c.c["validate"](desired)
    c.r["inspect_snapshot"](c.cfg,c.state,WEB,UPDATE,current["revision"],plan["enrollment"],
        identity,c.c,monitor_owner=c.owner,expected_fence=fence,
        absent_target=plan["target"] if current==original else None)
    if c.config()!=current:
        raise ValueError("Controller configuration changed during review.")
    return original,desired


def publish_fresh_inventory(c, plan, original, desired, handoff):
    """Exact roll-forward only; any interruption retains the maintenance fence."""
    directory=c.cfg/(".fresh-receiver-"+plan["enrollment"])
    c.r["safe_directory"](directory,0,private=True)
    key=c.c["keypath"](plan["target"])
    c.r["safe_directory"](key.parent,0)
    if key.parent!=c.cfg/"keys" or key.name!=plan["target"]:
        raise ValueError("Unexpected live key path.")
    candidate=c.pre["regular_bytes"](directory/"identity",0)
    public=(handoff["public_key"]+"\n").encode("ascii")
    if not candidate or len(candidate)>16384:
        raise ValueError("Invalid private key candidate.")
    def exact_or_absent(path, raw, mode):
        if not os.path.lexists(path):
            return False
        st=path.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_gid!=c.gid
                or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=mode
                or c.pre["regular_bytes"](path,0)!=raw):
            raise ValueError("Unexpected existing live enrollment artifact.")
        return True
    live_pub=key.with_name(key.name+".pub")
    present=exact_or_absent(key,candidate,0o440)
    pub_present=exact_or_absent(live_pub,public,0o640)
    if pub_present and not present:
        raise ValueError("Invalid interrupted key publication order.")
    known=lambda data:"".join(n["ip"]+" "+n["hostkey"]+"\n" for n in data["nodes"] if n.get("hostkey"))
    old_known,new_known=known(original),known(desired)
    current_known=c.pre["regular_bytes"](c.cfg/"known_hosts",0)
    if current_known not in (old_known.encode(),new_known.encode()):
        raise ValueError("Known-host inventory differs.")
    current=c.config()
    if current==desired and (not present or not pub_present or current_known!=new_known.encode()):
        raise ValueError("Published inventory has missing key artifacts.")
    if current not in (original,desired):
        raise ValueError("Unexpected controller inventory.")
    if not present:
        c.c["put"](key,candidate.decode("ascii"),0o440,c.gid)
    if not pub_present:
        c.c["put"](live_pub,public.decode("ascii"),0o640,c.gid)
    if not exact_or_absent(key,candidate,0o440) or not exact_or_absent(live_pub,public,0o640):
        raise ValueError("Published key missing.")
    if current_known!=new_known.encode():
        c.c["put"](c.cfg/"known_hosts",new_known,0o640,c.gid)
    # Apply the reviewed narrow endpoint firewall before the inventory commit;
    # protection stays disarmed and the persistent fence blocks all dispatch.
    c.c["firewall_apply_config"](desired)
    if c.config()==original:
        c.c["put"](c.cfg/"config.json",json.dumps(desired,indent=2)+"\n",0o640,c.gid)
    if c.config()!=desired:
        raise ValueError("Controller publication did not persist.")


def publish_fresh(c, receipt, *, key_stage=stage_fresh_key, reviewer=fresh_inventory_review,
                  publisher=publish_fresh_inventory):
    """Publish exact reviewed identity, verify read-only, deliberately retain fence."""
    with c.locked() as lease:
        plan,identity,fence=fresh_context(c,lease)
        publication=c.r["safe_json"](c.cfg/".fresh-receiver-publication.json",0)
        if publication.get("controller_fence")!=identity:
            raise ValueError("Publication fence differs.")
        handoff=key_stage(c,plan)
        if publication!=fresh_publication_plan(c,plan,publication["stage_receipt"],
                                             publication["node"]["hostkey"],handoff):
            raise ValueError("Publication plan differs from reviewed key and stage.")
        validate_activation_receipt(publication,receipt)
        original,desired=reviewer(c,c.config(),plan,publication,identity,fence)
        publisher(c,plan,original,desired,handoff)
        reviewer(c,c.config(),plan,publication,identity,fence)
        node=c.node(desired,plan["target"])
        if c.pins(desired,node)!=(plan["host_pin"],handoff["key_pin"]):
            raise ValueError("Published controller pins differ.")
        c.verify(plan["target"],2)
        reviewer(c,c.config(),plan,publication,identity,fence)
        verified=dict(schema=1,controller_fence=identity,publication_sha256=c.t["digest"](publication),
                      receipt=receipt,revision=desired["revision"],enrollment=plan["enrollment"])
        path=c.cfg/".fresh-receiver-verified.json"
        prior=c.r["safe_json"](path,0,optional=True)
        if prior is not None and prior!=verified:
            raise ValueError("Existing verification receipt differs.")
        if prior is None:
            c.c["put"](path,json.dumps(verified,sort_keys=True)+"\n",0o600)
        return dict(status="fresh_receiver_verified",revision=desired["revision"],enrollment=plan["enrollment"],
                    protection=False,active=True,physical_poweroff_verified=False)




# A terminal intent precedes release or rollback. It prevents a delayed
# earlier handoff from republishing a revoked key or recreating a fence.
def require_fresh_open(c):
    if os.path.lexists(c.cfg/".fresh-receiver-terminal.json"):
        raise ValueError("Fresh enrollment has a terminal transaction; use terminal recovery only.")


def terminal_intent(c, value):
    path=c.cfg/".fresh-receiver-terminal.json"
    prior=c.r["safe_json"](path,0,optional=True)
    if prior is None:
        c.c["put"](path,json.dumps(value,sort_keys=True)+"\n",0o600)
    elif prior!=value:
        raise ValueError("Existing terminal transaction differs.")


def terminal_archive(c, plan, publication, verified, terminal):
    # Preserve immutable identity and public receipts, not config credentials
    # or a private key. Keep the active plan too, for interruption recovery.
    archive=dict(schema=1,plan=plan,publication=publication,verified=verified,terminal=terminal)
    path=c.cfg/(".fresh-receiver-history-"+plan["enrollment"]+".json")
    prior=c.r["safe_json"](path,0,optional=True)
    if prior is None:
        c.c["put"](path,json.dumps(archive,sort_keys=True)+"\n",0o600)
    elif prior!=archive:
        raise ValueError("Historical enrollment receipt differs.")
    if c.r["safe_json"](path,0)!=archive:
        raise ValueError("Enrollment history not durable.")
    return c.t["digest"](archive)


def fresh_terminal_context(c, lease, key_stage):
    plan,identity,fence=fresh_context(c,lease,terminal=True)
    publication=c.r["safe_json"](c.cfg/".fresh-receiver-publication.json",0)
    handoff=key_stage(c,plan)
    if (publication.get("controller_fence")!=identity or
            publication!=fresh_publication_plan(c,plan,publication["stage_receipt"],
                                               publication["node"]["hostkey"],handoff)):
        raise ValueError("Publication identity differs.")
    return plan,identity,fence,publication,handoff


def finish_fresh(c, *, key_stage=stage_fresh_key, reviewer=fresh_inventory_review):
    """Explicit release only after a second read-only verification."""
    with c.locked() as lease:
        plan,identity,fence,publication,handoff=fresh_terminal_context(c,lease,key_stage)
        verified=c.r["safe_json"](c.cfg/".fresh-receiver-verified.json",0)
        validate_activation_receipt(publication,verified["receipt"])
        original,desired=reviewer(c,c.config(),plan,publication,identity,fence)
        expected=dict(schema=1,controller_fence=identity,publication_sha256=c.t["digest"](publication),
                      receipt=verified["receipt"],revision=desired["revision"],enrollment=plan["enrollment"])
        if verified!=expected or c.config()!=desired:
            raise ValueError("Durable verification or published inventory differs.")
        terminal=dict(schema=1,action="finish",controller_fence=identity,
                      enrollment=plan["enrollment"],revision=desired["revision"],
                      publication_sha256=c.t["digest"](publication))
        def guard(_):
            if c.config()!=desired:
                return False
            reviewer(c,desired,plan,publication,identity,fence)
            if c.pins(desired,c.node(desired,plan["target"]))!=(plan["host_pin"],handoff["key_pin"]):
                return False
            c.verify(plan["target"],2)
            reviewer(c,desired,plan,publication,identity,fence)
            return c.config()==desired
        if not guard(fence):
            raise ValueError("Fresh receiver release review failed.")
        terminal_intent(c,terminal)
        history=terminal_archive(c,plan,publication,verified,terminal)
        lease.release(plan["revision"],plan["enrollment"],identity,guard)
        return dict(status="fresh_enrollment_complete",enrollment=plan["enrollment"],
                    revision=desired["revision"],history_sha256=history,
                    protection=False,active=False,physical_poweroff_verified=False)


def validate_revocation_receipt(publication, receipt):
    ticket=publication["ticket"]
    expected=dict(status="activation_revoked",enrollment=ticket["enrollment"],
                  fence_identity=ticket["fence_identity"],ledger_preserved=True,shutdown_access_enabled=False)
    if (receipt!=expected or type(receipt["ledger_preserved"]) is not bool
            or type(receipt["shutdown_access_enabled"]) is not bool):
        raise ValueError("Actual matching host key revocation receipt required.")


def rollback_fresh_inventory(c, plan, original, desired, handoff):
    """Remove only matching candidate artifacts, after confirmed host revocation."""
    key=c.c["keypath"](plan["target"])
    directory=c.cfg/(".fresh-receiver-"+plan["enrollment"])
    c.r["safe_directory"](directory,0,private=True)
    c.r["safe_directory"](key.parent,0)
    if key.parent!=c.cfg/"keys" or key.name!=plan["target"]:
        raise ValueError("Unexpected live key path.")
    raw=c.pre["regular_bytes"](directory/"identity",0)
    public=(handoff["public_key"]+"\n").encode("ascii")
    artifacts=((key,raw,0o440),(key.with_name(key.name+".pub"),public,0o640))
    def exact(path, content, mode):
        if not os.path.lexists(path):
            return False
        st=path.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_gid!=c.gid
                or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=mode
                or c.pre["regular_bytes"](path,0)!=content):
            raise ValueError("Unexpected live key; no removal permitted.")
        return True
    for args in artifacts:
        exact(*args)
    known=lambda data:"".join(n["ip"]+" "+n["hostkey"]+"\n" for n in data["nodes"] if n.get("hostkey"))
    old_known,new_known=known(original),known(desired)
    if c.pre["regular_bytes"](c.cfg/"known_hosts",0) not in (old_known.encode(),new_known.encode()):
        raise ValueError("Known-host inventory differs.")
    if c.config() not in (original,desired):
        raise ValueError("Controller configuration differs.")
    # Keep the durable fence through every step. Remove the endpoint from
    # firewall and configuration before deleting the exact live key copies.
    c.c["firewall_apply_config"](original)
    if c.config()!=original:
        c.c["put"](c.cfg/"config.json",json.dumps(original,indent=2)+"\n",0o640,c.gid)
    if c.pre["regular_bytes"](c.cfg/"known_hosts",0)!=old_known.encode():
        c.c["put"](c.cfg/"known_hosts",old_known,0o640,c.gid)
    for args in reversed(artifacts):
        if exact(*args):
            args[0].unlink()
            c.c["maintenance_sync"](key.parent)
    if c.config()!=original:
        raise ValueError("Controller rollback did not persist.")


def abort_fresh(c, receipt, *, key_stage=stage_fresh_key, reviewer=fresh_inventory_review,
                rollback=rollback_fresh_inventory, absent_reviewer=fresh_review):
    """Abort an authorized activation only with an exact host revocation receipt."""
    with c.locked() as lease:
        plan,identity,fence,publication,handoff=fresh_terminal_context(c,lease,key_stage)
        validate_revocation_receipt(publication,receipt)
        original,desired=reviewer(c,c.config(),plan,publication,identity,fence)
        terminal=dict(schema=1,action="abort",controller_fence=identity,
                      enrollment=plan["enrollment"],revision=plan["revision"],
                      publication_sha256=c.t["digest"](publication),revocation=receipt)
        # No later authorization or publication can run after this write.
        terminal_intent(c,terminal)
        rollback(c,plan,original,desired,handoff)
        def guard(_):
            return c.config()==original and absent_reviewer(c,original,plan,identity,fence) is True
        if not guard(fence):
            raise ValueError("Fresh rollback review failed.")
        verified=c.r["safe_json"](c.cfg/".fresh-receiver-verified.json",0,optional=True)
        history=terminal_archive(c,plan,publication,verified,terminal)
        lease.release(plan["revision"],plan["enrollment"],identity,guard)
        return dict(status="fresh_enrollment_aborted",enrollment=plan["enrollment"],
                    history_sha256=history,protection=False,active=False,ledger_preserved=True)




def read_fresh_history(c, enrollment):
    import re
    if not isinstance(enrollment,str) or not re.fullmatch("[0-9a-f]{32}",enrollment):
        raise ValueError("Invalid historical enrollment identity.")
    history=c.r["safe_json"](c.cfg/(".fresh-receiver-history-"+enrollment+".json"),0)
    if (not isinstance(history,dict) or set(history)!={"schema","plan","publication","verified","terminal"}
            or type(history["schema"]) is not int or history["schema"]!=1):
        raise ValueError("Invalid historical enrollment receipt.")
    plan=fresh_plan_validate(c,history["plan"])
    publication,terminal=history["publication"],history["terminal"]
    identity=c.t["digest"](plan)
    if plan["enrollment"]!=enrollment or publication.get("controller_fence")!=identity:
        raise ValueError("Historical enrollment identity differs.")
    stage=publication["stage_receipt"]
    if publication!=fresh_publication_plan(c,plan,stage,publication["node"]["hostkey"],dict(key_pin=stage["key_pin"])):
        raise ValueError("Historical publication differs.")
    if stage["key_pin"]==plan["retired_key_pin"]:
        raise ValueError("Historical key reuse.")
    action=terminal.get("action")
    if action not in ("finish","abort"):
        raise ValueError("Unknown historical terminal outcome.")
    revision=c.t["digest"](dict(fresh=publication))[:32] if action=="finish" else plan["revision"]
    expected=dict(schema=1,action=action,controller_fence=identity,enrollment=enrollment,
                  revision=revision,publication_sha256=c.t["digest"](publication))
    if action=="abort":
        validate_revocation_receipt(publication,terminal["revocation"])
        expected["revocation"]=terminal["revocation"]
    if terminal!=expected:
        raise ValueError("Historical terminal receipt differs.")
    verified=history["verified"]
    if verified is not None:
        validate_activation_receipt(publication,verified["receipt"])
        if verified!=dict(schema=1,controller_fence=identity,publication_sha256=c.t["digest"](publication),
                         receipt=verified["receipt"],revision=c.t["digest"](dict(fresh=publication))[:32],
                         enrollment=enrollment):
            raise ValueError("Historical verification differs.")
    elif action=="finish":
        raise ValueError("Successful enrollment lacks verification receipt.")
    return history


def reject_historical_key(c, pin, enrollment):
    paths=sorted(c.cfg.glob(".fresh-receiver-history-*.json"))
    if len(paths)>1024:
        raise ValueError("Enrollment history requires reviewed archival.")
    for path in paths:
        ident=path.name.removeprefix(".fresh-receiver-history-").removesuffix(".json")
        history=read_fresh_history(c,ident)
        if ident==enrollment or pin in (history["plan"]["retired_key_pin"],
                                      history["publication"]["stage_receipt"]["key_pin"]):
            raise ValueError("Historical enrollment or key cannot be reused.")


def cleanup_terminal_review(c, history):
    plan,publication,terminal=history["plan"],history["publication"],history["terminal"]
    current=c.config()
    identity=c.t["digest"](plan)
    finished=terminal["action"]=="finish"
    if current["revision"]!=terminal["revision"] or c.source(plan["target"])!=plan["source"]:
        raise ValueError("Terminal configuration or route changed; independent review required.")
    if finished:
        original=copy.deepcopy(current)
        if not original["nodes"] or original["nodes"][-1]!=publication["node"]:
            raise ValueError("Completed enrollment inventory differs.")
        original["nodes"].pop()
        original["revision"]=plan["revision"]
        if fresh_updated_config(c,original,plan,publication)!=current:
            raise ValueError("Completed controller configuration differs.")
        if c.pins(current,c.node(current,plan["target"]))!=(plan["host_pin"],publication["stage_receipt"]["key_pin"]):
            raise ValueError("Completed live key differs.")
    else:
        if c.t["digest"](current)!=plan["config_sha256"]:
            raise ValueError("Aborted controller configuration differs.")
        key=c.c["keypath"](plan["target"])
        c.r["require_absent"](key)
        c.r["require_absent"](key.with_name(key.name+".pub"))
        expected="".join(n["ip"]+" "+n["hostkey"]+"\n" for n in current["nodes"] if n.get("hostkey"))
        if c.pre["regular_bytes"](c.cfg/"known_hosts",0)!=expected.encode():
            raise ValueError("Aborted known-host inventory differs.")
    c.r["inspect_snapshot"](c.cfg,c.state,WEB,UPDATE,current["revision"],plan["enrollment"],
        identity,c.c,monitor_owner=c.owner,absent_target=None if finished else plan["target"])
    if c.config()!=current:
        raise ValueError("Controller configuration changed during cleanup.")
    return True


def discard_terminal_candidate(c, history):
    """Erase only the redundant staged key files, never the live key."""
    plan,publication=history["plan"],history["publication"]
    directory=c.cfg/(".fresh-receiver-"+plan["enrollment"])
    if not os.path.lexists(directory):
        return
    c.r["safe_directory"](directory,0,private=True)
    key,pub=directory/"identity",directory/"identity.pub"
    entries=set(directory.iterdir())
    if not entries<={key,pub} or (key in entries and pub not in entries):
        raise ValueError("Unexpected private staging inventory.")
    if pub in entries:
        public=c.c["keyline"](c.pre["regular_bytes"](pub,0).decode("ascii"))
        if c.pre["fingerprint"](public)!=publication["stage_receipt"]["key_pin"]:
            raise ValueError("Staged public key differs.")
    if key in entries:
        st=key.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1
                or stat.S_IMODE(st.st_mode)!=0o600):
            raise ValueError("Unsafe staged private key.")
        if c.c["keyline"](cmd(["/usr/bin/ssh-keygen","-y","-f",str(key)]))!=public:
            raise ValueError("Staged private key differs.")
        if history["terminal"]["action"]=="finish":
            live=c.c["keypath"](plan["target"])
            if c.pre["regular_bytes"](live,0)!=c.pre["regular_bytes"](key,0):
                raise ValueError("Live and staged private keys differ.")
        key.unlink()
        c.c["maintenance_sync"](directory)
    if pub in entries:
        pub.unlink()
        c.c["maintenance_sync"](directory)
    directory.rmdir()
    c.c["maintenance_sync"](c.cfg)


def archive_completed_fresh(c, enrollment, *, reviewer=cleanup_terminal_review, discard=discard_terminal_candidate):
    """Explicit post-release cleanup; receipt remains immutable across generations."""
    with c.locked():
        if c.c["maintenance_blocked"](c.cfg):
            raise ValueError("Do not clean up while a maintenance fence is active.")
        history=read_fresh_history(c,enrollment)
        fields=(("plan","plan"),("publication","publication"),("verified","verified"),("terminal","terminal"))
        terminal=c.cfg/".fresh-receiver-terminal.json"
        paths=[(c.cfg/(".fresh-receiver-"+name+".json"),history[field]) for name,field in fields]
        # A stale cleanup cannot touch a newer transaction. Every remaining
        # active record must match the exact archived receipt before any removal.
        present=[]
        for path,value in paths:
            if os.path.lexists(path):
                if value is None or c.r["safe_json"](path,0)!=value:
                    raise ValueError("Active enrollment record differs from archive.")
                present.append(path)
        directory=c.cfg/(".fresh-receiver-"+enrollment)
        if not os.path.lexists(terminal):
            if present or os.path.lexists(directory):
                raise ValueError("Terminal marker absent with remaining enrollment artifacts.")
            return dict(status="fresh_history_archived",enrollment=enrollment,
                        history_sha256=c.t["digest"](history),already_complete=True)
        if reviewer(c,history) is not True:
            raise ValueError("Terminal cleanup review failed.")
        discard(c,history)
        if os.path.lexists(directory):
            raise ValueError("Private staging directory remains.")
        if read_fresh_history(c,enrollment)!=history:
            raise ValueError("Enrollment archive changed.")
        # Terminal marker is last. A crash leaves a resumable cleanup marker,
        # so begin_fresh cannot accept a newer generation midway through.
        for path,value in paths:
            if os.path.lexists(path):
                if c.r["safe_json"](path,0)!=value:
                    raise ValueError("Enrollment record changed during cleanup.")
                path.unlink()
                c.c["maintenance_sync"](c.cfg)
        return dict(status="fresh_history_archived",enrollment=enrollment,
                    history_sha256=c.t["digest"](history),already_complete=False)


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
