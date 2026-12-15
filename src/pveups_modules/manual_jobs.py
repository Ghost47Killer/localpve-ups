"""Optional fixed-service manual shutdown queue."""
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
MANUAL_WORKER_SERVICE = "pveups-manual-worker.service"
MANUAL_WORKER_UNIT = """[Unit]
Description=UPS Control authorized manual shutdown worker
After=pveups-firewall.service
[Service]
Type=oneshot
User=root
Group=root
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups-web.py manual-worker
UMask=0077
TimeoutStartSec=480
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
LockPersonality=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
"""
MANUAL_JOB_TTL = 120


def manual_worker_path():
    return Path("/etc/systemd/system") / MANUAL_WORKER_SERVICE


def manual_worker_available():
    try:
        with os.fdopen(os.open(manual_worker_path(),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
            st=os.fstat(stream.fileno())
            return (stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022
                    and st.st_nlink==1 and stream.read(8192)==MANUAL_WORKER_UNIT.encode())
    except OSError:
        return False


def validate_manual_fields(d,f):
    if not isinstance(f,dict) or not {"ip","revision","review","confirm"} <= set(f) <= {"ip","revision","review","confirm","override"}:
        fail("Invalid manual shutdown request.")
    if f.get("review")!="yes" or f.get("confirm")!="yes" or not d.get("revision") or f.get("revision")!=d["revision"]:
        fail("Complete both confirmations on the current configuration.")
    if f.get("override","") not in ("","yes"):
        fail("Invalid readiness override.")
    target=f["ip"]
    if not isinstance(target,str) or len(target)>64:
        fail("Invalid shutdown target.")
    if target.startswith(("cluster:","cluster-native:")):
        native=target.startswith("cluster-native:")
        name=target[15:] if native else target[8:]
        members=[n for n in d["nodes"] if n.get("cluster")==name]
        if f.get("override") or name not in d.get("clusters",{}) or not members:
            fail("Invalid cluster shutdown target.")
        verified=[n for n in members if n.get("receiver")=="live" and n.get("hostkey")]
        if not verified or not native and len(verified)!=len(members):
            fail("Verify cluster receivers before requesting shutdown.")
    else:
        n=find(d["nodes"],addr(target))
        if not n.get("hostkey") or n.get("receiver")!="live":
            fail("Verify and pin the receiver before requesting asynchronous shutdown.")
        if f.get("override")=="yes" and (n.get("receiver_protocol",1)==2 or (override_offer(d) or {}).get("ip")!=target):
            fail("Readiness override expired or unavailable.")
    return dict(f)


def manual_job_path():
    return WCFG / ".manual-job.json"


def read_manual_job():
    try:
        with os.fdopen(os.open(manual_job_path(),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
            st=os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077 or st.st_nlink!=1:
                fail("Unsafe manual shutdown job; inspect from console.")
            raw=stream.read(8193)
    except FileNotFoundError:
        return None
    if len(raw)>8192:
        fail("Invalid manual shutdown job.")
    data=json.loads(raw)
    if (not isinstance(data,dict) or set(data)!={"schema","id","state","at","fields","finished"}
            or data["schema"]!=1 or not isinstance(data["id"],str) or not re.fullmatch(r"[0-9a-f]{32}",data["id"])
            or data["state"] not in ("queued","running","completed","uncertain","expired")
            or type(data["at"]) not in (int,float) or not 0<=data["at"]<2**53
            or not isinstance(data["fields"],dict) or set(data["fields"])-{"ip","revision","review","confirm","override"}
            or not all(isinstance(v,str) and len(v)<=128 for v in data["fields"].values())
            or data["finished"] is not None and (type(data["finished"]) not in (int,float) or not data["at"]<=data["finished"]<2**53)):
        fail("Invalid manual shutdown job; inspect from console.")
    return data


def persist_manual_job(data):
    core().put(manual_job_path(),json.dumps(data,sort_keys=True)+"\n",0o600)


def manual_job_status():
    try:
        job=read_manual_job()
        if not job:
            return dict(state="idle")
        state=job["state"]
        if state=="queued" and not 0<=time.time()-job["at"]<=MANUAL_JOB_TTL:
            state="expired"
        return dict(id=job["id"],state=state,target=job["fields"].get("ip",""),at=job["at"])
    except (OSError,ValueError,TypeError,KeyError):
        return dict(state="inspect_console")


def queue_manual_job(d,f):
    if not firewall_ok():
        fail("Restore the managed firewall first.")
    fields=validate_manual_fields(d,f)
    prior=read_manual_job()
    if prior and prior["state"] in ("running","uncertain"):
        fail("Previous manual operation needs console inspection; do not replay.")
    if prior and prior["state"]=="queued" and 0<=time.time()-prior["at"]<=MANUAL_JOB_TTL:
        fail("A manual shutdown is already queued.")
    job=dict(schema=1,id=secrets.token_hex(16),state="queued",at=time.time(),fields=fields,finished=None)
    persist_manual_job(job)
    try:
        cmd(["systemctl","start","--no-block",MANUAL_WORKER_SERVICE])
    except (OSError,sp.SubprocessError):
        return "Manual shutdown authorization recorded; worker start unconfirmed. Inspect progress, do not resubmit."
    return "Manual shutdown queued: "+job["id"]+". Monitor Dashboard progress; closing this browser does not cancel it."


def consume_manual_job(clock=time.time):
    job=read_manual_job()
    if not job or job["state"]!="queued":
        return
    try:
        if not 0<=clock()-job["at"]<=MANUAL_JOB_TTL or setup_required(auth_record()) or not firewall_ok():
            fail("Manual authorization unavailable.")
        d=draft()
        fields=validate_manual_fields(d,job["fields"])
    except (OSError,ValueError,KeyError,TypeError,RuntimeError):
        job.update(state="expired",finished=max(job["at"],clock()))
        persist_manual_job(job)
        return
    job["state"]="running"
    persist_manual_job(job)
    try:
        manual_shutdown(d,fields)
    except BaseException:
        job.update(state="uncertain",finished=max(job["at"],clock()))
        persist_manual_job(job)
        raise
    # Completed means the worker returned, not successful physical poweroff.
    job.update(state="completed",finished=max(job["at"],clock()))
    persist_manual_job(job)


def run_manual_worker():
    c=core()
    c.root()
    c.vm_only()
    if not manual_worker_available() or not os.environ.get("INVOCATION_ID"):
        fail("Start only through the trusted fixed systemd unit.")
    with open("/run/pveups-web-broker.lock","a+") as lock:
        end=time.monotonic()+15
        while True:
            try:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic()>=end:
                    fail("Manual worker could not acquire management lock.")
                time.sleep(.1)
        if c.receiver_maintenance_active() is True:
            fail("Receiver maintenance active; manual worker blocked.")
        c.finish_removal()
        job=read_manual_job()
        if not job or job["state"]!="queued":
            return
        lock.seek(0)
        lock.truncate(0)
        lock.write(job["fields"].get("ip",""))
        lock.flush()
        try:
            consume_manual_job()
        finally:
            lock.seek(0)
            lock.truncate(0)
