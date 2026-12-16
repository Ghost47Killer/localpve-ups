"""Console-only transactional v1/v2 receiver migration on Proxmox.

No general SSH access is added. Run a reviewed checkout as root on the actual
host. Verify the controller's durable fence at its trusted console first.
Never use an old ticket after that fence has been released.
"""
import argparse
import base64
import contextlib
import fcntl
import json
import os
from pathlib import Path
import pwd
import runpy
import stat
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
BACKUPS=Path("/var/lib/pveups-host-migration")
MAINTENANCE_LOCK=Path("/run/pveups-host-maintenance.lock")


@contextlib.contextmanager
def maintenance_lock(path=None, owner=0):
    """Serialize all current host console migration and retirement commands."""
    path = MAINTENANCE_LOCK if path is None else path
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != owner or parent.st_mode & 0o022:
        raise ValueError("Unsafe host maintenance lock directory.")
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
            raise ValueError("Unsafe host maintenance lock.")
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def drain_sample(run, *, uid=None):
    # Receiver sessions, known root helper/guest-stop processes and
    # queued shutdown jobs must all be absent. Never kill a process.
    uid=pwd.getpwnam("pveups").pw_uid if uid is None else uid
    if type(uid) is not int or uid <= 0:
        raise ValueError("Invalid receiver UID for drain.")
    p=subprocess.run(["/usr/bin/pgrep","-u",str(uid)],capture_output=True,timeout=5)
    if p.returncode!=1:
        raise ValueError("Receiver account still active.")
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            args=path.read_bytes().split(b"\0")
        except FileNotFoundError:
            continue
        if not args or not args[0]:
            continue
        exe=Path(os.fsdecode(args[0])).name
        if (b"/usr/local/libexec/pveups-receiver-v2-root" in args
                or exe in ("systemd-run","sudo","pvenode","systemctl") and
                   (b"--unit=pveups-guest-stop.service" in args or b"stopall" in args
                    or b"poweroff" in args or b"reboot" in args)):
            raise ValueError("Potential receiver power or guest operation still active.")
    if run(["/usr/bin/systemctl","show","-p","ActiveState","--value","pveups-guest-stop.service"]) not in ("inactive","failed"):
        raise ValueError("Guest shutdown service still active.")
    jobs=run(["/usr/bin/systemctl","list-jobs","--no-legend","--no-pager"])
    if any(word in jobs for word in ("shutdown.target","poweroff.target","reboot.target","halt.target","pveups-guest-stop.service")):
        raise ValueError("Shutdown-related systemd job remains.")
    if run(["/usr/bin/systemctl","is-system-running"])!="running":
        raise ValueError("Host systemd state not fully running.")
    return True

def drain(run, *, uid=None):
    drain_sample(run, uid=uid)
    time.sleep(10)
    return drain_sample(run, uid=uid)


class Host:
    def __init__(self,envelope):
        self.c=runpy.run_path(str(ROOT/"src/pveups.py"))
        self.c["root"]()
        self.c["host_only"]()
        self.t=runpy.run_path(str(ROOT/"tools/receiver-maintenance-ticket.py"))
        self.pre=runpy.run_path(str(ROOT/"tools/preflight-receiver-v2.py"))
        self.v=runpy.run_path(str(ROOT/"tools/verify-receiver-v2.py"))
        self.f=runpy.run_path(str(ROOT/"src/pveups_modules/receiver_migration_files.py"))
        self.m=runpy.run_path(str(ROOT/"src/pveups_modules/receiver_migration.py"))
        if set(envelope)!={"identity","ticket"} and set(envelope)!={"identity","ticket","active"}:
            raise ValueError("Invalid controller maintenance envelope.")
        if "active" in envelope and envelope["active"] is not True:
            raise ValueError("Controller fence not reported active.")
        self.ticket=self.t["validate_ticket"](envelope["ticket"])
        self.identity=self.t["digest"](self.ticket)
        if envelope["identity"]!=self.identity:
            raise ValueError("Controller ticket digest differs.")
        self.guard_local()
        self.pre["owned"](BACKUPS.parent,0,True)
        BACKUPS.mkdir(mode=0o700,exist_ok=True)
        self.v["check_directory"](BACKUPS,0o700)
        self.directory=BACKUPS/self.identity
        self.directory.mkdir(mode=0o700,exist_ok=True)
        self.v["check_directory"](self.directory,0o700)
        self.f["sync_directory"](BACKUPS)
        self.journal=self.m["MigrationJournal"](self.directory)

    def run(self,args):
        return self.v["checked"](self.v["local_runner"],args)

    def guard_local(self):
        t=self.ticket
        address=self.run(["/usr/sbin/ip","-4","-o","addr","show"])
        if t["target"] not in {l.split()[3].split("/")[0] for l in address.splitlines() if len(l.split())>=4}:
            raise ValueError("Ticket target not assigned to this host.")
        if self.pre["fingerprint"](self.pre["regular_bytes"](Path("/etc/ssh/ssh_host_ed25519_key.pub"),0).decode())!=t["host_pin"]:
            raise ValueError("Pinned host identity differs.")
        if self.run(["/usr/bin/timedatectl","show","-p","NTPSynchronized","--value"])!="yes":
            raise ValueError("Host clock not synchronized.")
        return True

    def drain_sample(self):
        return drain_sample(self.run)

    def drain(self):
        self.drain_sample()
        time.sleep(10)
        return self.drain_sample()

    def inspect(self,version):
        self.guard_local()
        t=self.ticket
        result=self.v["inspect_host"](t["source"],t["target"],t["host_pin"],t["key_pin"],
                          revoked=not os.path.lexists(self.c["AUTHKEY"]),version=version)
        if result["ledger_unresolved"]:
            raise ValueError("Unresolved receiver ledger; console reconciliation required.")
        return result

    @contextlib.contextmanager
    def lock(self):
        fd=os.open(self.directory/"console.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        with os.fdopen(fd,"rb") as stream:
            st=os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600:
                raise ValueError("Unsafe console migration lock.")
            fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
            yield

    def adapter(self):
        snapshot=self.directory/"migration-backup.json"
        if os.path.lexists(snapshot):
            data=json.loads(self.pre["regular_bytes"](snapshot,0))
            key=base64.b64decode(data["old"]["key"][1],validate=True)
        else:
            key=self.pre["regular_bytes"](self.c["AUTHKEY"],0)
        t=self.ticket
        self.v["check_key"](key,t["source"],t["key_pin"],self.pre["fingerprint"])
        old=dict(key=key,marker=(t["source"]+"\n").encode(),shell=self.c["RECEIVER"].encode(),
                 rule=self.c["SUDO_RULE"].encode())
        g=runpy.run_path(str(ROOT/"tools/build-receiver-v2.py"))["artifacts"]()
        new=dict(shell=g["pveups-receiver"].encode(),rule=g["pveups-v2.sudoers"].encode(),
                 helper=g["pveups-receiver-v2-root"].encode())
        parent=self.f["FixtureHostFiles"]
        host=self
        class ConsoleHostFiles(parent):
            # Explicit root-console adapter, separate from the fixture constructor.
            def __init__(self):
                self.root=Path("/")
                self.owner=0
                self._initialize(old,new,host.t["canonical"](t),lambda _:host.guard_local(),
                                 host.drain,lambda version:bool(host.inspect(version)),snapshot)
            def _parents(self,path):
                relative=path.relative_to(self.root)
                parent=self.root
                self._directory(parent)
                for part in relative.parts[:-1]:
                    parent=parent/part
                    self._directory(parent)
        return ConsoleHostFiles()

    def receipt(self,adapter):
        record=self.journal.read()
        if record is None:
            adapter.verify_untouched_v1(adapter.identity)
            phase,version="untouched",1
        elif record["identity"]==adapter.identity and record["phase"] in ("complete","rolled_back"):
            phase=record["phase"]
            version=2 if phase=="complete" else 1
        else:
            raise ValueError("Incomplete host migration; explicit rollback required.")
        if not os.path.lexists(self.c["AUTHKEY"]):
            raise ValueError("Receiver access has not been restored.")
        result=self.inspect(version)
        self.drain()
        return dict(identity=self.identity,protocol=version,phase=phase,
                    host_pin=self.ticket["host_pin"],ledger_unresolved=result["ledger_unresolved"])

    def execute(self,action):
        with maintenance_lock(), self.lock():
            if os.path.lexists(Path("/var/lib/pveups-host-v2/retirement.json")):
                raise ValueError("Receiver retirement recorded; old migration tickets cannot restore access.")
            a=self.adapter()
            if action=="migrate":
                if self.journal.read() is not None:
                    raise ValueError("Existing migration; use inspect or rollback.")
                self.inspect(1)
                self.m["migrate"](self.journal,a,a.identity)
            elif action=="rollback":
                self.m["rollback"](self.journal,a,a.identity)
            return self.receipt(a)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("migrate","rollback","inspect"))
    parser.add_argument("--confirm-controller-fence",action="store_true",required=True,
        help="Independently confirm active matching fence and resolved remote jobs at controller console.")
    args=parser.parse_args()
    try:
        t=runpy.run_path(str(ROOT/"tools/receiver-maintenance-ticket.py"))
        print(json.dumps(Host(t["read_input"](sys.stdin)).execute(args.action),sort_keys=True))
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        parser.exit(1,"Host maintenance refused; leave controller fenced. "+(str(exc) if type(exc) is ValueError else type(exc).__name__)+"\n")


if __name__=="__main__":
    main()
