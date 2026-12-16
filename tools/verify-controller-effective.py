"""Read-only installed controller inspection, plus isolated nft namespace comparison.

Run from an independently reviewed matching checkout on a disposable Debian
appliance console. No power requests, live firewall writes, service starts,
credential export or network probes are performed.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LIB = Path("/usr/local/libexec")
SYSTEM = Path("/etc/systemd/system")
NFT = "/usr/sbin/nft"
SYSTEMCTL = "/usr/bin/systemctl"
SERVICE_LOCKDOWN = dict(NoNewPrivileges="yes", ProtectSystem="strict", ProtectHome="yes",
                        PrivateTmp="yes", PrivateDevices="yes", ProtectKernelTunables="yes",
                        ProtectKernelModules="yes", ProtectControlGroups="yes", RestrictSUIDSGID="yes",
                        RestrictNamespaces="yes", LockPersonality="yes", CapabilityBoundingSet="",
                        AmbientCapabilities="", UMask="0077")
MAX_READ = 4 * 1024 * 1024
GATE = "90-pveups-update-recovery.conf"


class Refused(RuntimeError):
    pass


def command(args, *, data=None):
    proc = subprocess.run(args, input=data, capture_output=True, text=True, timeout=25,
                          env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL":"C"})
    if proc.returncode:
        raise Refused("Inspection command failed: " + Path(args[0]).name)
    if len(proc.stdout) > MAX_READ:
        raise Refused("Inspection output exceeds limit.")
    return proc.stdout


def private_bytes(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_nlink != 1 or st.st_mode & 0o022):
            raise Refused("Unsafe installed file: " + path.name)
        raw = stream.read(MAX_READ+1)
        if len(raw) > MAX_READ:
            raise Refused("Oversized installed file.")
        return raw


def load_reviewed(name):
    path = ROOT/"src"/(name+".py")
    if private_bytes(LIB/path.name) != path.read_bytes():
        raise Refused("Installed runtime differs from reviewed checkout: "+name)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def properties(raw, keys):
    result = {}
    for line in raw.splitlines():
        key, sep, val = line.partition("=")
        if not sep or key not in keys or key in result:
            raise Refused("Unexpected systemd property inventory.")
        result[key] = val
    if set(result) != set(keys):
        raise Refused("Missing systemd properties.")
    return result


def show(unit, keys):
    return properties(command([SYSTEMCTL, "show", "--no-pager", *("--property="+k for k in keys), unit]), keys)


def check_values(actual, expected):
    for key, value in expected.items():
        if actual.get(key) != value:
            raise Refused("Effective systemd setting differs: "+key)


def verify_fragment(unit, expected, cfg):
    path = SYSTEM/unit
    if private_bytes(path) != expected.encode():
        raise Refused("Unit differs from reviewed bytes: "+unit)
    query = unit.replace("@.service", "@inspection.service")
    details = show(query, ("FragmentPath","DropInPaths","LoadState","NeedDaemonReload"))
    check_values(details, dict(FragmentPath=str(path), LoadState="loaded", NeedDaemonReload="no"))
    dropins = details["DropInPaths"].split()
    permitted = SYSTEM/(unit+".d")/GATE
    if dropins:
        if dropins != [str(permitted)]:
            raise Refused("Unreviewed systemd drop-in: "+unit)
        if unit == "pveups-firewall.service":
            spec = importlib.util.spec_from_file_location("reviewed_upgrade",ROOT/"updates/pveups-upgrade.py")
            upgrade = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(upgrade)
            content = upgrade.FIREWALL_GATE
            if private_bytes(LIB/upgrade.FIREWALL_GUARD_NAME) != upgrade.FIREWALL_GUARD_SOURCE.encode():
                raise Refused("Firewall recovery guard differs.")
        else:
            content = "[Unit]\nConditionPathExists=!"+str(cfg/".update-write-in-progress")+"\n"
        if private_bytes(permitted) != content.encode():
            raise Refused("Unexpected recovery drop-in.")


def process_status(raw, uid, gid):
    fields = {}
    for line in raw.splitlines():
        key, _, value = line.partition(":")
        fields[key] = value.strip()
    if (fields.get("Uid","").split() != [str(uid)]*4
            or fields.get("Gid","").split() != [str(gid)]*4
            or fields.get("NoNewPrivs") != "1"
            or fields.get("Seccomp") != "2"):
        raise Refused("Process identity or kernel isolation differs.")
    if set(fields.get("Groups","").split()) - {str(gid)}:
        raise Refused("Unexpected process supplementary groups.")
    for field in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"):
        if not re.fullmatch(r"[0-9a-fA-F]+", fields.get(field,"")) or int(fields[field],16):
            raise Refused("Unexpected process capability: "+field)


def verify_unprivileged(unit, user, action, families, required):
    keys = (*SERVICE_LOCKDOWN, "User","Group","RestrictAddressFamilies","ActiveState","MainPID","ExecStart")
    values = show(unit, keys)
    check_values(values, dict(SERVICE_LOCKDOWN, User=user, Group=user))
    if set(values["RestrictAddressFamilies"].split()) != set(families):
        raise Refused("Effective socket address families differ: "+unit)
    path = "/usr/local/libexec/pveups"+("-web" if action=="serve" else "")+".py"
    if not re.search(r"argv\[\]=/usr/bin/python3 -I "+re.escape(path)+" "+action+r"\s*;",values["ExecStart"]):
        raise Refused("Unexpected effective service command: "+unit)
    account = pwd.getpwnam(user)
    if account.pw_uid == 0 or set(os.getgrouplist(user,account.pw_gid)) != {account.pw_gid}:
        raise Refused("Unexpected service account privileges.")
    if values["ActiveState"] != "active":
        if required or values["ActiveState"] != "inactive":
            raise Refused("Expected live service not active: "+unit)
        return "configured_not_running"
    pid = int(values["MainPID"])
    if pid <= 1:
        raise Refused("Invalid service main PID.")
    process_status((Path("/proc")/str(pid)/"status").read_text(), account.pw_uid, account.pw_gid)
    if show(unit, ("MainPID","ActiveState")) != {"MainPID":str(pid),"ActiveState":"active"}:
        raise Refused("Service changed during inspection.")
    return "effective_process_verified"


def normalize_nft(raw):
    data = json.loads(raw)
    if not isinstance(data, dict) or set(data) != {"nftables"} or not isinstance(data["nftables"], list):
        raise Refused("Invalid nftables inventory.")
    rows = []
    for row in data["nftables"]:
        if not isinstance(row,dict) or len(row)!=1:
            raise Refused("Invalid nftables item.")
        kind, value = next(iter(row.items()))
        if kind == "metainfo":
            continue
        if kind not in ("table","chain","set","rule") or not isinstance(value,dict):
            raise Refused("Unexpected managed firewall item.")
        value = dict(value)
        value.pop("handle",None)
        # Empty temporary probe set only: never approve a live temporary opening.
        if kind == "set" and value.get("name") == "probe_ups":
            if value.get("elem"):
                raise Refused("Temporary UPS probe is active; repeat after expiry.")
            value.pop("elem",None)
        rows.append({kind:value})
    if not rows:
        raise Refused("Missing nftables inventory.")
    return rows


NAMESPACE_PROGRAM = r"""import subprocess,sys
text=sys.stdin.read()
subprocess.run(["/usr/sbin/nft","-f","-"],input=text,text=True,check=True)
subprocess.run(["/usr/sbin/nft","-j","list","table","inet","pveups_guard"],check=True)
"""


def compare_firewall(expected):
    # The live namespace receives LIST operations only. Expected rules are
    # compiled in a fresh network namespace using the same kernel and nft.
    expected_json=command(["/usr/bin/unshare","--net","--",sys.executable,"-I","-c",NAMESPACE_PROGRAM],data=expected)
    actual=command([NFT,"-j","list","table","inet","pveups_guard"])
    if normalize_nft(actual) != normalize_nft(expected_json):
        raise Refused("Live managed firewall differs from reviewed policy.")
    for path in ("/proc/sys/net/ipv4/ip_forward","/proc/sys/net/ipv6/conf/all/forwarding"):
        if Path(path).read_text().strip() != "0":
            raise Refused("IP forwarding is enabled.")


def backup_inventory(path):
    """Inspect metadata only; do not open credential-bearing archives."""
    if not os.path.lexists(path):
        return 0
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid or stat.S_IMODE(st.st_mode) != 0o700:
        raise Refused("Unsafe private backup directory.")
    count = 0
    for entry in path.glob("pveups-*.tar.gz"):
        st = entry.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
            raise Refused("Unsafe private backup archive.")
        count += 1
    return count


def tls_status(path, runner=subprocess.run):
    """Expiry is a warning before 30 days; expired/invalid is a refusal."""
    args = ["/usr/bin/openssl", "x509", "-in", str(path), "-noout", "-checkend"]
    def check(seconds):
        return runner(args + [str(seconds)], capture_output=True, timeout=15,
                      env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                      stdin=subprocess.DEVNULL).returncode
    if check(0) != 0:
        raise Refused("TLS certificate expired, invalid or unreadable.")
    return "renew_within_30_days" if check(30 * 86400) != 0 else "valid_over_30_days"


def legacy_snmp_count(config):
    return sum(u.get("version") == "3" and
               (u.get("auth") == "MD5" or u.get("privacy") == "DES")
               for u in config["ups"])


def verify():
    if os.geteuid()!=0:
        raise Refused("Run from a trusted sudo administrator console.")
    c=load_reviewed("pveups")
    w=load_reviewed("pveups-web")
    w.CORE=c
    c.vm_only()
    c.administrator()
    if c.receiver_maintenance_active() or os.path.lexists(c.CFG/".removal"):
        raise Refused("Resolve maintenance/removal before inspection.")
    config=json.loads(private_bytes(c.CFG/"config.json"))
    if config.get("protection") is not False or config.get("authorization"):
        raise Refused("Disarm protection before acceptance inspection.")
    settings=w.settings()
    units={"pveups.service":c.SERVICE,"pveups-firewall.service":c.FW_SERVICE,
           "pveups-web.service":w.WEB_UNIT,"pveups-web-broker.socket":w.SOCKET_UNIT,
           "pveups-web-broker@.service":w.BROKER_UNIT}
    for unit, expected in units.items():
        verify_fragment(unit,expected,c.CFG)
    check_values(show("pveups-firewall.service",("ActiveState",)),{"ActiveState":"active"})
    check_values(show("pveups-web-broker.socket",("ActiveState","Accept","SocketMode","SocketUser","SocketGroup")),
                 dict(ActiveState="active",Accept="yes",SocketMode="0660",SocketUser="root",SocketGroup="pveups-web"))
    sock=Path("/run/pveups-web-broker.sock").lstat()
    if (not stat.S_ISSOCK(sock.st_mode) or sock.st_uid or stat.S_IMODE(sock.st_mode)!=0o660
            or sock.st_gid!=pwd.getpwnam("pveups-web").pw_gid):
        raise Refused("Unexpected broker socket ownership or permissions.")
    monitor=verify_unprivileged("pveups.service","pveups-monitor","monitor",
        ("AF_UNIX","AF_INET","AF_NETLINK"),bool(config.get("monitor_enabled") and config["ups"]))
    web=verify_unprivileged("pveups-web.service","pveups-web","serve",("AF_UNIX","AF_INET"),True)
    policy=c.read_notification_policy()
    compare_firewall(c.firewall_text(config,settings,policy))
    tls = tls_status(w.WCFG/"tls.crt")
    backups = backup_inventory(Path("/var/backups/pveups"))
    if (json.loads(private_bytes(c.CFG/"config.json"))!=config or w.settings()!=settings
            or c.read_notification_policy()!=policy):
        raise Refused("Configuration changed during inspection.")
    return dict(status="local_controller_policy_verified",monitor=monitor,web=web,
                firewall="exact_kernel_normalized_table_match",broker_socket="verified",
                tls=tls, private_unencrypted_backups=backups,
                legacy_snmp_v3_count=legacy_snmp_count(config),
                physical_acceptance=False)


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        print(json.dumps(verify(),sort_keys=True,indent=2))
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        # Do not print raw command output, configuration, addresses or keys.
        raise SystemExit("Controller verification refused: "+type(exc).__name__+
                         (": "+str(exc) if isinstance(exc,Refused) else ""))


if __name__=="__main__":
    main()
