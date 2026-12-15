#!/bin/bash
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I - <<'PY_CLEANUP'
"""Offline Proxmox cleanup. Only remove exact, locally verified artifacts."""

import base64, hashlib, ipaddress, os, re, stat, subprocess
from pathlib import Path

ROOT = Path("/")
RECEIVERS = {
    "b25b68dbeefa1a2bab3bdef39f32dc67f41d761c2edd288f717be7ef9e7db198",
    "9d0b1098014c5d9ce19b8d1c79b49ae127d6c8e6359230c422e1f35abe3b365c",
    "8066f8559ad0a2d4526c79ae69d941c1ab5f80a34b356e7686e454c0fbcce262",
    "b2129674a12b155ce4cd6c89bd60f3bddd686afe448cd7100aa41a5256e102c4",
    "9d0b1098014c5d9ce19b8d1c79b49ae127d6c8e6359230c422e1f35abe3b365c",
}
LAB = "3cbe375245ba09fefa5f7caa9a208cb732df2155d1303afb65b1565ad31f58d8"
MATCH = "a0f8b4816552313ff86ab1589f45555a8b8293f8e49dd407339466d292251752"


def inspect(path, directory=False):
    p = ROOT
    for part in Path(path).parts[1:]:
        p /= part
        st = p.lstat()
        if st.st_uid or st.st_mode & 0o022 or stat.S_ISLNK(st.st_mode):
            raise ValueError
        if p != ROOT / path[1:] or directory:
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > 65536:
            raise ValueError
        with os.fdopen(os.open(p, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
            if not os.path.samestat(st, os.fstat(f.fileno())):
                raise ValueError
            return f.read(65537)
    return None


def valid_key(data, user):
    m = re.fullmatch(
        rb'from="([0-9.]+)",restrict,command="'
        + user.encode()
        + rb'-receiver" ssh-ed25519 ([A-Za-z0-9+/]+)\n',
        data,
    )
    if not m:
        return False
    ipaddress.IPv4Address(m[1].decode())
    blob = base64.b64decode(m[2], validate=True)
    return len(blob) == 51 and blob.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0 ")


def accounts(user, home, shell):
    def rows(name):
        return [line.split(":") for line in inspect("/etc/" + name).decode().splitlines()]

    users, groups = rows("passwd"), rows("group")
    u = [r for r in users if r[0] == user]
    g = [r for r in groups if r[0] == user]
    if g:
        gid = g[0][2]
        if (
            len(g) != 1
            or g[0][1] != "x"
            or g[0][3]
            or not 0 < int(gid) < 1000
            or any(r[0] != user and r[2] == gid for r in groups)
            or any(r[0] != user and r[3] == gid for r in users)
        ):
            raise ValueError
    if u:
        row = u[0]
        hashes = [r[1] for r in rows("shadow") if r[0] == user]
        if (
            len(u) != 1
            or not g
            or row[3] != gid
            or row[4:] != ["", home, shell]
            or row[1] != "x"
            or not 0 < int(row[2]) < 1000
            or sum(r[2] == row[2] for r in users) != 1
            or any(user in r[3].split(",") for r in groups)
            or len(hashes) != 1
            or not re.fullmatch("!+", hashes[0])
        ):
            raise ValueError
    return bool(u), bool(g)


def inventory():
    plan, missing, conflicts = {}, [], []
    for user, home, shell in (
        ("pveups", "/var/lib/pveups-host", "/usr/local/libexec/pveups-receiver"),
        ("pveups-lab", "/var/lib/pveups-lab-ssh", "/usr/local/libexec/pveups-lab-shell"),
    ):
        lab = user.endswith("-lab")
        rule = "/etc/sudoers.d/" + user
        ssh = home + "/.ssh"
        files = {
            rule: lambda b: b == f"{user} ALL=(root) NOPASSWD: /usr/bin/systemctl poweroff\n".encode() or (not lab and b == "pveups ALL=(root) NOPASSWD: /usr/bin/systemctl poweroff, /usr/bin/systemd-run --unit=pveups-guest-stop.service --collect --no-block /usr/bin/pvenode stopall --force-stop 0 --timeout 120, /usr/bin/pvesh get /nodes/localhost/qemu --output-format json, /usr/bin/pvesh get /nodes/localhost/lxc --output-format json, /usr/bin/pvesh get /cluster/status --output-format json, /usr/bin/pvesh get /cluster/ha/resources --output-format json\n".encode()),
            shell: lambda b: hashlib.sha256(b).hexdigest() in ({LAB} if lab else RECEIVERS),
            ssh + "/authorized_keys": lambda b: valid_key(b, user),
        }
        if not lab:
            files.update(
                {
                    "/run/pveups-host-armed": lambda b: b == b"armed\n",
                    "/etc/ssh/sshd_config.d/00-pveups.conf": lambda b: hashlib.sha256(b).hexdigest()
                    == MATCH,
                    home + "/authorized_keys": lambda b: valid_key(b, user),
                    home + "/.managed": lambda b: b
                    == (str(ipaddress.IPv4Address(b.decode().strip())) + "\n").encode(),
                }
            )
        start = len(conflicts)
        for path, check in files.items():
            try:
                data = inspect(path)
                if not check(data):
                    raise ValueError
                plan[path] = data
            except FileNotFoundError:
                missing.append(path)
            except (OSError, ValueError):
                conflicts.append(path)
        for path in (ssh, home):
            try:
                inspect(path, True)
                for child in (ROOT / path[1:]).iterdir():
                    name = path + "/" + child.name
                    if name not in files and name != ssh:
                        conflicts.append(name)
                plan[path] = None
            except FileNotFoundError:
                missing.append(path)
            except (OSError, ValueError):
                conflicts.append(path)
        try:
            u, g = accounts(user, home, shell)
            if (u or g) and (
                len(conflicts) != start or (not u and home not in plan and shell not in plan)
            ):
                raise ValueError
            for kind, found in (("user", u), ("group", g)):
                label = kind + " " + user
                if found:
                    plan[label] = (home, shell)
                else:
                    missing.append(label)
        except (OSError, ValueError, IndexError):
            conflicts.append("account/group " + user)
    return plan, missing, conflicts


def run(*args):
    try:
        return subprocess.run(args, timeout=30, stdin=subprocess.DEVNULL).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def report(label, items):
    print(label, ", ".join(repr(x) for x in items) or "none", flush=True)


def cleanup(confirm):
    # Never partially remove a v2 or previously migrated receiver. Its
    # permanent request identities and transaction evidence must survive.
    v2_paths = ("var/lib/pveups-host-v2", "var/lib/pveups-host-migration",
                "usr/local/libexec/pveups-receiver-v2-root")
    if any(os.path.lexists(ROOT / name) for name in v2_paths):
        print("Receiver v2 or migration evidence detected. No files removed. "
              "Use the reviewed receiver retirement procedure.", flush=True)
        return 1
    plan, missing, conflicts = inventory()
    report("Detected", plan)
    report("Missing", missing)
    report("Conflicts", conflicts)
    if plan and not confirm():
        report("Preserved", list(plan) + conflicts)
        return 1
    if inventory() != (plan, missing, conflicts):
        print("Inventory changed. Nothing removed. Inspect and retry.")
        return 1
    removed = []

    def priority(path):
        if path.startswith(("/etc/sudoers.d/", "/run/")):
            return 0
        if path.startswith(("user ", "group ")):
            return 2
        if plan[path] is None:
            return 3
        return 1

    for path in sorted(plan, key=priority):
        try:
            if path.startswith(("user ", "group ")):
                kind, user = path.split()
                u, g = accounts(user, *plan[path])
                if kind == "user":
                    if not u or not run("/usr/sbin/userdel", user):
                        raise ValueError
                elif u or (g and not run("/usr/sbin/groupdel", user)):
                    raise ValueError
            else:
                if inspect(path, plan[path] is None) != plan[path]:
                    raise ValueError
                p = ROOT / path[1:]
                if plan[path] is None:
                    p.rmdir()
                else:
                    p.unlink()
            removed.append(path)
        except (ValueError, OSError, IndexError):
            conflicts.append(path)
    if not run("/usr/sbin/visudo", "-c"):
        conflicts.append("sudoers validation")
    if not run("/usr/sbin/sshd", "-t"):
        conflicts.append("SSH validation")
    elif any(x.startswith("/etc/ssh/") for x in removed):
        if not run("/usr/bin/systemctl", "reload", "ssh.service"):
            conflicts.append("SSH reload")
    report("Removed", removed)
    report("Missing", missing)
    report("Preserved", conflicts)
    report("Conflicts requiring manual review", conflicts)
    return int(bool(conflicts))


def confirm():
    print("This revokes PVEUPS shutdown access on THIS host. Type REMOVE to proceed.", flush=True)
    with open("/dev/tty") as tty:
        return tty.readline().strip() == "REMOVE"


if __name__ == "__main__":
    if os.geteuid() != 0 or not os.access("/usr/bin/pveversion", os.X_OK):
        raise SystemExit("Run as root on Proxmox.")
    raise SystemExit(cleanup(confirm))
PY_CLEANUP
