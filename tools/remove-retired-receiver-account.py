"""Remove a retired receiver's dedicated account and shell, retaining its tombstone.

Only after exact v2 privilege removal. Preserve the original root-owned home
marker, empty key directory, retirement and request/migration ledgers. The
tombstone deliberately blocks legacy enrollment. No power or reactivation.
"""
import argparse
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import runpy

ROOT = Path(__file__).resolve().parents[1]
STATE = Path("/var/lib/pveups-host-v2")
USER = "pveups"


def local_account(c, expected=None):
    """Require a unique local locked system user and dedicated private group."""
    def rows(name):
        return [line.split(":") for line in (Path("/etc") / name).read_text().splitlines()]
    users, groups, shadows, gshadows = (rows(name) for name in ("passwd", "group", "shadow", "gshadow"))
    u = [x for x in users if x[0] == USER]
    g = [x for x in groups if x[0] == USER]
    s = [x for x in shadows if x[0] == USER]
    gs = [x for x in gshadows if x[0] == USER]
    if any(len(x) > 1 for x in (u, g, s, gs)):
        raise ValueError("Duplicate receiver account records.")
    try:
        nu = pwd.getpwnam(USER)
    except KeyError:
        nu = None
    try:
        ng = grp.getgrnam(USER)
    except KeyError:
        ng = None
    if bool(u) != bool(nu) or bool(g) != bool(ng):
        raise ValueError("Local and NSS account inventories differ.")
    if bool(u) != bool(s) or bool(g) != bool(gs):
        raise ValueError("Orphaned account credential records.")
    uid, gid = None, None
    if g:
        row = g[0]
        gid = int(row[2])
        if (len(row) != 4 or row[1] != "x" or row[3] != "" or not 0 < gid < 1000
                or ng.gr_gid != gid or ng.gr_mem
                or len(gs[0]) != 4 or not re.fullmatch(r"[!*]+", gs[0][1])
                or gs[0][2:] != ["", ""]
                or sum(int(x[2]) == gid for x in groups) != 1
                or any(x[0] != USER and int(x[3]) == gid for x in users)
                or any(x[0] != USER and USER in x[3].split(",") for x in groups)):
            raise ValueError("Receiver group is not exclusively dedicated.")
    if u:
        row = u[0]
        uid = int(row[2])
        if (len(row) != 7 or row[1] != "x" or not 0 < uid < 1000 or gid is None
                or int(row[3]) != gid or row[4:] != ["", str(c["HB"]), str(c["SHELL"])]
                or nu.pw_uid != uid or nu.pw_gid != gid or nu.pw_dir != str(c["HB"])
                or nu.pw_shell != str(c["SHELL"]) or os.getgrouplist(USER, gid) != [gid]
                or not re.fullmatch(r"!+", s[0][1])
                or sum(int(x[2]) == uid for x in users) != 1):
            raise ValueError("Receiver account differs from the dedicated locked account.")
    if expected is not None:
        old_uid, old_gid = expected["uid"], expected["gid"]
        if ((uid is not None and uid != old_uid) or (gid is not None and gid != old_gid)
                or any(x[0] != USER and (int(x[2]) == old_uid or int(x[3]) == old_gid) for x in users)
                or any(x[0] != USER and int(x[2]) == old_gid for x in groups)
                or any(x.pw_name != USER and (x.pw_uid == old_uid or x.pw_gid == old_gid) for x in pwd.getpwall())
                or any(x.gr_name != USER and x.gr_gid == old_gid for x in grp.getgrall())):
            raise ValueError("Receiver numeric identity was changed or reused.")
    return dict(uid=uid, gid=gid)


def remove_account(c, verify, pre, archive, migration, generated, identity,
                   account=local_account, helper=Path("/usr/local/libexec/pveups-receiver-v2-root")):
    with migration["maintenance_lock"](), archive["locked"](STATE, 0):
        if os.path.lexists(STATE/"reenrollment-generation-transition.json"):
            raise ValueError("Host generation transition needs exact recovery.")
        retirement_raw = archive["private_bytes"](STATE / "retirement.json", 0)
        retired = json.loads(retirement_raw)
        key = retired["key"].encode("ascii")
        if (set(retired) != {"schema", "identity", "key", "key_sha256", "phase"}
                or retired["schema"] != 1 or retired["phase"] != "retired"
                or retired["identity"] != identity
                or retired["key_sha256"] != hashlib.sha256(key).hexdigest()):
            raise ValueError("Completed matching retirement required.")
        verify["check_key"](key, identity["source"], identity["key_pin"], pre["fingerprint"])
        privilege_raw = archive["private_bytes"](STATE / "privilege-removal.json", 0)
        digest = lambda raw: hashlib.sha256(raw).hexdigest()
        expected_privilege = dict(schema=1, identity=identity, phase="removed",
            retirement_sha256=digest(retirement_raw),
            artifacts={str(c["RULE"]): digest(generated["pveups-v2.sudoers"].encode()),
                       str(helper): digest(generated["pveups-receiver-v2-root"].encode())})
        if json.loads(privilege_raw) != expected_privilege:
            raise ValueError("Completed matching privilege removal required.")
        run = lambda args: verify["checked"](verify["local_runner"], args)
        shell = generated["pveups-receiver"].encode()
        read = pre["regular_bytes"]
        exact = verify["exact_file"]
        marker = STATE / "account-removal.json"
        binding = dict(schema=1, identity=identity, retirement_sha256=digest(retirement_raw),
                       privilege_sha256=digest(privilege_raw), shell_sha256=digest(shell))
        def guard():
            addresses = run(["/usr/sbin/ip", "-4", "-o", "addr", "show"])
            if identity["target"] not in {line.split()[3].split("/")[0]
                    for line in addresses.splitlines() if len(line.split()) >= 4}:
                raise ValueError("Target address not assigned here.")
            if pre["fingerprint"](read(Path("/etc/ssh/ssh_host_ed25519_key.pub"), 0).decode()) != identity["host_pin"]:
                raise ValueError("Host fingerprint differs.")
            for path in (c["RULE"], helper, c["MATCH"], c["ARM"], c["AUTHKEY"],
                         Path("/etc/sudoers.d/pveups-v2")):
                verify["absent"](path)
            for directory in (c["HB"], c["KEYDIR"]):
                verify["check_directory"](directory, 0o755)
            if set(c["HB"].iterdir()) != {c["KEYDIR"], c["HB"] / ".managed"} or list(c["KEYDIR"].iterdir()):
                raise ValueError("Tombstone contents changed.")
            exact(c["HB"] / ".managed", 0o600, read, (identity["source"] + "\n").encode())
            pre["owned"](c["SHELL"].parent, 0, True)
            if os.path.lexists(c["SHELL"]):
                exact(c["SHELL"], 0o755, read, shell)
            run(["/usr/sbin/sshd", "-t"])
            run(["/usr/sbin/visudo", "-c"])
        def deny_sudo():
            result = verify["local_runner"](["/usr/bin/sudo", "-n", "-l", "-U", USER])
            if result.returncode != 1 or not re.search(
                    r"(?m)^User pveups is not allowed to run sudo on [^\r\n]+\.?\s*$",
                    result.stdout + "\n" + result.stderr):
                raise ValueError("Cannot verify absence of effective sudo permission.")
        guard()
        if os.path.lexists(marker):
            plan = json.loads(archive["private_bytes"](marker, 0))
            if (set(plan) != set(binding) | {"uid", "gid", "phase"}
                    or any(plan[k] != v for k, v in binding.items())
                    or plan["phase"] not in ("planned", "removed")
                    or any(type(plan[k]) is not int or not 0 < plan[k] < 1000 for k in ("uid", "gid"))):
                raise ValueError("Existing account removal plan differs.")
        else:
            initial = account(c)
            if initial["uid"] is None or initial["gid"] is None or not os.path.lexists(c["SHELL"]):
                raise ValueError("Initial retired account layout incomplete.")
            deny_sudo()
            plan = dict(binding, **initial, phase="planned")
            account(c, plan)
            c["put"](marker, json.dumps(plan, sort_keys=True) + "\n", 0o600)
        present = account(c, plan)
        if ((present["uid"] is not None or present["gid"] is not None) and not os.path.lexists(c["SHELL"])
                or plan["phase"] == "removed" and (any(v is not None for v in present.values()) or os.path.lexists(c["SHELL"]))):
            raise ValueError("Unexpected restoration or removal order.")
        migration["drain"](run, uid=plan["uid"])
        guard()
        present = account(c, plan)
        if present["uid"] is not None:
            deny_sudo()
            run(["/usr/sbin/userdel", USER])  # No -r, force, or arbitrary account.
        present = account(c, plan)
        if present["uid"] is not None:
            raise ValueError("Receiver account still exists.")
        if present["gid"] is not None:
            run(["/usr/sbin/groupdel", USER])
        if any(v is not None for v in account(c, plan).values()):
            raise ValueError("Receiver group still exists.")
        guard()
        if os.path.lexists(c["SHELL"]):
            exact(c["SHELL"], 0o755, read, shell)
            c["SHELL"].unlink()
            archive["sync"](c["SHELL"].parent)
        verify["absent"](c["SHELL"])
        migration["drain"](run, uid=plan["uid"])
        guard()
        if any(v is not None for v in account(c, plan).values()):
            raise ValueError("Receiver identity unexpectedly restored.")
        c["put"](marker, json.dumps(dict(plan, phase="removed"), sort_keys=True) + "\n", 0o600)
        return dict(status="retired_account_removed", ledger_preserved=True,
                    enrollment_tombstone_retained=True, enrollment_allowed=False,
                    physical_poweroff_verified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "target", "host-fingerprint", "controller-key-fingerprint"):
        parser.add_argument("--" + name, required=True)
    for name in ("controller-removed", "remote-idle", "retired-account-removal"):
        parser.add_argument("--confirm-" + name, action="store_true", required=True)
    args = parser.parse_args()
    c = runpy.run_path(str(ROOT / "src/pveups.py"))
    c["root"]()
    c["host_only"]()
    for pin in (args.host_fingerprint, args.controller_key_fingerprint):
        if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", pin):
            parser.error("Use independently verified Ed25519 fingerprints.")
    identity = dict(source=c["ip"](args.source), target=c["ip"](args.target),
                    host_pin=args.host_fingerprint, key_pin=args.controller_key_fingerprint)
    try:
        result = remove_account(c,
            runpy.run_path(str(ROOT / "tools/verify-receiver-v2.py")),
            runpy.run_path(str(ROOT / "tools/preflight-receiver-v2.py")),
            runpy.run_path(str(ROOT / "tools/archive-receiver-ledger.py")),
            runpy.run_path(str(ROOT / "tools/host-receiver-migration.py")),
            runpy.run_path(str(ROOT / "tools/build-receiver-v2.py"))["artifacts"](), identity)
    except Exception:
        parser.exit(1, "Account removal refused or interrupted. Preserve the tombstone and ledger; inspect trusted console.\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
