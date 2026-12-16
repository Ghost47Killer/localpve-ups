"""Stage a new v2 enrollment on a fully retired Proxmox receiver.

No authorized key publication, controller mutation, or power command.
Trusted host console, matching reviewed checkout and disarmed controller only.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import sys

ROOT = Path(__file__).resolve().parents[1]
STATE = Path("/var/lib/pveups-host-v2")


def stage(c, verify, pre, archive, migration, generated, protocol, account,
          new, helper=Path("/usr/local/libexec/pveups-receiver-v2-root")):
    digest = lambda raw: hashlib.sha256(raw).hexdigest()
    if (not isinstance(new, dict) or set(new) != {"source", "target", "host_pin", "key_pin", "public_key", "enrollment"}
            or not re.fullmatch(r"[0-9a-f]{32}", new["enrollment"])
            or not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}", new["public_key"])):
        raise ValueError("Invalid fresh enrollment identity.")
    if any(c["ip"](new[k]) != new[k] for k in ("source", "target")) or new["source"] == new["target"]:
        raise ValueError("Invalid enrollment addresses.")
    for k in ("host_pin", "key_pin"):
        if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", new[k]):
            raise ValueError("Invalid enrollment fingerprint.")
    auth = f'from="{new["source"]}",restrict,command="pveups-receiver" {new["public_key"]}\n'.encode()
    verify["check_key"](auth, new["source"], new["key_pin"], pre["fingerprint"])
    with migration["maintenance_lock"](), archive["locked"](STATE, 0):
        read = pre["regular_bytes"]
        exact = verify["exact_file"]
        run = lambda args: verify["checked"](verify["local_runner"], args)
        retirement = archive["private_bytes"](STATE / "retirement.json", 0)
        old = json.loads(retirement)
        identity = old["identity"]
        key = old["key"].encode("ascii")
        if (set(old) != {"schema", "identity", "key", "key_sha256", "phase"}
                or old["schema"] != 1 or old["phase"] != "retired"
                or set(identity) != {"source", "target", "host_pin", "key_pin"}
                or digest(key) != old["key_sha256"]
                or any(new[k] != identity[k] for k in ("source", "target", "host_pin"))
                or new["key_pin"] == identity["key_pin"]):
            raise ValueError("Retirement mismatch or reused controller key.")
        verify["check_key"](key, identity["source"], identity["key_pin"], pre["fingerprint"])
        privilege = archive["private_bytes"](STATE / "privilege-removal.json", 0)
        if json.loads(privilege) != dict(schema=1, identity=identity, phase="removed",
                retirement_sha256=digest(retirement),
                artifacts={str(c["RULE"]): digest(generated["pveups-v2.sudoers"].encode()),
                           str(helper): digest(generated["pveups-receiver-v2-root"].encode())}):
            raise ValueError("Completed privilege removal required.")
        removal = archive["private_bytes"](STATE / "account-removal.json", 0)
        previous = json.loads(removal)
        if (set(previous) != {"schema", "identity", "phase", "retirement_sha256",
                             "privilege_sha256", "shell_sha256", "uid", "gid"}
                or previous["schema"] != 1 or previous["phase"] != "removed"
                or previous["identity"] != identity
                or previous["retirement_sha256"] != digest(retirement)
                or previous["privilege_sha256"] != digest(privilege)
                or previous["shell_sha256"] != digest(generated["pveups-receiver"].encode())
                or any(type(previous[k]) is not int or not 0 < previous[k] < 1000 for k in ("uid", "gid"))):
            raise ValueError("Completed matching account removal required.")
        # Missing ledger is ambiguous (never used versus lost); no automatic reset.
        ledger_path = STATE / "requests.json"
        def ledger_digest():
            raw = archive["private_bytes"](ledger_path, 0, protocol["MAX_STATE"])
            records, retired = protocol["read_ledger_state"](ledger_path, 0)
            summary = protocol["ledger_summary"](records, retired)
            if summary["unresolved"] or summary["full"] or summary["retired_remaining"] == 0:
                raise ValueError("Receiver ledger requires independent reconciliation.")
            return digest(raw)
        binding = dict(schema=1, enrollment=new, account_removal_sha256=digest(removal),
                       ledger_sha256=ledger_digest(), uid=previous["uid"], gid=previous["gid"])
        artifacts = [(c["SHELL"], 0o755, generated["pveups-receiver"]),
                     (helper, 0o755, generated["pveups-receiver-v2-root"]),
                     (c["RULE"], 0o440, generated["pveups-v2.sudoers"])]
        plan_path = STATE / "reenrollment-stage.json"
        def guard():
            addresses = run(["/usr/sbin/ip", "-4", "-o", "addr", "show"])
            if new["target"] not in {line.split()[3].split("/")[0]
                    for line in addresses.splitlines() if len(line.split()) >= 4}:
                raise ValueError("Target address not assigned here.")
            if pre["fingerprint"](read(Path("/etc/ssh/ssh_host_ed25519_key.pub"), 0).decode()) != new["host_pin"]:
                raise ValueError("Host fingerprint differs.")
            for path in (c["AUTHKEY"], c["MATCH"], c["ARM"], Path("/etc/sudoers.d/pveups-v2")):
                verify["absent"](path)
            for directory in (c["HB"], c["KEYDIR"]):
                verify["check_directory"](directory, 0o755)
            if set(c["HB"].iterdir()) != {c["KEYDIR"], c["HB"] / ".managed"} or list(c["KEYDIR"].iterdir()):
                raise ValueError("Enrollment tombstone differs.")
            exact(c["HB"] / ".managed", 0o600, read, (new["source"] + "\n").encode())
            for path, mode, value in artifacts:
                pre["owned"](path.parent, 0, True)
                if os.path.lexists(path):
                    exact(path, mode, read, value.encode())
            if ledger_digest() != binding["ledger_sha256"]:
                raise ValueError("Ledger changed during staging.")
            run(["/usr/sbin/sshd", "-t"])
            run(["/usr/sbin/visudo", "-c"])
        def ssh_policy():
            effective = run(["/usr/sbin/sshd", "-T", "-C",
                    f"user=pveups,host={new['source']},addr={new['source']},laddr={new['target']},lport=22"])
            c["verify_ssh_policy"](effective.splitlines())
        def put_artifact(index):
            path, mode, value = artifacts[index]
            if not os.path.lexists(path):
                c["put"](path, value, mode)
            exact(path, mode, read, value.encode())
        guard()
        initial = account(c, previous)
        present = [os.path.lexists(path) for path, _, _ in artifacts]
        if os.path.lexists(plan_path):
            plan = json.loads(archive["private_bytes"](plan_path, 0))
            if plan not in (dict(binding, phase="planned"), dict(binding, phase="staged")):
                raise ValueError("Existing stage plan differs; no enrollment replacement.")
            if plan["phase"] == "staged" and (not all(present) or any(v is None for v in initial.values())):
                raise ValueError("Staged enrollment artifacts unexpectedly missing.")
        else:
            if any(present) or any(v is not None for v in initial.values()):
                raise ValueError("Retired layout must be empty of executable and account artifacts.")
            migration["drain"](run, uid=previous["uid"])
            plan = dict(binding, phase="planned")
            c["put"](plan_path, json.dumps(plan, sort_keys=True) + "\n", 0o600)
        if ((initial["gid"] is not None and not present[0])
                or (present[1] and (not present[0] or initial["uid"] is None))
                or (present[2] and not present[1])):
            raise ValueError("Unexpected staged artifact order.")
        guard()
        migration["drain"](run, uid=previous["uid"])
        put_artifact(0)
        current = account(c, previous)
        if current["gid"] is None:
            run(["/usr/sbin/groupadd", "--system", "--gid", str(previous["gid"]), "pveups"])
        current = account(c, previous)
        if current["uid"] is None:
            run(["/usr/sbin/useradd", "--system", "--uid", str(previous["uid"]),
                 "--gid", str(previous["gid"]), "--no-create-home", "--home-dir", str(c["HB"]),
                 "--shell", str(c["SHELL"]), "--password", "!", "pveups"])
        if account(c, previous) != dict(uid=previous["uid"], gid=previous["gid"]):
            raise ValueError("Staged account identity differs.")
        ssh_policy()
        if not os.path.lexists(c["RULE"]):
            result = verify["local_runner"](["/usr/bin/sudo", "-n", "-l", "-U", "pveups"])
            if result.returncode != 1 or not re.search(
                    r"(?m)^User pveups is not allowed to run sudo on [^\r\n]+\.?\s*$",
                    result.stdout + "\n" + result.stderr):
                raise ValueError("Unexpected pre-existing sudo permission.")
        put_artifact(1)
        put_artifact(2)
        guard()
        verified = verify["inspect_host"](new["source"], new["target"], new["host_pin"], new["key_pin"], revoked=True)
        if verified["ledger_unresolved"]:
            raise ValueError("Unresolved ledger.")
        migration["drain"](run, uid=previous["uid"])
        guard()
        c["put"](plan_path, json.dumps(dict(binding, phase="staged"), sort_keys=True) + "\n", 0o600)
        return dict(status="staged_key_absent", enrollment=new["enrollment"], key_pin=new["key_pin"],
                    ledger_sha256=binding["ledger_sha256"], shutdown_access_enabled=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-controller-disarmed", action="store_true", required=True)
    parser.add_argument("--confirm-fresh-controller-key", action="store_true", required=True)
    parser.add_argument("--confirm-remote-idle", action="store_true", required=True)
    parser.parse_args()
    c = runpy.run_path(str(ROOT / "src/pveups.py"))
    c["root"]()
    c["host_only"]()
    try:
        new = runpy.run_path(str(ROOT / "tools/receiver-maintenance-ticket.py"))["read_input"](sys.stdin)
        result = stage(c, runpy.run_path(str(ROOT / "tools/verify-receiver-v2.py")),
            runpy.run_path(str(ROOT / "tools/preflight-receiver-v2.py")),
            runpy.run_path(str(ROOT / "tools/archive-receiver-ledger.py")),
            runpy.run_path(str(ROOT / "tools/host-receiver-migration.py")),
            runpy.run_path(str(ROOT / "tools/build-receiver-v2.py"))["artifacts"](),
            runpy.run_path(str(ROOT / "src/pveups_modules/receiver_protocol.py")),
            runpy.run_path(str(ROOT / "tools/remove-retired-receiver-account.py"))["local_account"], new)
    except Exception:
        parser.exit(1, "Enrollment staging refused or interrupted. Preserve all evidence and keep the key unpublished.\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
