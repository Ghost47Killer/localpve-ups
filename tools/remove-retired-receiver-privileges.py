"""Remove reviewed v2 privilege artifacts after permanent receiver retirement.

Trusted Proxmox console only. Keep account, forced shell, home marker, ledger,
retirement and migration evidence. No re-enrollment or power operations.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy

ROOT = Path(__file__).resolve().parents[1]
STATE = Path("/var/lib/pveups-host-v2")


def remove_privileges(c, verify, pre, archive, migration, generated, identity,
                      helper=Path("/usr/local/libexec/pveups-receiver-v2-root")):
    """Resume only the exact retired identity and ordered deletion plan."""
    with migration["maintenance_lock"](), archive["locked"](STATE, 0):
        if os.path.lexists(STATE/"reenrollment-generation-transition.json"):
            raise ValueError("Host generation transition needs exact recovery.")
        retired = json.loads(archive["private_bytes"](STATE / "retirement.json", 0))
        if (not isinstance(retired, dict)
                or set(retired) != {"schema", "identity", "key", "key_sha256", "phase"}
                or retired["schema"] != 1 or retired["phase"] != "retired"
                or retired["identity"] != identity):
            raise ValueError("Exact completed retirement required.")
        key = retired["key"].encode("ascii")
        if hashlib.sha256(key).hexdigest() != retired["key_sha256"]:
            raise ValueError("Retirement key evidence differs.")
        verify["check_key"](key, identity["source"], identity["key_pin"], pre["fingerprint"])
        read = pre["regular_bytes"]
        exact = verify["exact_file"]
        run = lambda args: verify["checked"](verify["local_runner"], args)
        plan_path = STATE / "privilege-removal.json"
        artifacts = [(c["RULE"], 0o440, generated["pveups-v2.sudoers"].encode()),
                     (helper, 0o755, generated["pveups-receiver-v2-root"].encode())]
        expected = dict(schema=1, identity=identity,
                        retirement_sha256=hashlib.sha256(archive["private_bytes"](
                            STATE / "retirement.json", 0)).hexdigest(),
                        artifacts={str(path): hashlib.sha256(data).hexdigest()
                                   for path, mode, data in artifacts})
        def guard():
            addresses = run(["/usr/sbin/ip", "-4", "-o", "addr", "show"])
            if identity["target"] not in {line.split()[3].split("/")[0]
                    for line in addresses.splitlines() if len(line.split()) >= 4}:
                raise ValueError("Target address not assigned here.")
            if pre["fingerprint"](read(Path("/etc/ssh/ssh_host_ed25519_key.pub"), 0).decode()) != identity["host_pin"]:
                raise ValueError("Host fingerprint differs.")
            for directory in (c["HB"], c["KEYDIR"]):
                verify["check_directory"](directory, 0o755)
            if set(c["HB"].iterdir()) != {c["KEYDIR"], c["HB"] / ".managed"} or list(c["KEYDIR"].iterdir()):
                raise ValueError("Unexpected home or authorization contents.")
            exact(c["HB"] / ".managed", 0o600, read, (identity["source"] + "\n").encode())
            exact(c["SHELL"], 0o755, read, generated["pveups-receiver"].encode())
            for path in (c["MATCH"], c["ARM"], Path("/etc/sudoers.d/pveups-v2"), c["AUTHKEY"]):
                verify["absent"](path)
            for path, mode, data in artifacts:
                pre["owned"](path.parent, 0, True)
            run(["/usr/sbin/sshd", "-t"])
            run(["/usr/sbin/visudo", "-c"])
            policy = run(["/usr/sbin/sshd", "-T", "-C",
                          f"user=pveups,host={identity['source']},addr={identity['source']},laddr={identity['target']},lport=22"])
            c["verify_ssh_policy"](policy.splitlines())
        def no_sudo():
            # Require sudo's explicit denial, not an arbitrary command failure.
            result = verify["local_runner"](["/usr/bin/sudo", "-n", "-l", "-U", "pveups"])
            if result.returncode != 1 or not re.search(
                    r"(?m)^User pveups is not allowed to run sudo on [^\r\n]+\.?\s*$",
                    result.stdout + "\n" + result.stderr):
                raise ValueError("Cannot establish that receiver sudo privileges are absent.")
        guard()
        if os.path.lexists(plan_path):
            plan = json.loads(archive["private_bytes"](plan_path, 0))
            if plan not in (dict(expected, phase="planned"), dict(expected, phase="removed")):
                raise ValueError("Existing removal plan differs.")
        else:
            verify["inspect_host"](identity["source"], identity["target"],
                                   identity["host_pin"], identity["key_pin"], revoked=True)
            plan = dict(expected, phase="planned")
            c["put"](plan_path, json.dumps(plan, sort_keys=True) + "\n", 0o600)
            archive["sync"](STATE)
        present = [os.path.lexists(path) for path, _, _ in artifacts]
        if present == [True, False] or (plan["phase"] == "removed" and any(present)):
            raise ValueError("Unexpected artifact restoration or deletion order.")
        for path, mode, data in artifacts:
            if os.path.lexists(path):
                exact(path, mode, read, data)
        migration["drain"](run)
        guard()
        for index, (path, mode, data) in enumerate(artifacts):
            if index == 1:
                no_sudo()
            if os.path.lexists(path):
                exact(path, mode, read, data)
                path.unlink()
                archive["sync"](path.parent)
            verify["absent"](path)
            run(["/usr/sbin/visudo", "-c"])
        no_sudo()
        guard()
        migration["drain"](run)
        c["put"](plan_path, json.dumps(dict(expected, phase="removed"), sort_keys=True) + "\n", 0o600)
        archive["sync"](STATE)
        return dict(status="privilege_artifacts_removed", ledger_preserved=True,
                    account_retained=True, forced_shell_retained=True,
                    enrollment_allowed=False, physical_poweroff_verified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "target", "host-fingerprint", "controller-key-fingerprint"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--confirm-controller-removed", action="store_true", required=True)
    parser.add_argument("--confirm-remote-idle", action="store_true", required=True)
    parser.add_argument("--confirm-retired-privilege-removal", action="store_true", required=True)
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
        result = remove_privileges(c,
            runpy.run_path(str(ROOT / "tools/verify-receiver-v2.py")),
            runpy.run_path(str(ROOT / "tools/preflight-receiver-v2.py")),
            runpy.run_path(str(ROOT / "tools/archive-receiver-ledger.py")),
            runpy.run_path(str(ROOT / "tools/host-receiver-migration.py")),
            runpy.run_path(str(ROOT / "tools/build-receiver-v2.py"))["artifacts"](), identity)
    except Exception:
        parser.exit(1, "Privilege removal refused or interrupted. Preserve retirement and ledger evidence; inspect trusted console before resuming.\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
