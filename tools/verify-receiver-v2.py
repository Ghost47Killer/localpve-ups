"""Read-only v2 host inspection. No install, SSH connection or power request.

Run from an independently reviewed checkout on the Proxmox console. A PASS
describes observed local configuration only, not controller maintenance,
absence of an in-flight root operation, or end-to-end SSH acceptance.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import runpy
import stat
import subprocess

ROOT = Path(__file__).resolve().parents[1]
HELPER = "/usr/local/libexec/pveups-receiver-v2-root"
SUDO = "/usr/bin/sudo"
SSHD = "/usr/sbin/sshd"
VISUDO = "/usr/sbin/visudo"
USER = "pveups"


class VerificationRefused(ValueError):
    pass


def exact_listing(listing, expected):
    """Accept only the reviewed root/NOPASSWD command inventory in C locale."""
    header = "may run the following commands"
    if not isinstance(listing, str) or listing.count(header) != 1:
        raise VerificationRefused("Missing or ambiguous effective sudo inventory.")
    body = listing.split(header, 1)[1]
    if ":" not in body:
        raise VerificationRefused("Missing sudo listing delimiter.")
    body = body.split(":", 1)[1].strip()
    prefix = "(root) NOPASSWD:"
    if not body.startswith(prefix):
        raise VerificationRefused("Unexpected sudo run-as or authentication policy.")
    entries = [re.sub(r"^\(root\)\s+NOPASSWD:\s*", "", part.strip())
               for part in re.split(r",\s*|\n\s*", body[len(prefix):].strip())]
    if entries != list(expected):
        raise VerificationRefused("Effective sudo inventory differs from exact reviewed commands.")


def sudo_query(runner, arguments, allowed):
    # All probes use sudo's list mode. Even the negative power-related
    # permission probes NEVER execute the command under test.
    command = [SUDO, "-n", "-l", "-U", USER, "--", *arguments]
    result = runner(command)
    if result.returncode != (0 if allowed else 1):
        raise VerificationRefused("Unexpected sudo permission query result.")


def verify_sudo(runner, legacy, version=2):
    if len(legacy) != 6 or legacy[0] != "/usr/bin/systemctl poweroff" or not legacy[1].startswith("/usr/bin/systemd-run "):
        raise VerificationRefused("Unreviewed legacy command inventory.")
    if version not in (1, 2):
        raise VerificationRefused("Unexpected receiver version.")
    expected = [HELPER + ' ""', *legacy[2:]] if version == 2 else list(legacy)
    if runner([VISUDO, "-c"]).returncode != 0:
        raise VerificationRefused("Invalid system sudoers configuration.")
    listing = runner([SUDO, "-n", "-l", "-U", USER])
    if listing.returncode != 0:
        raise VerificationRefused("Cannot inspect effective sudo permissions.")
    exact_listing(listing.stdout, expected)
    sudo_query(runner, [HELPER], version == 2)
    for command in (legacy[2:] if version == 2 else legacy):
        sudo_query(runner, command.split(), True)
    denied = [
        [HELPER, "unexpected-argument"],
        *([command.split() for command in legacy[:2]] if version == 2 else []),
        ["/usr/bin/systemctl", "reboot"],
        ["/usr/bin/systemctl", "poweroff", "--force"],
        ["/bin/sh"],
        ["/usr/bin/pvecm", "expected", "1"],
        ["/usr/bin/pvenode", "stopall", "--force-stop", "1"],
        ["/usr/bin/pvesh", "create", "/nodes/localhost/stopall"],
    ]
    for command in denied:
        sudo_query(runner, command, False)
    # Confirm the effective inventory again; do not treat a failed sudo
    # invocation alone as evidence that a privilege is safely denied.
    listing = runner([SUDO, "-n", "-l", "-U", USER])
    if listing.returncode != 0:
        raise VerificationRefused("Cannot recheck effective sudo permissions.")
    exact_listing(listing.stdout, expected)


def check_key(raw, source, key_pin, fingerprint):
    pattern = rf'from="{re.escape(source)}",restrict,command="pveups-receiver" (ssh-ed25519 [A-Za-z0-9+/]+={{0,2}})(?: [^\r\n]*)?\n'
    match = re.fullmatch(pattern, raw.decode("ascii"))
    if not match or fingerprint(match[1]) != key_pin:
        raise VerificationRefused("Restricted controller key or fingerprint differs.")


def check_directory(path, mode):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != mode:
        raise VerificationRefused("Unexpected managed directory ownership or mode.")


def exact_file(path, mode, reader, expected=None):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != mode:
        raise VerificationRefused("Unexpected managed file ownership or mode.")
    data = reader(path, 0)
    if expected is not None and data != expected:
        raise VerificationRefused("Installed artifact differs from reviewed bytes.")
    return data


def absent(path):
    if os.path.lexists(path):
        raise VerificationRefused("Unexpected additional enrollment or privilege artifact.")


def local_runner(command):
    # Fixed executables, no shell, no caller-controlled environment.
    return subprocess.run(command, capture_output=True, text=True, timeout=15,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
                          check=False, stdin=subprocess.DEVNULL)


def checked(runner, command):
    result = runner(command)
    if result.returncode != 0:
        raise VerificationRefused("Read-only host inspection failed.")
    return result.stdout.strip()


def inspect_host(source, target, host_pin, key_pin, *, revoked, version=2):
    c = runpy.run_path(str(ROOT / "src/pveups.py"))
    c["root"]()
    c["host_only"]()
    source, target = str(ipaddress.IPv4Address(source)), str(ipaddress.IPv4Address(target))
    if source == target:
        raise VerificationRefused("Controller and receiver addresses must differ.")
    pre = runpy.run_path(str(ROOT / "tools/preflight-receiver-v2.py"))
    read = pre["regular_bytes"]
    fingerprint = pre["fingerprint"]
    g = runpy.run_path(str(ROOT / "tools/build-receiver-v2.py"))
    generated = g["artifacts"]()
    protocol = runpy.run_path(str(ROOT / "src/pveups_modules/receiver_protocol.py"))
    addresses = checked(local_runner, ["/usr/sbin/ip", "-4", "-o", "addr", "show"])
    if target not in {line.split()[3].split("/")[0] for line in addresses.splitlines() if len(line.split()) >= 4}:
        raise VerificationRefused("Target address is not assigned here.")
    if fingerprint(read(Path("/etc/ssh/ssh_host_ed25519_key.pub"), 0).decode()) != host_pin:
        raise VerificationRefused("Pinned host identity differs.")
    home, keys, auth = c["HB"], c["KEYDIR"], c["AUTHKEY"]
    marker = home / ".managed"
    for directory in (home, keys):
        check_directory(directory, 0o755)
    if set(home.iterdir()) != {keys, marker} or set(keys.iterdir()) != (set() if revoked else {auth}):
        raise VerificationRefused("Unexpected enrollment directory contents.")
    exact_file(marker, 0o600, read, (source + "\n").encode())
    if revoked:
        absent(auth)
    else:
        check_key(exact_file(auth, 0o644, read), source, key_pin, fingerprint)
    for p in (c["MATCH"], c["ARM"], Path("/etc/sudoers.d/pveups-v2")):
        absent(p)
    for directory in (c["SHELL"].parent, c["RULE"].parent):
        pre["owned"](directory, 0, True)
    if version == 2:
        for path, mode, name in (
            (c["SHELL"], 0o755, "pveups-receiver"),
            (c["RULE"], 0o440, "pveups-v2.sudoers"),
            (Path(HELPER), 0o755, "pveups-receiver-v2-root"),
        ):
            exact_file(path, mode, read, generated[name].encode())
    elif version == 1:
        exact_file(c["SHELL"], 0o755, read, c["RECEIVER"].encode())
        exact_file(c["RULE"], 0o440, read, c["SUDO_RULE"].encode())
        absent(Path(HELPER))
    else:
        raise VerificationRefused("Unknown receiver protocol.")
    ledger = Path("/var/lib/pveups-host-v2")
    records, retired = {}, set()
    if version == 2 or os.path.lexists(ledger):
        check_directory(ledger, 0o700)
        # V1 rollback may retain an incomplete, never-enabled staging
        # directory. V2 access/diagnostics must require the actual ledger.
        records, retired = protocol["read_ledger_state"](ledger / "requests.json", 0,
                                                        allow_missing=version == 1)
        if os.path.lexists(ledger / "requests.lock"):
            exact_file(ledger / "requests.lock", 0o600, read)
    checked(local_runner, [SSHD, "-t"])
    effective = checked(local_runner, [SSHD, "-T", "-C",
                        f"user={USER},host={source},addr={source},laddr={target},lport=22"])
    c["verify_ssh_policy"](effective.splitlines())
    account = pwd.getpwnam(USER)
    if (account.pw_uid == 0 or account.pw_shell != str(c["SHELL"]) or account.pw_dir != str(home)
            or os.getgrouplist(USER, account.pw_gid) != [account.pw_gid]):
        raise VerificationRefused("Unexpected receiver account or group membership.")
    shadow = [line.split(":")[1] for line in Path("/etc/shadow").read_text().splitlines()
              if line.split(":", 1)[0] == USER]
    if len(shadow) != 1 or not shadow[0].startswith("!"):
        raise VerificationRefused("Receiver password is not locked.")
    verify_sudo(local_runner, c["SUDO_COMMANDS"], version)
    checked(local_runner, ["/bin/sh", "-n", str(c["SHELL"])])
    if checked(local_runner, ["/usr/bin/timedatectl", "show", "-p", "NTPSynchronized", "--value"]) != "yes":
        raise VerificationRefused("Host clock synchronization not confirmed.")
    return {
        "status": "local_policy_verified",
        "access": "revoked" if revoked else "restricted_key_present",
        "artifact_sha256": {name: hashlib.sha256(data.encode()).hexdigest()
                            for name, data in generated.items()},
        "ledger_records": len(records),
        "ledger_unresolved": sum(r["state"] != "accepted" for r in records.values()),
        "ledger_capacity": protocol["ledger_summary"](records, retired),
        "clock_synchronized": True,
        "migration_authorized": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "target", "host-fingerprint", "controller-key-fingerprint"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--access", choices=("revoked", "enabled"), required=True)
    args = parser.parse_args()
    try:
        for pin in (args.host_fingerprint, args.controller_key_fingerprint):
            if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", pin):
                raise VerificationRefused("Expected independently reviewed Ed25519 fingerprint.")
        print(json.dumps(inspect_host(args.source, args.target, args.host_fingerprint,
                                      args.controller_key_fingerprint, revoked=args.access == "revoked"),
                         sort_keys=True, indent=2))
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
        parser.exit(1, "Local receiver verification refused: " + str(exc) + "\n")


if __name__ == "__main__":
    main()
