"""Read-only verifier contracts with inert command responses; no real sudo."""
import base64
import runpy
import subprocess
import unittest

v = runpy.run_path("tools/verify-receiver-v2.py")
c = runpy.run_path("src/pveups.py")
pre = runpy.run_path("tools/preflight-receiver-v2.py")
legacy = c["SUDO_COMMANDS"]
helper = v["HELPER"]
expected = [helper + ' ""', *legacy[2:]]
Refused = v["VerificationRefused"]


def listing(commands):
    return "User pveups may run the following commands on fixture:\n    (root) NOPASSWD: " + ", ".join(commands)


class Runner:
    def __init__(self, commands=expected, unexpected=None, fail=None):
        self.commands = commands
        self.unexpected = unexpected
        self.fail = fail
        self.calls = []

    def __call__(self, argv):
        self.calls.append(argv)
        if argv == [v["VISUDO"], "-c"]:
            return subprocess.CompletedProcess(argv, 0, "", "")
        assert argv[:5] == [v["SUDO"], "-n", "-l", "-U", "pveups"]
        if len(argv) == 5:
            return subprocess.CompletedProcess(argv, 0, listing(self.commands), "")
        assert argv[5] == "--"
        command = argv[6:]
        allowed = [[helper], *[x.split() for x in legacy[2:]]]
        rc = 0 if command in allowed or command == self.unexpected else 1
        if command == self.fail:
            rc = 2
        return subprocess.CompletedProcess(argv, rc, "", "")


class Tests(unittest.TestCase):
    def test_exact_policy_all_probes_are_listing_only(self):
        r = Runner()
        v["verify_sudo"](r, legacy)
        self.assertEqual(r.calls.count([v["SUDO"], "-n", "-l", "-U", "pveups"]), 2)
        self.assertIn([v["SUDO"], "-n", "-l", "-U", "pveups", "--", helper], r.calls)
        self.assertIn([v["SUDO"], "-n", "-l", "-U", "pveups", "--", helper, "unexpected-argument"], r.calls)

    def test_reject_broad_legacy_and_missing_permissions(self):
        for commands in ([*expected, "ALL"], [helper, *expected[1:]], [*expected, legacy[0]], expected[:-1]):
            with self.subTest(commands=commands), self.assertRaises(Refused):
                v["verify_sudo"](Runner(commands), legacy)

    def test_reject_runas_and_authentication_changes(self):
        for prefix in ("(ALL) NOPASSWD:", "(root) PASSWD:", "(root) NOPASSWD: SETENV:"):
            with self.subTest(prefix=prefix), self.assertRaises(Refused):
                v["exact_listing"](listing(expected).replace("(root) NOPASSWD:", prefix), expected)

    def test_split_listing_and_repeat_prefix(self):
        v["exact_listing"]("User pveups may run the following commands on fixture:\n" +
                           "\n".join("    (root) NOPASSWD: " + item for item in expected), expected)

    def test_negative_probe_unexpected_allow(self):
        for command in ([helper, "unexpected-argument"], legacy[0].split(), ["/bin/sh"]):
            with self.subTest(command=command), self.assertRaises(Refused):
                v["verify_sudo"](Runner(unexpected=command), legacy)

    def test_probe_error_fails_closed(self):
        with self.assertRaises(Refused):
            v["verify_sudo"](Runner(fail=[helper, "unexpected-argument"]), legacy)

    def test_key_policy_and_pin(self):
        blob = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"a"*32).decode()
        key = "ssh-ed25519 " + blob
        pin = pre["fingerprint"](key)
        raw = ('from="192.0.2.2",restrict,command="pveups-receiver" ' + key + " fixture\n").encode()
        v["check_key"](raw, "192.0.2.2", pin, pre["fingerprint"])
        for candidate, source, expected_pin in (
            (raw, "192.0.2.3", pin),
            (raw, "192.0.2.2", "SHA256:wrong"),
            (raw.replace(b"restrict,", b""), "192.0.2.2", pin),
            (raw + raw, "192.0.2.2", pin),
        ):
            with self.assertRaises(Refused):
                v["check_key"](candidate, source, expected_pin, pre["fingerprint"])

    def test_inventory_recheck(self):
        r = Runner()
        def changing(argv):
            result = r(argv)
            if argv == [v["SUDO"], "-n", "-l", "-U", "pveups"]:
                r.commands = [*expected, "ALL"]
            return result
        with self.assertRaises(Refused):
            v["verify_sudo"](changing, legacy)


if __name__ == "__main__":
    unittest.main(verbosity=2)
