"""Retired v2 privilege removal: temporary files, no privileged operations."""
from contextlib import nullcontext
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

remove = runpy.run_path("tools/remove-retired-receiver-privileges.py")["remove_privileges"]


class RemovalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.state = root / "state"
        self.state.mkdir()
        self.ledger = self.state / "requests.json"
        self.ledger.write_bytes(b"permanent-request-identities")
        home = root / "home"
        keys = home / ".ssh"
        keys.mkdir(parents=True)
        (home / ".managed").write_text("192.0.2.10\n")
        self.core = dict(HB=home, KEYDIR=keys, AUTHKEY=keys / "authorized_keys",
                         SHELL=root / "shell", RULE=root / "rule", MATCH=root / "match",
                         ARM=root / "arm", verify_ssh_policy=Mock(), put=self.put)
        self.helper = root / "helper"
        self.generated = {"pveups-receiver": "shell", "pveups-v2.sudoers": "rule",
                          "pveups-receiver-v2-root": "helper"}
        self.core["SHELL"].write_text("shell")
        self.core["RULE"].write_text("rule")
        self.helper.write_text("helper")
        self.identity = dict(source="192.0.2.10", target="192.0.2.11", host_pin="host", key_pin="key")
        self.retirement = self.state / "retirement.json"
        self.retirement.write_text(json.dumps(dict(schema=1, identity=self.identity, key="key",
                     key_sha256=hashlib.sha256(b"key").hexdigest(), phase="retired")))
        self.verify = dict(check_key=Mock(), exact_file=self.exact, checked=self.checked,
                           local_runner=self.runner, check_directory=Mock(), absent=self.absent,
                           inspect_host=Mock())
        self.pre = dict(regular_bytes=Mock(return_value=b"host"), fingerprint=Mock(return_value="host"),
                        owned=Mock())
        self.archive = dict(locked=lambda *a:nullcontext(), private_bytes=lambda p,*a:p.read_bytes(),
                            sync=Mock())
        self.migration = dict(maintenance_lock=nullcontext, drain=Mock())
        self.deny = True
        self.context = patch.dict(remove.__globals__, STATE=self.state)
        self.context.start()
        self.addCleanup(self.context.stop)

    def put(self, path, value, mode):
        path.write_text(value)
        path.chmod(mode)

    def exact(self, path, mode, reader, expected):
        if path.read_bytes() != expected:
            raise ValueError("drift")

    def absent(self, path):
        if path.exists():
            raise ValueError("unexpected path")

    def checked(self, runner, args):
        return "2: eth0 inet 192.0.2.11/24" if args[0] == "/usr/sbin/ip" else ""

    def runner(self, args):
        return SimpleNamespace(returncode=1 if self.deny else 0,
                               stdout="", stderr="User pveups is not allowed to run sudo on lab.\n")

    def execute(self):
        return remove(self.core, self.verify, self.pre, self.archive, self.migration,
                      self.generated, self.identity, self.helper)

    def test_remove_and_repeat(self):
        self.assertEqual(self.execute()["status"], "privilege_artifacts_removed")
        self.assertFalse(self.core["RULE"].exists())
        self.assertFalse(self.helper.exists())
        self.assertTrue(self.core["SHELL"].exists())
        self.assertEqual(self.execute()["ledger_preserved"], True)
        self.assertEqual(self.ledger.read_bytes(), b"permanent-request-identities")

    def test_resume_after_rule_removed(self):
        self.deny = False
        with self.assertRaises(ValueError):
            self.execute()
        self.assertFalse(self.core["RULE"].exists())
        self.assertTrue(self.helper.exists())
        self.deny = True
        self.assertEqual(self.execute()["status"], "privilege_artifacts_removed")

    def test_modified_helper_refuses_before_removal(self):
        self.helper.write_text("modified")
        with self.assertRaises(ValueError):
            self.execute()
        self.assertTrue(self.core["RULE"].exists())

    def test_restored_rule_refuses(self):
        self.execute()
        self.core["RULE"].write_text("rule")
        with self.assertRaises(ValueError):
            self.execute()

    def test_wrong_identity_refuses(self):
        self.identity["key_pin"] = "different"
        with self.assertRaises(ValueError):
            self.execute()
        self.assertTrue(self.core["RULE"].exists())


if __name__ == "__main__":
    unittest.main()
