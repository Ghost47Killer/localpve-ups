"""Retired account cleanup: filesystem and command fixtures only."""
from contextlib import nullcontext
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

remove = runpy.run_path("tools/remove-retired-receiver-account.py")["remove_account"]
digest = lambda data: hashlib.sha256(data).hexdigest()


class AccountRemovalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.state = root / "state"
        self.state.mkdir()
        self.ledger = self.state / "requests.json"
        self.ledger.write_bytes(b"permanent")
        home = root / "home"
        keys = home / ".ssh"
        keys.mkdir(parents=True)
        (home / ".managed").write_text("192.0.2.10\n")
        self.core = dict(HB=home, KEYDIR=keys, AUTHKEY=keys / "authorized_keys",
                         SHELL=root / "shell", RULE=root / "rule", MATCH=root / "match",
                         ARM=root / "arm", put=lambda p, v, mode:p.write_text(v))
        self.helper = root / "helper"
        self.generated = {"pveups-receiver": "shell", "pveups-v2.sudoers": "rule",
                          "pveups-receiver-v2-root": "helper"}
        self.core["SHELL"].write_text("shell")
        self.identity = dict(source="192.0.2.10", target="192.0.2.11", host_pin="host", key_pin="key")
        retirement = self.state / "retirement.json"
        retirement.write_text(json.dumps(dict(schema=1, identity=self.identity, key="key",
                         key_sha256=digest(b"key"), phase="retired")))
        (self.state / "privilege-removal.json").write_text(json.dumps(dict(schema=1,
            identity=self.identity, phase="removed", retirement_sha256=digest(retirement.read_bytes()),
            artifacts={str(self.core["RULE"]):digest(b"rule"), str(self.helper):digest(b"helper")})))
        self.verify = dict(check_key=Mock(), exact_file=self.exact, checked=self.checked,
                           local_runner=Mock(return_value=SimpleNamespace(returncode=1,
                               stdout="", stderr="User pveups is not allowed to run sudo on lab.\n")),
                           check_directory=Mock(), absent=self.absent)
        self.pre = dict(regular_bytes=Mock(return_value=b"host"), fingerprint=Mock(return_value="host"), owned=Mock())
        self.archive = dict(locked=lambda *a:nullcontext(), private_bytes=lambda p,*a:p.read_bytes(), sync=Mock())
        self.migration = dict(maintenance_lock=nullcontext, drain=Mock())
        self.account = dict(uid=990, gid=991)
        self.fail_group = False
        self.commands = []
        context = patch.dict(remove.__globals__, STATE=self.state)
        context.start()
        self.addCleanup(context.stop)

    def exact(self, path, mode, reader, expected):
        if path.read_bytes() != expected:
            raise ValueError("drift")

    def absent(self, path):
        if path.exists():
            raise ValueError("unexpected path")

    def checked(self, runner, args):
        self.commands.append(args)
        if args[0] == "/usr/sbin/ip":
            return "2: eth0 inet 192.0.2.11/24"
        if args[0] == "/usr/sbin/userdel":
            self.account["uid"] = None
        if args[0] == "/usr/sbin/groupdel":
            if self.fail_group:
                raise ValueError("interrupted")
            self.account["gid"] = None
        return ""

    def inspect(self, c, plan=None):
        if plan and any(v is not None and v != plan[k] for k, v in self.account.items()):
            raise ValueError("changed identity")
        return dict(self.account)

    def execute(self):
        return remove(self.core, self.verify, self.pre, self.archive, self.migration,
                      self.generated, self.identity, account=self.inspect, helper=self.helper)

    def test_complete_and_repeat(self):
        self.assertEqual(self.execute()["status"], "retired_account_removed")
        self.assertFalse(self.core["SHELL"].exists())
        self.assertTrue((self.core["HB"] / ".managed").exists())
        self.assertEqual(self.ledger.read_bytes(), b"permanent")
        self.execute()
        self.assertEqual(self.commands.count(["/usr/sbin/userdel", "pveups"]), 1)
        self.assertEqual(self.commands.count(["/usr/sbin/groupdel", "pveups"]), 1)

    def test_resume_after_account_deleted(self):
        self.fail_group = True
        with self.assertRaises(ValueError):
            self.execute()
        self.assertIsNone(self.account["uid"])
        self.assertTrue(self.core["SHELL"].exists())
        self.fail_group = False
        self.execute()
        self.assertEqual(self.commands.count(["/usr/sbin/userdel", "pveups"]), 1)

    def test_restored_account_refused(self):
        self.execute()
        self.account.update(uid=990, gid=991)
        with self.assertRaises(ValueError):
            self.execute()

    def test_privilege_artifact_refused(self):
        self.helper.write_text("helper")
        with self.assertRaises(ValueError):
            self.execute()
        self.assertEqual(self.account["uid"], 990)

    def test_tombstone_change_refused(self):
        (self.core["HB"] / ".managed").write_text("different")
        with self.assertRaises(ValueError):
            self.execute()
        self.assertEqual(self.account["uid"], 990)


if __name__ == "__main__":
    unittest.main()
