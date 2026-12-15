"""Inert adapter and real private-directory journal; no host operations."""
import os
from pathlib import Path
import runpy
import tempfile
import unittest

m = runpy.run_path("src/pveups_modules/receiver_migration.py")
IDENTITY = "a" * 64


class Fixture:
    def __init__(self, fail=None):
        self.calls = []
        self.fail = fail
        self.access = "v1"
        self.version = "v1"
        self.ledger = {"prior": "uncertain"}

    def __getattr__(self, name):
        def action(*args):
            self.calls.append(name)
            if name == "revoke":
                self.access = None
            if name in ("drain", "stage_v2", "verify_v2", "restore_v1", "verify_v1"):
                assert self.access is None
            if name == "stage_v2":
                self.version = "v2"
            if name == "restore_v1":
                self.version = "v1"
            if name in ("enable_v1", "enable_v2"):
                assert self.version == name[-2:]
                self.access = self.version
            if name == self.fail:
                raise RuntimeError("Injected interruption after " + name)
        return action


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.j = m["MigrationJournal"](tmp.name, os.geteuid())

    def test_success_and_explicit_rollback(self):
        f = Fixture()
        m["migrate"](self.j, f, IDENTITY)
        self.assertEqual(self.j.read()["phase"], "complete")
        self.assertEqual(f.calls, ["guard", "backup", "revoke", "drain", "guard", "stage_v2", "verify_v2", "guard", "enable_v2"])
        self.assertEqual(f.access, "v2")
        m["rollback"](self.j, f, IDENTITY)
        self.assertEqual(self.j.read()["phase"], "rolled_back")
        self.assertEqual(f.access, "v1")
        self.assertEqual(f.ledger, {"prior": "uncertain"})

    def test_interruption_at_each_host_boundary(self):
        for phase in ("revoke", "drain", "stage_v2", "verify_v2", "enable_v2"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as tmp:
                j = m["MigrationJournal"](tmp, os.geteuid())
                f = Fixture(phase)
                with self.assertRaises(RuntimeError):
                    m["migrate"](j, f, IDENTITY)
                with self.assertRaises(m["MigrationRefused"]):
                    m["migrate"](j, f, IDENTITY)
                f.fail = None
                m["rollback"](j, f, IDENTITY)
                self.assertEqual(j.read()["phase"], "rolled_back")
                self.assertEqual(f.access, "v1")
                self.assertEqual(f.ledger, {"prior": "uncertain"})

    def test_rollback_interruption_and_wrong_identity(self):
        f = Fixture()
        m["migrate"](self.j, f, IDENTITY)
        with self.assertRaises(m["MigrationRefused"]):
            m["rollback"](self.j, f, "b" * 64)
        f.fail = "restore_v1"
        with self.assertRaises(RuntimeError):
            m["rollback"](self.j, f, IDENTITY)
        self.assertIsNone(f.access)
        f.fail = None
        m["rollback"](self.j, f, IDENTITY)
        self.assertEqual(f.access, "v1")

    def test_concurrent_transaction_refused(self):
        f = Fixture()
        with self.j.locked():
            with self.assertRaises(m["MigrationRefused"]):
                m["migrate"](self.j, f, IDENTITY)
        self.assertEqual(f.calls, [])
        self.assertIsNone(self.j.read())

    def test_unsafe_record(self):
        self.j.path.symlink_to(Path("missing"))
        with self.assertRaises(OSError):
            self.j.read()
        self.j.path.unlink()
        self.j.path.write_text('{"identity":"' + IDENTITY + '","phase":"prepared","phase":"complete"}')
        self.j.path.chmod(0o600)
        with self.assertRaises(m["MigrationRefused"]):
            self.j.read()


if __name__ == "__main__":
    unittest.main(verbosity=2)
