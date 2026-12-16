"""Disposable host-tree integration; no real SSH, sudo or power commands."""
import os
from pathlib import Path
import runpy
import tempfile
import unittest

m = runpy.run_path("src/pveups_modules/receiver_migration.py")
f = runpy.run_path("src/pveups_modules/receiver_migration_files.py")
generator = runpy.run_path("tools/build-receiver-v2.py")
core = runpy.run_path("src/pveups.py")
artifacts = generator["artifacts"]()
old = {
    "key": b'from="192.0.2.2",restrict,command="pveups-receiver" ssh-ed25519 AAAA fixture\n',
    "shell": core["RECEIVER"].encode(),
    "rule": core["SUDO_RULE"].encode(),
    "marker": b"192.0.2.2\n",
}
new = {"shell": artifacts["pveups-receiver"].encode(),
       "rule": artifacts["pveups-v2.sudoers"].encode(),
       "helper": artifacts["pveups-receiver-v2-root"].encode()}


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name, relative in f["PATHS"].items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if name in old:
                path.write_bytes(old[name])
                path.chmod(f["MODES"][name])
        self.guard_ok = self.drain_ok = self.verify_ok = True
        self.verifications = []
        self.a = self.adapter()
        self.j = m["MigrationJournal"](self.root, os.geteuid())

    def adapter(self, enrollment=b"fixture-enrollment"):
        return f["FixtureHostFiles"](
            self.root, old, new, enrollment, lambda _: self.guard_ok,
            lambda: self.drain_ok, self.verify)

    def verify(self, protocol):
        self.assertFalse((self.root / f["PATHS"]["key"]).exists())
        self.verifications.append(protocol)
        return self.verify_ok

    def migrate(self):
        m["migrate"](self.j, self.a, self.a.identity)

    def rollback(self):
        # Reconstruct from reviewed artifacts after a simulated process restart.
        a = self.adapter()
        m["rollback"](self.j, a, a.identity)

    def test_actual_file_transition_and_rollback(self):
        self.migrate()
        self.assertEqual(self.j.read()["phase"], "complete")
        self.assertEqual(self.a._get("shell"), new["shell"])
        self.assertEqual(self.a._get("rule"), new["rule"])
        self.assertEqual(self.a._get("helper"), new["helper"])
        self.assertEqual(self.a._get("key"), old["key"])
        self.assertEqual(self.verifications, [2, 2])
        ledger = self.a.ledger / "requests.json"
        self.assertEqual(ledger.read_bytes(), b"{}")
        self.assertEqual(ledger.stat().st_mode & 0o777, 0o600)
        ledger.write_bytes(b'{"prior":"uncertain"}')
        ledger.chmod(0o600)
        self.rollback()
        self.assertEqual(self.j.read()["phase"], "rolled_back")
        for name, data in old.items():
            self.assertEqual(self.a._get(name), data)
        self.assertIsNone(self.a._get("helper", missing=True))
        self.assertEqual(ledger.read_bytes(), b'{"prior":"uncertain"}')
        self.assertTrue(self.a.snapshot.exists())

    def test_missing_ledger_before_enable_preserves_revoked_access(self):
        original = self.a.verify_v2
        def lose_ledger():
            original()
            (self.a.ledger / "requests.json").unlink()
        self.a.verify_v2 = lose_ledger
        with self.assertRaises((OSError, f["FileMigrationRefused"])):
            self.migrate()
        self.assertIsNone(self.a._get("key", missing=True))
        self.assertFalse((self.a.ledger / "requests.json").exists())

    def test_drain_and_verification_fail_closed(self):
        self.drain_ok = False
        with self.assertRaises(f["FileMigrationRefused"]):
            self.migrate()
        self.assertIsNone(self.a._get("key", missing=True))
        self.assertEqual(self.a._get("rule"), old["rule"])
        self.drain_ok = True
        self.verify_ok = False
        with self.assertRaises(f["FileMigrationRefused"]):
            self.rollback()
        self.assertIsNone(self.a._get("key", missing=True))
        self.verify_ok = True
        self.rollback()
        self.assertEqual(self.a._get("key"), old["key"])

    def test_interruption_after_rule_replacement(self):
        original = self.a._replace
        def interrupt(name, data, allowed):
            original(name, data, allowed)
            if name == "rule":
                raise RuntimeError("Injected interruption")
        self.a._replace = interrupt
        with self.assertRaises(RuntimeError):
            self.migrate()
        self.assertEqual(self.a._get("rule"), new["rule"])
        self.assertEqual(self.a._get("shell"), old["shell"])
        self.assertIsNone(self.a._get("key", missing=True))
        self.rollback()
        self.assertEqual(self.a._get("rule"), old["rule"])
        self.assertEqual(self.a._get("key"), old["key"])

    def test_tampered_backup_and_identity_refused(self):
        self.migrate()
        a = self.adapter(b"different-enrollment")
        with self.assertRaises(m["MigrationRefused"]):
            m["rollback"](self.j, a, a.identity)
        self.a.snapshot.write_bytes(b"tampered")
        with self.assertRaises(f["FileMigrationRefused"]):
            self.rollback()
        self.assertEqual(self.a._get("shell"), new["shell"])

    def test_unrecognized_original_refused(self):
        path = self.a._path("rule")
        # Replace the fixture inode as an unprivileged directory owner;
        # keep the exact read-only sudoers mode for the byte-mismatch test.
        path.unlink()
        path.write_bytes(b"unknown")
        path.chmod(f["MODES"]["rule"])
        with self.assertRaises(f["FileMigrationRefused"]):
            self.migrate()
        self.assertEqual(self.a._get("key"), old["key"])
        self.assertIsNone(self.j.read())

    def test_symlink_and_hardlink_rejected(self):
        path = self.a._path("shell")
        path.unlink()
        path.symlink_to(self.a._path("rule"))
        with self.assertRaises(OSError):
            self.migrate()
        path.unlink()
        os.link(self.a._path("rule"), path)
        with self.assertRaises(f["FileMigrationRefused"]):
            self.migrate()
        self.assertEqual(self.a._get("key"), old["key"])

    def test_guard_required_before_mutation(self):
        self.guard_ok = False
        with self.assertRaises(f["FileMigrationRefused"]):
            self.migrate()
        self.assertIsNone(self.j.read())
        self.assertFalse(self.a.snapshot.exists())
        self.assertEqual(self.a._get("key"), old["key"])

    def test_live_root_refused(self):
        with self.assertRaises(f["FileMigrationRefused"]):
            f["FixtureHostFiles"]("/", old, new, b"test", None, None, None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
