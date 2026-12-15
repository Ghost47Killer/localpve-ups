"""Combined controller/host rehearsal using actual generated files; no network."""
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest

r = runpy.run_path("tools/rehearse-receiver-migration.py")
c = runpy.run_path("src/pveups.py")
f = runpy.run_path("src/pveups_modules/receiver_migration_files.py")
REV, ENROLL = "a"*32, "b"*32


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ("cfg", "state", "web", "update", "host"):
            (self.root / name).mkdir(mode=0o700)
        for path in (self.root / "broker.lock", self.root / "state/shutdown-controller-host.lock"):
            path.touch(mode=0o600)
        self.config = dict(protection=False, revision=REV, generation="fixture", poll=10,
                           nodes=[dict(enrollment_id=ENROLL, receiver="live", hostkey="fixture", ip="192.0.2.2")],
                           ups=[dict(ip="192.0.2.5")])
        self.write("cfg/config.json", self.config)
        self.write("state/telemetry.json", dict(at=100, generation="fixture",
            readings={"192.0.2.5": dict(source=3, charge=100, runtime=30, seconds=0, battery_status=2)}))
        old = {"key": b"fixture-key\n", "marker": b"192.0.2.1\n",
               "shell": c["RECEIVER"].encode(), "rule": c["SUDO_RULE"].encode()}
        for name, relative in f["PATHS"].items():
            path = self.root / "host" / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if name in old:
                path.write_bytes(old[name])
                path.chmod(f["MODES"][name])
        self.remote_ok = self.drain_ok = self.verify_ok = True
        self.a = self.reopen()

    def write(self, name, data):
        path = self.root / name
        path.write_text(json.dumps(data))
        path.chmod(0o600)

    def reopen(self):
        return r["MigrationRehearsal"](self.root, REV, ENROLL,
            drain=lambda: self.drain_ok, verify=lambda _: self.verify_ok,
            remote_check=self.remote, clock=lambda: 101)

    def remote(self, protocol, adapter):
        expected = adapter.new["shell"] if protocol == 2 else adapter.old["shell"]
        return self.remote_ok and adapter._get("shell") == expected and adapter._get("key") == adapter.old["key"]

    def fenced(self):
        return c["maintenance_blocked"](self.root / "cfg")

    def test_migrate_then_explicit_v2_selection(self):
        self.a.migrate()
        self.assertTrue(self.fenced())
        self.assertEqual(self.a.read_config(), self.config)
        revision = self.reopen().finish(2)
        self.assertFalse(self.fenced())
        data = self.a.read_config()
        self.assertEqual(data["nodes"][0]["receiver_protocol"], 2)
        self.assertEqual(data["revision"], revision)
        self.assertNotEqual(revision, REV)
        self.assertFalse(data["protection"])
        self.assertNotIn("authorization", data)

    def test_remote_verification_failure_keeps_fence(self):
        self.a.migrate()
        self.remote_ok = False
        with self.assertRaises(r["RehearsalRefused"]):
            self.a.finish(2)
        self.assertTrue(self.fenced())
        self.assertEqual(self.a.read_config(), self.config)
        self.remote_ok = True
        self.reopen().finish(2)
        self.assertFalse(self.fenced())

    def test_interrupted_stage_rolls_back_without_replay(self):
        original = self.a.adapter._replace
        def interrupt(name, data, allowed):
            original(name, data, allowed)
            if name == "rule":
                raise RuntimeError("Interrupted")
        self.a.adapter._replace = interrupt
        with self.assertRaises(RuntimeError):
            self.a.migrate()
        self.assertTrue(self.fenced())
        recovered = self.reopen()
        with self.assertRaises(r["RehearsalRefused"]):
            recovered.finish(2)
        recovered.rollback()
        recovered.finish(1)
        self.assertFalse(self.fenced())
        self.assertEqual(recovered.read_config()["nodes"][0]["receiver_protocol"], 1)
        self.assertNotEqual(recovered.read_config()["revision"], REV)

    def test_crash_after_config_publish_before_release(self):
        self.a.migrate()
        def interrupted(*args):
            raise RuntimeError("Interrupted before fence release")
        self.a.lease.release = interrupted
        with self.assertRaises(RuntimeError):
            self.a.finish(2)
        self.assertTrue(self.fenced())
        self.assertEqual(self.a.read_config()["nodes"][0]["receiver_protocol"], 2)
        selected = self.a.read_config()
        self.reopen().finish(2)
        self.assertEqual(self.a.read_config(), selected)
        self.assertFalse(self.fenced())

    def test_rollback_after_interrupted_selection_preserves_ledger(self):
        self.a.migrate()
        self.a.lease.release = lambda *_: (_ for _ in ()).throw(RuntimeError("Interrupted"))
        with self.assertRaises(RuntimeError):
            self.a.finish(2)
        ledger = self.a.adapter.ledger / "requests.json"
        ledger.write_bytes(b'{"fixture":"uncertain"}')
        ledger.chmod(0o600)
        recovered = self.reopen()
        recovered.rollback()
        recovered.finish(1)
        self.assertEqual(ledger.read_bytes(), b'{"fixture":"uncertain"}')
        self.assertEqual(recovered.read_config()["nodes"][0]["receiver_protocol"], 1)
        self.assertFalse(self.fenced())

    def test_config_drift_and_lost_utility_refuse_finish(self):
        self.a.migrate()
        self.write("cfg/config.json", dict(self.config, poll=20))
        with self.assertRaises(r["RehearsalRefused"]):
            self.a.finish(2)
        self.write("cfg/config.json", self.config)
        self.write("state/telemetry.json", dict(at=100, generation="fixture", readings={}))
        with self.assertRaises(ValueError):
            self.a.finish(2)
        self.assertTrue(self.fenced())

    def test_wrong_protocol_and_second_migration_refused(self):
        self.a.migrate()
        with self.assertRaises(r["RehearsalRefused"]):
            self.reopen().finish(1)
        with self.assertRaises(r["RehearsalRefused"]):
            self.reopen().migrate()
        self.assertTrue(self.fenced())


    def interrupt_before_journal(self, backup):
        def stop(journal, adapter, identity):
            if backup:
                adapter.backup(identity)
            raise RuntimeError("Interrupted before host journal")
        self.a.migration["migrate"] = stop
        with self.assertRaises(RuntimeError):
            self.a.migrate()
        self.assertTrue(self.fenced())
        self.assertIsNone(self.a.journal.read())

    def test_abort_before_host_journal(self):
        self.interrupt_before_journal(False)
        recovered = self.reopen()
        recovered.abort_unstarted()
        self.assertFalse(self.fenced())
        self.assertEqual(recovered.read_config()["nodes"][0]["receiver_protocol"], 1)
        self.assertNotEqual(recovered.read_config()["revision"], REV)

    def test_abort_after_backup_retains_original_bytes(self):
        self.interrupt_before_journal(True)
        backup = self.a.adapter.snapshot.read_bytes()
        self.reopen().abort_unstarted()
        self.assertEqual(self.a.adapter.snapshot.read_bytes(), backup)
        self.assertFalse(self.fenced())

    def test_abort_refuses_unknown_artifact(self):
        self.interrupt_before_journal(False)
        path = self.a.adapter._path("helper")
        path.write_bytes(b"unexpected")
        path.chmod(0o755)
        with self.assertRaises(ValueError):
            self.reopen().abort_unstarted()
        self.assertTrue(self.fenced())

    def test_abort_refuses_failed_remote_check(self):
        self.interrupt_before_journal(True)
        self.remote_ok = False
        with self.assertRaises(r["RehearsalRefused"]):
            self.reopen().abort_unstarted()
        self.assertTrue(self.fenced())

    def test_abort_refuses_existing_journal(self):
        self.a.migrate()
        with self.assertRaises(r["RehearsalRefused"]):
            self.reopen().abort_unstarted()
        self.assertTrue(self.fenced())


if __name__ == "__main__":
    unittest.main(verbosity=2)
