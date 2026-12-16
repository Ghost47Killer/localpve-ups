"""Verify restart work scales with pending operations rather than historical files."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("core", "src/pveups.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

class Index(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.enterContext(patch.object(c, "STATE", self.path))

    def write(self, path, data):
        path.write_text(json.dumps(data))
        path.chmod(0o600)

    def journal(self, mode, identity, state="running"):
        path = self.path / (mode + "-operation-" + identity + ".json")
        self.write(path, dict(id=identity, status=state,
            nodes={"192.0.2.2": {"state":"dispatching", "enrollment_id":"fixture"}}))
        return path

    def test_one_time_migration_then_bounded_restart(self):
        for n in range(3000):
            self.journal("automatic", format(n,"032x"),"finished")
        c.reconcile_automatic_startup()
        self.assertTrue(c.pending_ready("automatic"))
        identity = "f"*32
        c.pending_begin("automatic",identity)
        journal = self.journal("automatic",identity)
        evidence = self.path/("incident-evidence-"+identity+".json")
        self.write(evidence,dict(incident_id=identity, delivery={"192.0.2.2":{
            "state":"dispatching","enrollment_id":"fixture"}}))
        with patch.object(c,"operation_read",wraps=c.operation_read) as read:
            c.reconcile_automatic_startup()
            self.assertLess(read.call_count,12)
        self.assertEqual(json.loads(journal.read_text())["status"],"interrupted")
        self.assertEqual(json.loads(evidence.read_text())["delivery"]["192.0.2.2"]["state"],"uncertain")
        self.assertEqual(c.pending_ids("automatic"),[])
        self.assertEqual(len(list(self.path.glob("automatic-operation-*.json"))),3001)

    def test_manual_index_reconciles_interrupted_record_only(self):
        for n in range(100):
            self.journal("manual",format(n,"032x"),"finished")
        c.reconcile_manual_history(all_archives=True)
        identity = "e"*32
        c.pending_begin("manual",identity)
        journal = self.journal("manual",identity)
        with patch.object(c,"operation_read",wraps=c.operation_read) as read:
            c.reconcile_manual_history(all_archives=True)
            self.assertLess(read.call_count,10)
        self.assertEqual(json.loads(journal.read_text())["status"],"interrupted")
        self.assertEqual(c.pending_ids("manual"),[])

    def test_definite_legacy_history_cached_until_evidence_changes(self):
        address = "192.0.2.2"
        generation = c.LegacyEvidenceGeneration()
        self.addCleanup(generation.close)
        with patch.object(c, "_LEGACY_EVIDENCE_GENERATION", generation):
            for n in range(100):
                path = self.journal("manual", format(n, "032x"), "finished")
                self.write(path, dict(id=format(n, "032x"), status="finished",
                    nodes={address: {"state": "not_sent", "enrollment_id": "fixture"}}))
            with patch.object(c, "operation_read", wraps=c.operation_read) as read:
                self.assertEqual(c.legacy_manual_candidates({address}), {address: []})
                self.assertGreaterEqual(read.call_count, 100)
                read.reset_mock()
                self.assertEqual(c.legacy_manual_candidates({address}), {address: []})
                self.assertEqual(read.call_count, 0)
                path = self.journal("manual", "f"*32, "finished")
                self.write(path, dict(id="f"*32, status="finished",
                    nodes={address: {"state": "uncertain", "enrollment_id": "fixture"}}))
                result = c.legacy_manual_candidates({address})
                self.assertEqual(len(result[address]), 1)
                self.assertEqual(result[address][0][2]["state"], "uncertain")
                self.assertGreaterEqual(read.call_count, 101)
                self.assertNotIn(address, generation.clean)

    def test_mismatched_journal_refused_before_mutation(self):
        for mode in ("automatic", "manual"):
            for status in ("running", "finished"):
                with self.subTest(mode=mode, status=status):
                    identity = "a" * 32
                    different = "b" * 32
                    c.pending_initialize(mode)
                    c.pending_begin(mode, identity)
                    journal = self.journal(mode, identity, status)
                    record = json.loads(journal.read_text())
                    record["id"] = different
                    self.write(journal, record)
                    original = journal.read_bytes()
                    reconcile = (c.reconcile_automatic_startup if mode == "automatic"
                                 else c.reconcile_manual_history)
                    with patch.object(c, "operation_active") as active:
                        with self.assertRaisesRegex(RuntimeError, "identity differs"):
                            reconcile()
                        active.assert_not_called()
                    self.assertEqual(journal.read_bytes(), original)
                    self.assertEqual(c.pending_ids(mode), [identity])
                    journal.unlink()
                    c.pending_finish(mode, identity)

    def test_manual_latest_archive_mismatch_is_not_rewritten(self):
        identity = "c" * 32
        archive = self.journal("manual", identity)
        latest = self.path / "manual-operation.json"
        self.write(latest, dict(id=identity, status="finished",
                                nodes={"192.0.2.2": {"state": "accepted"}}))
        record = json.loads(archive.read_text())
        record["id"] = "d" * 32
        self.write(archive, record)
        original = archive.read_bytes()
        with self.assertRaisesRegex(RuntimeError, "identity differs"):
            c.reconcile_manual_history()
        self.assertEqual(archive.read_bytes(), original)

    def test_corrupt_index_member_fails_closed(self):
        c.pending_initialize("automatic")
        identity="a"*32
        c.pending_begin("automatic",identity)
        self.write(c.pending_directory("automatic")/(identity+".json"),{"schema":1,"mode":"manual","id":identity})
        with self.assertRaises((RuntimeError,ValueError)):
            c.reconcile_automatic_startup()

    def test_intent_before_journal_and_active_lease(self):
        c.pending_initialize("automatic")
        identity="d"*32
        with c.operation_owner_acquire(identity):
            c.pending_begin("automatic",identity)
            c.reconcile_automatic_startup()
            self.assertEqual(c.pending_ids("automatic"),[identity])
        c.reconcile_automatic_startup()
        self.assertEqual(c.pending_ids("automatic"),[])

if __name__=="__main__":
    unittest.main(verbosity=2)
