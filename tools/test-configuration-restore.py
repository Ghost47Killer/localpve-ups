"""Policy-only restore contracts; temporary archives, no installed operations."""
import copy
import io
import json
import os
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest

r = runpy.run_path("tools/restore-configuration.py")
BASE = dict(poll=5, charge=30, runtime=10, confirm=3, loss_timeout=0,
            recovery_seconds=300, max_battery_seconds=0, health_interval=3600,
            history_days=14, protection=False, revision="original",
            ups=[dict(ip="192.0.2.10", name="UPS", version="3", port=161, authpass="private")],
            nodes=[dict(ip="192.0.2.30", name="PVE", local=False, receiver="live",
                        hostkey="private-pin", enrollment_id="private-enrollment")])

class Tests(unittest.TestCase):
    def test_restore_keeps_current_secrets_and_trust(self):
        old = copy.deepcopy(BASE)
        old["ups"][0]["authpass"] = "old-secret"
        old["charge"] = 40
        old["protection"] = True
        old["authorization"] = "old-token"
        doc = r["snapshot"](old)
        serialized = json.dumps(doc)
        for secret in ("old-secret", "private-pin", "private-enrollment", "old-token"):
            self.assertNotIn(secret, serialized)
        result = r["restore_policy"](BASE, doc, lambda value: None)
        self.assertEqual(result["charge"], 40)
        self.assertEqual(result["ups"][0]["authpass"], "private")
        self.assertEqual(result["nodes"][0]["hostkey"], "private-pin")
        self.assertFalse(result["protection"])
        self.assertNotIn("authorization", result)

    def test_different_inventory_or_extra_authority_rejected(self):
        for change in ("identity", "port", "authorization", "hostkey"):
            old = copy.deepcopy(BASE)
            if change == "identity":
                old["nodes"][0]["enrollment_id"] = "replacement"
            if change == "port":
                old["ups"][0]["port"] = 1161
            doc = r["snapshot"](old)
            if change == "authorization":
                doc["authorization"] = "bad"
            if change == "hostkey":
                doc["nodes"]["192.0.2.30"]["hostkey"] = "bad"
            with self.assertRaises(ValueError):
                r["restore_policy"](BASE, doc, lambda value: None)

    def test_digest_binds_revision_and_source_and_disarm(self):
        doc = r["snapshot"](BASE)
        validate = lambda value: None
        _, a = r["review"](BASE, doc, "a", validate)
        _, b = r["review"](dict(BASE, revision="changed"), doc, "a", validate)
        _, c = r["review"](BASE, doc, "b", validate)
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, c)
        with self.assertRaises(ValueError):
            r["review"](dict(BASE, protection=True), doc, "a", validate)

    def test_policy_rollback_uses_same_review_path_and_preserves_current_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            name = "policy-rollback-" + "a"*32 + ".json"
            path = folder / name
            previous = copy.deepcopy(BASE)
            previous["charge"] = 45
            previous["ups"][0]["authpass"] = "obsolete-secret"
            current = copy.deepcopy(BASE)
            current["ups"][0]["authpass"] = "new-secret"
            for value in (r["snapshot"](previous), previous):
                path.write_bytes(r["canonical"](value))
                path.chmod(0o600)
                doc, source = r["read_private_backup"](folder, name, os.geteuid())
                self.assertEqual(doc, r["snapshot"](previous))
                candidate, identity = r["review"](current, doc, source, lambda value: None)
                self.assertEqual(candidate["charge"], 45)
                self.assertEqual(candidate["ups"][0]["authpass"], "new-secret")
                self.assertFalse(candidate["protection"])
                changed = copy.deepcopy(current)
                changed["ups"][0]["authpass"] = "changed-after-review"
                self.assertNotEqual(identity, r["review"](changed, doc, source, lambda value: None)[1])
        legacy = copy.deepcopy(BASE)
        legacy.pop("history_days")
        self.assertEqual(r["snapshot"](legacy)["policy"]["history_days"], 14)
        legacy["history_days"] = 0
        self.assertEqual(r["snapshot"](legacy)["policy"]["history_days"], 0)

    def test_archive_never_extracts_and_refuses_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            name = "pveups-20261215T120000Z-01234567.tar.gz"
            path = folder / name
            def make(duplicate):
                with tarfile.open(path, "w:gz") as archive:
                    raw = json.dumps(BASE).encode()
                    for _ in range(2 if duplicate else 1):
                        entry = tarfile.TarInfo("etc/pveups/config.json")
                        entry.size = len(raw)
                        archive.addfile(entry, io.BytesIO(raw))
                path.chmod(0o600)
            make(False)
            document, _ = r["read_private_backup"](folder, name, os.geteuid())
            self.assertEqual(document, r["snapshot"](BASE))
            make(True)
            with self.assertRaises(ValueError):
                r["read_private_backup"](folder, name, os.geteuid())
            with self.assertRaises(ValueError):
                r["read_private_backup"](folder, "../" + name, os.geteuid())

if __name__ == "__main__":
    unittest.main(verbosity=2)
