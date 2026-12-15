"""Offline archive lifecycle: only disposable evidence and fake ownership boundary."""
import json
import os
from pathlib import Path
import runpy
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

a = runpy.run_path("tools/archive-incident-evidence.py")
g = a["compact"].__globals__

class Archive(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        state, cfg, archive = [self.root / n for n in ("state", "cfg", "archive")]
        for p in (state, cfg, archive):
            p.mkdir(mode=0o700)
        self.archive = archive
        def read(path, owner, optional=False):
            if optional and not path.exists():
                return None
            return json.loads(path.read_text())
        def put(path, data, mode):
            path.write_text(data)
            path.chmod(mode)
        self.ctl = SimpleNamespace(state=state, cfg=cfg, owner=os.geteuid(),
                                   r={"safe_json": read}, c={"put": put})
        # Adapt only root ownership and root-owned ancestor checks to the fixture.
        original = g["private_file"]
        stack = self.enterContext(patch.dict(g, secure_directory=lambda p: p,
            private_file=lambda p, owner, max_bytes=a["MAX_RECORD"]: original(p, os.geteuid(), max_bytes)))

    def record(self, identity, state="accepted"):
        path = self.ctl.state / ("automatic-operation-" + identity + ".json")
        path.write_text(json.dumps(dict(id=identity, status="finished", nodes={"n":{"state":state}})))
        path.chmod(0o600)
        old = time.time() - a["MIN_AGE"] - 60
        os.utime(path, (old, old))
        return path

    def export(self):
        r = a["export"](self.ctl, self.archive)
        return Path(r["archive"]), r["digest"]

    def test_single_and_idempotent_compaction(self):
        eligible = self.record("a"*32)
        uncertain = self.record("b"*32, "uncertain")
        bundle, digest = self.export()
        result = a["compact"](self.ctl, bundle, digest)
        self.assertEqual(result["digest"], digest)
        self.assertEqual(result["compacted"], 1)
        self.assertFalse(eligible.exists())
        self.assertTrue(uncertain.exists())
        self.assertEqual(a["compact"](self.ctl, bundle, digest)["compacted"], 0)

    def test_multiple_and_interrupted_compaction(self):
        paths = [self.record(x*32) for x in ("a", "b")]
        bundle, digest = self.export()
        with patch.dict(g, sync_dir=lambda p: (_ for _ in ()).throw(OSError("interrupted"))):
            with self.assertRaises(OSError):
                a["compact"](self.ctl, bundle, digest)
        self.assertEqual(sum(p.exists() for p in paths), 1)
        self.assertEqual(a["compact"](self.ctl, bundle, digest)["compacted"], 1)
        self.assertFalse(any(p.exists() for p in paths))

    def test_archived_operation_owner_lifecycle(self):
        import fcntl
        accepted = self.record("a"*32)
        self.record("b"*32, "uncertain")
        owner = self.ctl.state / ("operation-owner-" + "a"*32 + ".lock")
        held = self.ctl.state / ("operation-owner-" + "b"*32 + ".lock")
        for p in (owner, held):
            p.touch(mode=0o600)
        bundle, digest = self.export()
        with owner.open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                a["compact"](self.ctl, bundle, digest)
            self.assertTrue(accepted.exists())
        self.assertEqual(a["compact"](self.ctl, bundle, digest)["ownership_files_removed"], 1)
        self.assertFalse(owner.exists())
        self.assertTrue(held.exists())

    def test_restored_reference_refuses_repeated_compaction(self):
        p = self.record("a"*32)
        bundle, digest = self.export()
        a["compact"](self.ctl, bundle, digest)
        state = self.ctl.state / "incident.json"
        state.write_text(json.dumps({"sent":{"incident_id":"a"*32}}))
        state.chmod(0o600)
        with self.assertRaises(ValueError):
            a["compact"](self.ctl, bundle, digest)

    def test_changed_evidence_refused(self):
        p = self.record("a"*32)
        bundle, digest = self.export()
        p.write_text(p.read_text() + " ")
        with self.assertRaises(ValueError):
            a["compact"](self.ctl, bundle, digest)
        self.assertTrue(p.exists())

    def test_changed_archive_refused(self):
        p = self.record("a"*32)
        bundle, digest = self.export()
        member = bundle / p.name
        member.write_text(member.read_text() + " ")
        with self.assertRaises(ValueError):
            a["compact"](self.ctl, bundle, digest)
        self.assertTrue(p.exists())

if __name__ == "__main__":
    unittest.main(verbosity=2)
