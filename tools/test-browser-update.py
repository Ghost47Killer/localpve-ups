"""Offline tests for the signed staged maintenance controller."""
import importlib.util
import unittest
import contextlib
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("browser_update", "updates/browser-update.py")
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.current = dict(schema=1, channel="production", version="1.0.2", commit="a"*40, sequence=3)
        self.meta = dict(schema=1, directory="verified-abcdefgh", channel="production",
                         commit="b"*40, run_id=123, sequence=4, version="1.0.5",
                         previous="1.0.2", previous_commit="a"*40, previous_sequence=3, staged_at=100, ci={})

    def test_preplan_abort_requires_exact_unchanged_baseline(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            state = Path(tmp)
            request = dict(candidate=b.candidate_token(self.meta), revision="fresh", at=100)
            baseline = {"/managed": {"sha256":"c"*64,"mode":384,"gid":0}}
            operation = dict(state="running", version=self.meta["version"], commit=self.meta["commit"],
                             at=100, protocol=1, previous=self.current, baseline=baseline, request=request)
            (state/"operation.json").write_text(json.dumps(operation))
            (state/"request.json").write_text(json.dumps(request))
            stack.enter_context(patch.multiple(b, STATE=state, maintenance_locks=contextlib.nullcontext))
            stack.enter_context(patch.object(b.os,"getuid",return_value=0))
            stack.enter_context(patch.dict(b.os.environ,{"SUDO_UID":"1000","SUDO_USER":"admin"}))
            stack.enter_context(patch.object(b.pwd,"getpwuid",return_value=SimpleNamespace(pw_name="admin")))
            stack.enter_context(patch.object(b,"private_dir"))
            stack.enter_context(patch.object(b,"require_receiver_idle"))
            stack.enter_context(patch.object(b,"checked_file",side_effect=lambda p,**kw:p.read_bytes()))
            stack.enter_context(patch.object(b,"installed",return_value=self.current))
            snapshot=stack.enter_context(patch.object(b,"baseline_files",return_value={}))
            with self.assertRaises(b.Blocked):
                b.abort_preplan()
            self.assertTrue((state/"request.json").exists())
            snapshot.return_value=baseline
            self.assertEqual(b.abort_preplan()["state"],"aborted")
            self.assertFalse((state/"request.json").exists())
            self.assertEqual(b.operation_state(),"aborted")

    def test_valid_staged_metadata(self):
        self.assertEqual(b.candidate_details(self.meta, self.current, 101), self.meta)

    def test_request_is_candidate_revision_bound_and_expiring(self):
        config = dict(revision="fresh", protection=False)
        request = dict(candidate=b.candidate_token(self.meta), revision="fresh", at=100)
        self.assertEqual(b.current_request(self.meta, config, request, 101), request)
        armed = dict(config, protection=True, authorization="a"*32)
        grant = dict(request, armed=True)
        self.assertEqual(b.current_request(self.meta, armed, grant, 101), grant)
        for changed in (config, dict(armed, revision="changed"), dict(armed, authorization=None)):
            with self.assertRaises(b.Blocked):
                b.current_request(self.meta, changed, grant, 101)
        for change in (dict(candidate="other"), dict(revision="stale"), dict(at=102), dict(at=-1000)):
            with self.subTest(change=change), self.assertRaises(b.Blocked):
                b.current_request(self.meta, config, dict(request, **change), 101)
        with self.assertRaises(b.Blocked):
            b.current_request(self.meta, dict(config, protection=True), request, 101)
        with self.assertRaises(b.Blocked):
            b.current_request(self.meta, dict(config, revision="new"), request, 101)

    def test_reject_replay_downgrade_changed_install_or_untrusted_path(self):
        for change in (dict(directory="../evil"), dict(sequence=3), dict(version="1.0.1"),
                       dict(previous_commit="c"*40), dict(previous_sequence=2), dict(channel="development"),
                       dict(staged_at=102), dict(run_id=True)):
            with self.subTest(change=change), self.assertRaises(b.Blocked):
                b.candidate_details(dict(self.meta, **change), self.current, 101)
        with self.assertRaises(b.Blocked):
            b.candidate_details(self.meta, self.current, 86501)


if __name__ == "__main__":
    unittest.main(verbosity=2)
