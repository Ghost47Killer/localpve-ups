"""Offline tests for the signed staged maintenance controller."""
import importlib.util
import unittest

spec = importlib.util.spec_from_file_location("browser_update", "updates/browser-update.py")
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.current = dict(schema=1, channel="development", version="1.0.2", commit="a"*40, sequence=3)
        self.meta = dict(schema=1, directory="verified-abcdefgh", channel="development",
                         commit="b"*40, run_id=123, sequence=4, version="1.0.3",
                         previous="1.0.2", previous_commit="a"*40, previous_sequence=3, staged_at=100, ci={})

    def test_valid_staged_metadata(self):
        self.assertEqual(b.candidate_details(self.meta, self.current, 101), self.meta)

    def test_request_is_candidate_revision_bound_and_expiring(self):
        config = dict(revision="fresh", protection=False)
        request = dict(candidate=b.candidate_token(self.meta), revision="fresh", at=100)
        self.assertEqual(b.current_request(self.meta, config, request, 101), request)
        for change in (dict(candidate="other"), dict(revision="stale"), dict(at=102), dict(at=-1000)):
            with self.subTest(change=change), self.assertRaises(b.Blocked):
                b.current_request(self.meta, config, dict(request, **change), 101)
        with self.assertRaises(b.Blocked):
            b.current_request(self.meta, dict(config, protection=True), request, 101)
        with self.assertRaises(b.Blocked):
            b.current_request(self.meta, dict(config, revision="new"), request, 101)

    def test_reject_replay_downgrade_changed_install_or_untrusted_path(self):
        for change in (dict(directory="../evil"), dict(sequence=3), dict(version="1.0.1"),
                       dict(previous_commit="c"*40), dict(previous_sequence=2), dict(channel="production"),
                       dict(staged_at=102), dict(run_id=True)):
            with self.subTest(change=change), self.assertRaises(b.Blocked):
                b.candidate_details(dict(self.meta, **change), self.current, 101)
        with self.assertRaises(b.Blocked):
            b.candidate_details(self.meta, self.current, 86501)


if __name__ == "__main__":
    unittest.main(verbosity=2)
