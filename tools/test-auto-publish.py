"""Offline tests for automatic standard production release gates."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("publisher", Path(__file__).with_name("auto-publish.py"))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class PublicationTests(unittest.TestCase):
    def test_history_and_version(self):
        old = {"version": "1.0.5", "migrations": ["0.5.4", "1.0.5"]}
        out = p.next_pin(old, "1.0.6", "a"*40, 123)
        self.assertEqual(out["migrations"], ["0.5.4", "1.0.5", "1.0.6"])
        self.assertEqual(old["migrations"], ["0.5.4", "1.0.5"])
        for v in ["1.0.4", "1.0.5", "1.0.7", "1.1.0", "1.0.06"]:
            with self.subTest(v=v), self.assertRaises(RuntimeError):
                p.next_pin(old, v, "a"*40, 123)
        for sha, rid in [("a"*39, 123), ("a"*40, 0), ("a"*40, True)]:
            with self.assertRaises(RuntimeError):
                p.next_pin(old, "1.0.6", sha, rid)
        old["migrations"].insert(0, "1.0.5")
        with self.assertRaises(RuntimeError):
            p.next_pin(old, "1.0.6", "a"*40, 123)

    def test_receipt_exactness(self):
        row = dict(head_sha="a"*40, event="push", status="completed", conclusion="success",
                   path=".github/workflows/" + p.REG, head_branch="main",
                   repository={"full_name": p.REPO}, head_repository={"full_name": p.REPO})
        self.assertTrue(p.receipt_ok(row, "a"*40, "push", p.REG, "main"))
        for key, value in [("head_sha", "b"*40), ("event", "pull_request"),
                           ("status", "in_progress"), ("conclusion", "failure"),
                           ("conclusion", "skipped"), ("conclusion", "cancelled"),
                           ("path", ".github/workflows/wrong.yml"), ("head_branch", "dev"),
                           ("head_repository", {"full_name": "fork/repo"}),
                           ("repository", {})]:
            with self.subTest(key=key, value=value):
                self.assertFalse(p.receipt_ok(dict(row, **{key: value}), "a"*40, "push", p.REG, "main"))


if __name__ == "__main__":
    unittest.main()
