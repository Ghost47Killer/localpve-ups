"""Offline tests for automatic standard production release gates."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("publisher", Path(__file__).with_name("auto-publish.py"))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class PublicationTests(unittest.TestCase):
    def test_history_and_version(self):
        old = {"version": "1.0.5", "migrations": ([f"0.3.{i}" for i in range(2, 6)] +
               [f"0.4.{i}" for i in range(11)] + [f"0.5.{i}" for i in range(5)] +
               [f"1.0.{i}" for i in range(6)])}
        out = p.next_pin(old, "1.0.6", "a"*40, 123)
        self.assertEqual(out["migrations"][-3:], ["1.0.4", "1.0.5", "1.0.6"])
        self.assertEqual(old["migrations"][-2:], ["1.0.4", "1.0.5"])
        next_release = p.next_pin(out, "1.0.7", "b"*40, 124)
        self.assertEqual(next_release["migrations"][-3:], ["1.0.5", "1.0.6", "1.0.7"])
        self.assertEqual(out["migrations"][-1], "1.0.6")
        self.assertTrue(p.security_required("1.0.7"))
        for patch_version in range(8, 80):
            next_release = p.next_pin(next_release, f"1.0.{patch_version}", "c"*40, 125)
        self.assertEqual(next_release["migrations"][-1], "1.0.79")
        with self.assertRaises(RuntimeError):
            p.next_pin(next_release, "1.0.80", "d"*40, 126)
        for v in ["1.0.4", "1.0.5", "1.0.7", "1.1.0", "1.0.06"]:
            with self.subTest(v=v), self.assertRaises(RuntimeError):
                p.next_pin(old, v, "a"*40, 123)
        for sha, rid in [("a"*39, 123), ("a"*40, 0), ("a"*40, True)]:
            with self.assertRaises(RuntimeError):
                p.next_pin(old, "1.0.6", sha, rid)
        old["migrations"].pop(2)
        with self.assertRaises(RuntimeError):
            p.next_pin(old, "1.0.6", "a"*40, 123)

    def test_release_retry_and_conflicts(self):
        from unittest.mock import patch
        import json

        sha = "a" * 40
        assets = {"SHA256SUMS": b"manifest", "pveups-install.sh": b"installer"}
        source = dict(assets, **{"pveups-update.sh": b"launcher"})
        edits = []
        draft = True

        def api(path):
            if path == "git/ref/tags/v1.0.6":
                return {"object": {"type": "commit", "sha": sha}}
            self.assertEqual(path, "releases/tags/v1.0.6")
            return dict(draft=draft, prerelease=False, immutable=True,
                        assets=[dict(name=n) for n in assets])

        def run(*args, **kwargs):
            nonlocal draft
            if args[:2] == ("gh", "api"):
                return b"v1.0.6\n"
            self.assertEqual(args[:2], ("gh", "release"))
            op = args[2]
            if op == "view":
                return json.dumps(dict(isDraft=draft, isPrerelease=False, targetCommitish=sha,
                                       assets=[dict(name=n) for n in assets])).encode()
            if op == "download":
                for name, data in assets.items():
                    (Path(args[args.index("--dir") + 1]) / name).write_bytes(data)
            elif op == "upload":
                self.assertTrue(draft)
                self.assertEqual(len(args), 7)
                item = Path(args[-1])
                self.assertNotIn(item.name, assets)
                assets[item.name] = item.read_bytes()
                edits.append(item.name)
            elif op == "edit":
                self.assertEqual(assets, source)
                draft = False
                edits.append("publish")
            else:
                self.fail(str(args))

        def publish():
            p.ensure_assets(sha, "1.0.6", 123, 124)

        with patch.object(p, "git", return_value=sha + "\trefs/tags/v1.0.6") as git, \
                patch.object(p, "blob", side_effect=lambda _, name: source[name]), \
                patch.object(p, "run", side_effect=run), patch.object(p, "api", side_effect=api):
            publish()
            publish()
            self.assertEqual(edits, ["pveups-update.sh", "publish"])
            assets["pveups-update.sh"] = b"altered"
            with self.assertRaisesRegex(RuntimeError, "asset mismatch"):
                publish()
            del assets["pveups-update.sh"]
            with self.assertRaisesRegex(RuntimeError, "Incomplete release"):
                publish()
            git.return_value = "b" * 40 + "\trefs/tags/v1.0.6"
            with self.assertRaisesRegex(RuntimeError, "refusing overwrite"):
                publish()
            self.assertEqual(edits, ["pveups-update.sh", "publish"])

    def test_partial_green_job_rejected(self):
        from unittest.mock import patch
        sha = "a" * 40
        repo = dict(full_name=p.REPO)
        row = dict(id=1, head_sha=sha, event="push", status="completed", conclusion="success",
                   path=".github/workflows/" + p.REG, head_branch="main",
                   repository=repo, head_repository=repo)
        job = dict(name="regression", status="completed", conclusion="success",
                   steps=[dict(name="Set up job", conclusion="success")])
        with patch.object(p, "api", side_effect=[dict(workflow_runs=[row]), dict(jobs=[job])]):
            self.assertIsNone(p.receipt(sha, "push", p.REG, "regression", "main"))

    def test_security_required_for_future_publication(self):
        from unittest.mock import patch
        with patch.object(p, "receipt", return_value=None) as receipt:
            self.assertTrue(p.security_receipt("a"*40, "1.0.6", "push", "main"))
            receipt.assert_not_called()
            self.assertIsNone(p.security_receipt("a"*40, "1.0.7", "push", "main"))
            receipt.assert_called_once_with("a"*40, "push", p.SEC, "security", "main")
            receipt.return_value = 123
            self.assertEqual(p.security_receipt("b"*40, "1.0.7", "pull_request"), 123)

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
