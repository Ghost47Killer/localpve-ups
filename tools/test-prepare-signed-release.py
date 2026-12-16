"""Unsigned release assembly contract, no signing keys or deployment."""
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest

p = runpy.run_path("tools/prepare-signed-release.py")
COMMIT = "a" * 40
CI = dict(id=123, head_sha=COMMIT, status="completed", conclusion="success",
          event="push", head_branch="main", path=".github/workflows/lab-regression.yml",
          name="PVEUPS regression checks", repository={"full_name":"Ghost47Killer/localpve-ups"})


class Tests(unittest.TestCase):
    def setUp(self):
        self.files = {name: b"payload" for name in p["PAYLOADS"]}
        self.files["src/pveups.py"] = b'VERSION = "1.0.4"\n'
        self.files["SHA256SUMS"] = "".join(
            hashlib.sha256(raw).hexdigest() + "  " + name + "\n"
            for name, raw in sorted(self.files.items())).encode()

    def prepare(self, ci=CI):
        return p["prepare_manifest"](COMMIT, 123, 4, "production", ci,
                                     lambda name, maximum: self.files[name])

    def test_exact_manifest_and_unsigned_bundle(self):
        data, raw, payloads = self.prepare()
        self.assertEqual(data["version"], "1.0.4")
        self.assertEqual(json.loads(raw), data)
        self.assertEqual(set(payloads), p["PAYLOADS"])
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "bundle"
            p["write_bundle"](output, raw, payloads)
            self.assertEqual((output / "release-manifest.json").read_bytes(), raw)
            self.assertFalse((output / "release-manifest.sig").exists())
            with self.assertRaises(FileExistsError):
                p["write_bundle"](output, raw, payloads)

    def test_branch_or_failed_ci_refused(self):
        for change in (dict(head_branch="dev/v1.0.4-reliability"),
                       dict(conclusion="failure"), dict(head_sha="b"*40),
                       dict(event="pull_request")):
            with self.assertRaises(RuntimeError):
                self.prepare(dict(CI, **change))

    def test_tampering_and_duplicate_pin_refused(self):
        self.files["src/pveups.py"] += b"# drift"
        with self.assertRaises(ValueError):
            self.prepare()
        self.setUp()
        self.files["SHA256SUMS"] += self.files["SHA256SUMS"].splitlines()[0] + b"\n"
        with self.assertRaises(ValueError):
            self.prepare()


if __name__ == "__main__":
    unittest.main(verbosity=2)
