"""Real Ed25519 cryptography in a disposable local test directory."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("verify_release", "updates/verify-release.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class SignedRelease(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.key = self.root / "public.pem"
        self.private = self.root / "private.pem"
        self.openssl("genpkey", "-algorithm", "ED25519", "-out", str(self.private))
        self.openssl("pkey", "-in", str(self.private), "-pubout", "-out", str(self.key))
        self.manifest = dict(schema=1, channel="development", version="1.0.3",
                             commit="a"*40, run_id=123, sequence=4, payloads={})
        for name in v.PAYLOADS:
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(name.encode())
            self.manifest["payloads"][name] = hashlib.sha256(path.read_bytes()).hexdigest()
        self.sign()

    def openssl(self, *args):
        subprocess.run(["/usr/bin/openssl", *args], check=True, capture_output=True, timeout=10)

    def sign(self, raw=None):
        manifest = self.root / "release-manifest.json"
        manifest.write_bytes(json.dumps(self.manifest, sort_keys=True).encode() if raw is None else raw)
        self.openssl("pkeyutl", "-sign", "-inkey", str(self.private), "-rawin",
                     "-in", str(manifest), "-out", str(self.root / "release-manifest.sig"))

    def verify(self, channel="development", sequence=3, commit="a"*40, run_id=123):
        return v.verify_bundle(self.root, self.key, channel, sequence, commit, run_id, owner=os.getuid())

    def test_valid(self):
        self.assertEqual(self.verify(), self.manifest)

    def test_changed_payload(self):
        (self.root / "src/pveups.py").write_bytes(b"tampered")
        with self.assertRaises(v.VerificationError):
            self.verify()

    def test_changed_manifest_or_signature(self):
        path = self.root / "release-manifest.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(v.VerificationError):
            self.verify()
        self.sign()
        (self.root / "release-manifest.sig").write_bytes(b"x"*64)
        with self.assertRaises(v.VerificationError):
            self.verify()

    def test_wrong_key(self):
        self.openssl("genpkey", "-algorithm", "ED25519", "-out", str(self.private))
        self.openssl("pkey", "-in", str(self.private), "-pubout", "-out", str(self.key))
        with self.assertRaises(v.VerificationError):
            self.verify()

    def test_replay_wrong_channel_commit_or_run(self):
        for args in (("production", 3, "a"*40, 123), ("development", 4, "a"*40, 123),
                     ("development", 3, "b"*40, 123), ("development", 3, "a"*40, 124)):
            with self.subTest(args=args), self.assertRaises(v.VerificationError):
                self.verify(*args)

    def test_signed_duplicate_key_and_unexpected_payload(self):
        self.sign(b'{"schema":1,"schema":1}')
        with self.assertRaises(v.VerificationError):
            self.verify()
        self.manifest["payloads"]["../bad"] = "0"*64
        self.sign()
        with self.assertRaises(v.VerificationError):
            self.verify()

    def test_symlink_and_public_staging(self):
        p = self.root / "src/pveups.py"
        p.unlink()
        p.symlink_to(self.key)
        with self.assertRaises(v.VerificationError):
            self.verify()
        self.root.chmod(0o755)
        with self.assertRaises(v.VerificationError):
            self.verify()

    def ci_record(self):
        return dict(id=123, head_sha="a"*40, status="completed", conclusion="success",
                    event="push", head_branch="main", path=".github/workflows/lab-regression.yml",
                    name="PVEUPS regression checks", repository=dict(full_name="Ghost47Killer/localpve-ups"))

    def stage(self, parent, record=None):
        return v.stage_verified_bundle(self.root, parent, self.key, "development", 3,
                                      "a"*40, 123, self.ci_record() if record is None else record,
                                      owner=os.getuid())

    def test_private_staging_is_verified_copy(self):
        parent = self.root / "private"
        parent.mkdir(mode=0o700)
        target, data = self.stage(parent)
        self.assertEqual(data, self.manifest)
        (self.root / "src/pveups.py").write_bytes(b"changed after staging")
        self.assertEqual(v.verify_bundle(target, self.key, "development", 3, "a"*40, 123,
                                        owner=os.getuid()), self.manifest)
        (target / "src").chmod(0o777)
        with self.assertRaises(v.VerificationError):
            v.verify_bundle(target, self.key, "development", 3, "a"*40, 123, owner=os.getuid())

    def test_failed_staging_cleans_candidate(self):
        parent = self.root / "private"
        parent.mkdir(mode=0o700)
        (self.root / "src/pveups.py").write_bytes(b"tampered")
        with self.assertRaises(v.VerificationError):
            self.stage(parent)
        self.assertEqual(list(parent.iterdir()), [])

    def test_exact_regression_receipt_required(self):
        parent = self.root / "private"
        parent.mkdir(mode=0o700)
        for change in (dict(conclusion="failure"), dict(head_branch="dev"), dict(head_sha="b"*40),
                       dict(id=124), dict(event="pull_request"), dict(repository={"full_name": "wrong/repo"})):
            with self.subTest(change=change), self.assertRaises(v.VerificationError):
                self.stage(parent, dict(self.ci_record(), **change))
        self.assertEqual(list(parent.iterdir()), [])

    def test_untrusted_key_permissions(self):
        self.key.chmod(0o666)
        with self.assertRaises(v.VerificationError):
            self.verify()


if __name__ == "__main__":
    unittest.main(verbosity=2)
