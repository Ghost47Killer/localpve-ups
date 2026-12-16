"""Synthetic backup encryption tests; no installed configuration or network."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

spec = importlib.util.spec_from_file_location("encrypt_backup", Path(__file__).with_name("encrypt-backup.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

NAME = "pveups-20261216T000000Z-1234abcd.tar.gz"
RECIPIENT = "age1" + "q" * 58
SYNTHETIC = b"synthetic test data, not an appliance secret\n"


class Encryption(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.source = self.directory / NAME
        self.source.write_bytes(SYNTHETIC)
        self.source.chmod(0o600)
        self.destination = self.directory / (NAME + ".age")

    def mock_age(self, args, **kw):
        self.assertEqual(args, [str(m.AGE), "--encrypt", "--recipient", RECIPIENT])
        self.assertEqual(kw["stdin"].read(), SYNTHETIC)
        kw["stdout"].write(m.HEADER + b"synthetic ciphertext fixture")
        return SimpleNamespace(returncode=0)

    def export(self, runner=None):
        return m.encrypt(self.directory, NAME, RECIPIENT, owner=os.getuid(),
                         runner=runner or self.mock_age)

    def assert_clean(self):
        self.assertEqual(sorted(p.name for p in self.directory.iterdir()), [NAME])

    def test_success_private_exclusive_and_preserves_original(self):
        self.assertEqual(self.export(), NAME + ".age")
        self.assertEqual(self.source.read_bytes(), SYNTHETIC)
        self.assertEqual(self.destination.stat().st_mode & 0o777, 0o600)
        before = self.destination.read_bytes()
        with self.assertRaises(ValueError):
            self.export()
        self.assertEqual(self.destination.read_bytes(), before)

    def test_reject_recipient_plugins_identity_and_path_traversal(self):
        for bad in ("age-plugin-test", "AGE-SECRET-KEY-1" + "Q"*40, "ssh-ed25519 xxx", "-x", RECIPIENT+"\n"):
            with self.assertRaises(ValueError):
                m.validate(NAME, bad)
        for bad in ("../"+NAME, "/tmp/"+NAME, NAME+".age"):
            with self.assertRaises(ValueError):
                m.validate(bad, RECIPIENT)

    def test_failure_timeout_and_invalid_output_leave_no_export(self):
        def failed(*args, **kw):
            kw["stdout"].write(b"partial")
            return SimpleNamespace(returncode=1)
        def timed_out(*args, **kw):
            raise subprocess.TimeoutExpired(args[0], 60)
        def invalid(*args, **kw):
            kw["stdout"].write(SYNTHETIC)
            return SimpleNamespace(returncode=0)
        for runner in (failed, timed_out, invalid):
            with self.assertRaises((ValueError, subprocess.TimeoutExpired)):
                self.export(runner)
            self.assert_clean()
            self.assertEqual(self.source.read_bytes(), SYNTHETIC)

    def test_refuse_unsafe_permissions_hardlinks_and_symlinks(self):
        self.source.chmod(0o644)
        with self.assertRaises(ValueError):
            self.export()
        self.source.chmod(0o600)
        alias = self.directory / "alias"
        os.link(self.source, alias)
        with self.assertRaises(ValueError):
            self.export()
        alias.unlink()
        self.destination.symlink_to(self.source)
        with self.assertRaises(ValueError):
            self.export()
        self.destination.unlink()
        self.source.rename(alias)
        self.source.symlink_to(alias)
        with self.assertRaises(OSError):
            self.export()

    def test_changed_source_and_destination_race_refused(self):
        def changed(args, **kw):
            result = self.mock_age(args, **kw)
            self.source.write_bytes(b"changed")
            return result
        with self.assertRaises(ValueError):
            self.export(changed)
        self.assert_clean()
        self.source.write_bytes(SYNTHETIC)
        def raced(args, **kw):
            result = self.mock_age(args, **kw)
            self.destination.write_bytes(b"existing")
            return result
        with self.assertRaises(FileExistsError):
            self.export(raced)
        self.assertEqual(self.destination.read_bytes(), b"existing")
        self.assertFalse(any(p.name.startswith(".encrypt-") for p in self.directory.iterdir()))

    def test_real_age_roundtrip(self):
        if not m.AGE.is_file():
            if os.environ.get("PVEUPS_REQUIRE_AGE") == "1":
                self.fail("Required age executable unavailable")
            self.skipTest("age unavailable on local test host")
        with tempfile.TemporaryDirectory() as keydir:
            key = Path(keydir) / "fixture-key"
            subprocess.run(["/usr/bin/age-keygen", "-o", str(key)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            recipient = subprocess.check_output(["/usr/bin/age-keygen", "-y", str(key)],
                                                text=True, timeout=15).strip()
            m.encrypt(self.directory, NAME, recipient, owner=os.getuid())
            recovered = subprocess.check_output([str(m.AGE), "--decrypt", "--identity",
                                                 str(key), str(self.destination)], timeout=15)
            self.assertEqual(recovered, SYNTHETIC)
            # Authenticated encryption: changing the ciphertext must fail.
            damaged = bytearray(self.destination.read_bytes())
            damaged[-1] ^= 1
            self.destination.write_bytes(damaged)
            r = subprocess.run([str(m.AGE), "--decrypt", "--identity", str(key),
                                str(self.destination)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=15)
            self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
