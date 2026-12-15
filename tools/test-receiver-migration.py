"""Offline migration-preflight tests with temporary fixtures only."""
import base64
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("preflight","tools/preflight-receiver-v2.py")
p=importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

class MigrationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        home=root/"home"
        keys=home/".ssh"
        keys.mkdir(parents=True)
        self.paths=dict(home=home,keys=keys,authorized=keys/"authorized_keys",shell=root/"shell",
                        sudo=root/"sudo",marker=home/".managed",absent=(root/"v2",))
        self.source="192.0.2.2"
        self.paths["authorized"].write_text('from="192.0.2.2",restrict,command="pveups-receiver" ssh-ed25519 AAAA test\n')
        self.paths["marker"].write_text(self.source+"\n")
        self.paths["shell"].write_text("reviewed shell")
        self.paths["sudo"].write_text("reviewed rule")

    def check(self):
        return p.check_layout(self.paths,self.source,"reviewed shell","reviewed rule",os.getuid())

    def test_exact_managed_layout(self):
        self.assertEqual(len(self.check()["receiver_sha256"]),64)
        self.paths["shell"].write_text("different shell")
        with self.assertRaises(ValueError):
            self.check()

    def test_unmanaged_or_interrupted_state_refused(self):
        self.paths["absent"][0].symlink_to("missing")
        with self.assertRaises(ValueError):
            self.check()
        self.paths["absent"][0].unlink()
        (self.paths["keys"]/"extra").write_text("key")
        with self.assertRaises(ValueError):
            self.check()

    def test_source_and_file_security(self):
        self.paths["marker"].write_text("192.0.2.9\n")
        with self.assertRaises(ValueError):
            self.check()
        self.paths["marker"].write_text(self.source+"\n")
        self.paths["sudo"].chmod(0o666)
        with self.assertRaises(ValueError):
            self.check()

    def test_host_fingerprint(self):
        raw=b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"+bytes(range(32))
        key="ssh-ed25519 "+base64.b64encode(raw).decode()
        self.assertRegex(p.fingerprint(key),r"^SHA256:[A-Za-z0-9+/]{43}$")
        for invalid in ("ssh-rsa AAAA","ssh-ed25519 AAAA","ssh-ed25519 !!!"):
            with self.assertRaises(ValueError):
                p.fingerprint(invalid)

if __name__=="__main__":
    unittest.main(verbosity=2)
