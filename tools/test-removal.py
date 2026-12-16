"""Temporary trees only. No real account, service or power operations."""

import ast, base64, hashlib, json, os, runpy, threading, unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch, Mock
from types import SimpleNamespace
from contextlib import redirect_stdout, nullcontext
from io import StringIO

release = runpy.run_path("tools/test-release.py")
c, w = release["c"], release["w"]
script = Path("tools/pveups-host-cleanup.sh").read_text()
key = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0 " + os.urandom(32)).decode()
a = "192.0.2.30"


class Host(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.h = {"__name__": "fixture"}
        exec(script.split("<<'PY_CLEANUP'\n")[1].split("\nPY_CLEANUP")[0], self.h)
        self.calls = []
        self.h.update(ROOT=self.root, run=self.command)
        original = self.h["inspect"]
        # Test files belong to the unprivileged runner. Keep real lstat and inode checks.
        self.h["inspect"] = self.inspect
        self.original = original
        self.enterContext(redirect_stdout(StringIO()))
        self.make()

    def inspect(self, path, directory=False):
        class LocalPath(type(self.root)):
            def lstat(self):
                st = super().lstat()
                return os.stat_result((*st[:4], 0, *st[5:]))

        self.h["ROOT"] = LocalPath(self.root)
        try:
            return self.original(path, directory)
        finally:
            self.h["ROOT"] = self.root

    def write(self, name, data):
        p = self.root / name.lstrip("/")
        p.parent.mkdir(exist_ok=True, parents=True)
        p.write_text(data)
        p.chmod(0o644)
        return p

    def command(self, cmd, *args):
        self.calls.append(cmd)
        if cmd.endswith("userdel"):
            self.assertFalse(self.rule.exists())
            self.write("etc/passwd", "")
        if cmd.endswith("groupdel"):
            self.write("etc/group", "")
        return True

    def make(self, legacy=False, lab=False):
        user = "pveups-lab" if lab else "pveups"
        home = "/var/lib/pveups-lab-ssh" if lab else "/var/lib/pveups-host"
        shell = "/usr/local/libexec/" + ("pveups-lab-shell" if lab else "pveups-receiver")
        self.rule = self.write(
            "/etc/sudoers.d/" + user, user + " ALL=(root) NOPASSWD: /usr/bin/systemctl poweroff\n" if legacy or lab else c.SUDO_RULE
        )
        receiver = c.RECEIVER
        if legacy:
            source = Path("archive/pveups-installer-v0.2.0.sh").read_text()

            def extract(name):
                return ast.literal_eval("'''" + source.split(name + "='''")[1].split("'''")[0] + "'''")

            receiver = extract("RECEIVER")
            self.write("/etc/ssh/sshd_config.d/00-pveups.conf", extract("SSHD"))
            self.write("/run/pveups-host-armed", "armed\n")
        if lab:
            receiver = (
                Path("archive/pveups-lab-v0.1.sh")
                .read_text()
                .split("<<'RECEIVER'\n")[1]
                .split("\nRECEIVER")[0]
                + "\n"
            )
        else:
            self.write(home + "/.managed", a + "\n")
        self.receiver = self.write(shell, receiver)
        self.auth = self.write(
            home + ("/authorized_keys" if legacy else "/.ssh/authorized_keys"),
            f'from="{a}",restrict,command="{user}-receiver" ssh-ed25519 {key}\n',
        )
        self.user = self.write("/etc/passwd", f"{user}:x:987:987::{home}:{shell}\n")
        self.write("/etc/group", user + ":x:987:\n")
        self.write("/etc/shadow", user + ":!:::::::\n")
        self.keep = self.write("/etc/ssh/sshd_config", "unrelated")

    def clean(self, yes=True):
        return self.h["cleanup"](lambda: yes)

    def test_complete_repeat_and_cancel(self):
        self.assertEqual(script, w.CLEANUP)
        self.assertIn("copy-cleanup", w.cleanup_panel("csrf"))
        self.assertEqual(self.clean(False), 1)
        self.assertTrue(self.rule.exists())
        self.assertEqual(self.clean(), 0)
        self.assertEqual(self.clean(), 0)
        self.assertFalse(self.receiver.exists() or self.auth.exists())
        self.assertEqual(self.keep.read_text(), "unrelated")
        self.assertNotIn("/usr/bin/systemctl", self.calls)

    def test_v2_cleanup_refuses_all_changes(self):
        for name in ("var/lib/pveups-host-v2","var/lib/pveups-host-migration",
                     "usr/local/libexec/pveups-receiver-v2-root"):
            path=self.write(name,"preserve")
            before=self.auth.read_bytes()
            self.assertEqual(self.clean(),1)
            self.assertEqual(self.auth.read_bytes(),before)
            self.assertTrue(self.rule.exists() and self.receiver.exists())
            self.assertEqual(path.read_text(),"preserve")
            self.assertEqual(self.calls,[])
            path.unlink()

    def test_host_maintenance_lock_excludes_concurrent_console_actions(self):
        import os
        lock = runpy.run_path("tools/host-receiver-migration.py")["maintenance_lock"]
        path = self.root / "maintenance.lock"
        with lock(path, owner=os.geteuid()):
            with self.assertRaises(BlockingIOError):
                with lock(path, owner=os.geteuid()):
                    self.fail("Concurrent maintenance admitted")
        with lock(path, owner=os.geteuid()):
            pass
        path.unlink()
        path.symlink_to(self.auth)
        with self.assertRaises(OSError):
            with lock(path, owner=os.geteuid()):
                self.fail("Symlink lock admitted")

    def test_v2_retirement_resumes_without_reactivating_key(self):
        retire=runpy.run_path("tools/retire-receiver-v2.py")["retire"]
        ledger=self.root/"var/lib/pveups-host-v2"; ledger.mkdir()
        evidence=ledger/"requests.json"; evidence.write_bytes(b"preserve-ledger")
        marker=ledger/"retirement.json"
        original=self.auth.read_bytes()
        identity=dict(source=a,target="192.0.2.31",host_pin="host",key_pin="key")
        def put(path,value,mode):
            path.write_text(value)
            path.chmod(mode)
        def inspect_host(*args,revoked):
            self.assertEqual(not self.auth.exists(),revoked)
            return dict(ledger_unresolved=1,ledger_capacity={"active":1})
        verify=dict(inspect_host=inspect_host,check_key=Mock(),
                    exact_file=lambda path,*args:path.read_bytes(),
                    checked=Mock(),local_runner=Mock())
        pre=dict(fingerprint=Mock(),regular_bytes=Mock())
        archive=dict(locked=lambda *args:nullcontext(),
                     private_bytes=lambda path,*args:path.read_bytes(),sync=Mock())
        drain=Mock(side_effect=RuntimeError("interrupted"))
        migration=dict(drain=drain,maintenance_lock=nullcontext)
        core=dict(AUTHKEY=self.auth,put=put)
        with patch.dict(retire.__globals__,STATE=ledger):
            with self.assertRaises(RuntimeError):
                retire(core,verify,pre,archive,migration,identity)
            self.assertFalse(self.auth.exists())
            self.assertEqual(json.loads(marker.read_text())["phase"],"planned")
            self.assertEqual(evidence.read_bytes(),b"preserve-ledger")
            with self.assertRaises(ValueError):
                retire(core,verify,pre,archive,migration,dict(identity,key_pin="different"))
            drain.side_effect=None
            result=retire(core,verify,pre,archive,migration,identity)
            self.assertEqual(result["ledger_unresolved"],1)
            self.assertEqual(json.loads(marker.read_text())["phase"],"retired")
            self.assertEqual(retire(core,verify,pre,archive,migration,identity)["status"],"access_revoked")
            self.assertEqual(evidence.read_bytes(),b"preserve-ledger")
            self.auth.write_bytes(original)
            with self.assertRaises(ValueError):
                retire(core,verify,pre,archive,migration,identity)

    def test_legacy(self):
        self.clean()
        self.make(legacy=True)
        self.assertEqual(self.clean(), 0)
        self.assertIn("/usr/bin/systemctl", self.calls)
        self.assertFalse((self.root / "run/pveups-host-armed").exists())
        self.make(lab=True)
        self.assertEqual(self.clean(), 0)
        self.assertFalse(self.receiver.exists())

    def test_partial(self):
        for name in ("rule", "receiver", "user", "auth"):
            self.make()
            if name == "user":
                self.user.write_text("")
            else:
                getattr(self, name).unlink()
            self.assertEqual(self.clean(), 0, name)
            self.assertFalse(self.rule.exists() or self.auth.exists())

    def test_conflicts(self):
        extra = self.write("var/lib/pveups-host/custom", "keep")
        self.auth.unlink()
        self.auth.symlink_to(self.keep)
        self.user.write_text(self.user.read_text().replace(str("pveups-receiver"), "custom"))
        self.assertEqual(self.clean(), 1)
        self.assertTrue(self.auth.is_symlink())
        self.assertEqual(extra.read_text(), "keep")
        self.assertEqual(self.keep.read_text(), "unrelated")
        self.assertNotIn("/usr/sbin/userdel", self.calls)
        self.assertFalse(self.rule.exists())

    def test_invalid_ssh_no_reload(self):
        self.clean()
        self.make(legacy=True)
        self.h["run"] = lambda cmd, *args: False if cmd.endswith("sshd") else self.command(cmd, *args)
        self.assertEqual(self.clean(), 1)
        self.assertNotIn("/usr/bin/systemctl", self.calls)

    def test_modified_account(self):
        self.user.write_text(self.user.read_text().replace("pveups-receiver", "custom"))
        self.assertEqual(self.clean(), 1)
        self.assertNotIn("/usr/sbin/userdel", self.calls)

    def test_unrelated_keys(self):
        with self.auth.open("a") as out:
            out.write("other key\n")
        self.assertEqual(self.clean(), 1)
        self.assertIn("other key", self.auth.read_text())


class Controller(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        for mod, name, value in [
            (c, "CFG", self.root),
            (c, "group", lambda: os.getgid()),
            (c, "firewall_apply_config", Mock()),
            (c, "ssh", Mock(side_effect=AssertionError)),
            (os, "fchown", Mock()),
            (w, "settings", lambda: release["settings"]),
            (w, "auth_record", lambda: {}),
            (w, "cmd", Mock()),
        ]:
            self.enterContext(patch.object(mod, name, value))
        self.n = release["node"].copy()
        self.d = dict(w.default_config(), nodes=[self.n])
        w.write_config(self.d)
        self.p = c.keypath(a)
        self.p.parent.mkdir()
        self.p.write_text("old")
        self.pub = self.p.with_name(a + ".pub")
        self.pub.write_text("old")
        self.history = self.root / "incident.json"
        self.history.write_text("history")

    def remove(self):
        return w.perform("remove_node", dict(ip=a, confirm="yes"))

    def test_armed_removal_preserves_receiver(self):
        self.d.update(protection=True, authorization="old")
        w.write_config(self.d)
        with self.assertRaisesRegex(ValueError, "administrator password"):
            self.remove()
        self.assertTrue(w.draft()["protection"])
        self.assertEqual(w.draft()["authorization"], "old")
        self.assertEqual(w.draft()["nodes"], [self.n])
        self.assertTrue(self.p.exists() and self.pub.exists())
        c.firewall_apply_config.assert_not_called()

    def check_removed(self):
        self.assertEqual(w.draft()["nodes"], [])
        self.assertFalse(self.p.exists() or self.pub.exists())
        self.assertEqual((self.root / "known_hosts").read_text(), "")
        self.assertEqual(self.history.read_text(), "history")
        self.assertFalse(w.draft()["protection"])
        self.assertEqual(c.firewall_apply_config.call_args.args[0]["nodes"], [])
        w.cmd.assert_not_called()

    def test_unreachable(self):
        with self.assertRaises(ValueError):
            w.perform("remove_node", dict(ip=a))
        self.remove()
        self.check_removed()
        c.ssh.assert_not_called()

    def test_missing_pin_and_keys(self):
        self.n.clear()
        self.n.update(ip=a, name="PVE", local=False)
        w.write_config(self.d)
        self.p.unlink()
        self.pub.unlink()
        self.remove()
        self.check_removed()

    def test_interrupted(self):
        c.firewall_apply_config.side_effect = OSError
        with self.assertRaisesRegex(ValueError, "Removal pending"):
            self.remove()
        self.assertIsNone(c.guarded_power(self.n, "old"))
        c.firewall_apply_config.side_effect = None
        c.finish_removal()
        self.check_removed()

    def test_inflight(self):
        self.d.update(protection=True, authorization="old")
        w.write_config(self.d)
        started = threading.Event()

        def send(n, command):
            started.set()
            import time

            for _ in range(200):
                if (self.root / ".removal").exists():
                    break
                time.sleep(0.01)
            time.sleep(0.1)
            return 0, "PVEUPS_ACCEPTED_V1"

        c.ssh.side_effect = send
        thread = threading.Thread(target=c.guarded_power, args=(self.n, "old"))
        thread.start()
        self.assertTrue(started.wait(2))
        w.disarm(self.d)
        w.write_config(self.d)
        self.assertIn("in flight", self.remove())
        thread.join()
        self.check_removed()
        self.assertIsNone(c.guarded_power(self.n, "old"))
        c.ssh.assert_called_once()

    def test_replacement(self):
        self.remove()

        def cmd(args, **kw):
            if args[0] == "ssh-keygen":
                import subprocess

                subprocess.run(args, check=True)
            if args[0] == "ip":
                return json.dumps([{"src": "192.0.2.1"}])
            if args[0] == "runuser":
                return self.pub.read_text()

        w.cmd.side_effect = cmd
        with patch.object(os, "chown"), patch.object(
            w.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())
        ), patch.object(Path, "lstat", autospec=True, side_effect=self.fake_stat), patch.object(
            w, "reconcile"
        ):
            result = w.perform("save_node", dict(name="PVE", ip=a))
            self.assertIn("script", result)
        self.assertTrue(self.p.read_text().startswith("-----BEGIN OPENSSH"))
        self.assertIsNone(c.guarded_power(self.n, "old"))
        fields = dict(ip=a, hostkey="ssh-ed25519 " + key, confirm="yes", fingerprint="wrong")
        with self.assertRaises(ValueError):
            w.perform("pin", fields)
        fields["fingerprint"] = "SHA256:" + base64.b64encode(
            hashlib.sha256(base64.b64decode(key)).digest()
        ).decode().rstrip("=")
        with patch.object(w, "verify_receiver"), patch.object(w, "testing_save"), patch.object(
            w, "reconcile"
        ):
            w.perform("pin", fields)
        self.assertEqual(w.draft()["nodes"][0]["hostkey"], fields["hostkey"])

    def fake_stat(self, p):
        st = os.lstat(p)
        return os.stat_result((*st[:4], 0, *st[5:])) if p == self.p else st


if __name__ == "__main__":
    unittest.main(verbosity=2)
