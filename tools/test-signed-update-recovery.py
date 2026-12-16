"""Disposable signed update recovery filesystem tests, no system service calls."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("upgrade", "updates/pveups-upgrade.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for d in ("cfg","system","backups","lib","maintenance"):
            (root/d).mkdir(mode=0o700)
        self.root = root
        self.enterContext(patch.multiple(m, BACKUPS=root/"backups", SYSTEM=root/"system",
                                         MSTATE=root/"maintenance"))
        self.backup = m.BACKUPS/"pveups-pre-1.0.3-abcdefgh"
        self.backup.mkdir(mode=0o700)
        def put(path, raw, mode=0o644, gid=0):
            path.write_text(raw)
            path.chmod(mode)
        self.c = SimpleNamespace(CFG=root/"cfg", APP=root/"lib/pveups.py",
            UNIT=m.SYSTEM/"pveups.service", FWUNIT=m.SYSTEM/"pveups-firewall.service", put=put)
        self.w = SimpleNamespace(LIB=root/"lib", cmd=Mock(), active=Mock(return_value=True),
                                 firewall_ok=Mock(return_value=True))
        self.signed = dict(version="1.0.3", commit="b"*40, sequence=4, previous="1.0.2",
                           previous_commit="a"*40, previous_sequence=3, channel="development")
        self.changes = {p:"new " + p.name for p in m.managed_paths(self.c,self.w)}
        for p in self.changes:
            put(p,"old " + p.name,0o600)
        # Ownership is the test runner, not root. Preserve all other checks.
        self.enterContext(patch.object(m, "checked", side_effect=lambda p:p.stat()))
        self.enterContext(patch.object(m, "read_private", side_effect=lambda p, **kw:p.read_text()))
        self.enterContext(patch.object(m, "private_backup", side_effect=lambda p:p))
        self.enterContext(patch.object(m, "install_boot_gates"))
        self.invalidate = self.enterContext(patch.object(m, "invalidate_pending_indexes"))
        self.services = self.enterContext(patch.object(m, "recover_services"))
        self.operation = m.MSTATE/"operation.json"
        put(self.operation,m.canonical(dict(state="running",commit="b"*40,version="1.0.3")),0o600)

    def prepare(self):
        return m.prepare_recovery(self.c,self.w,self.changes,{},self.backup,
                                  "table inet pveups_guard {}",True,True,self.signed)

    def test_utility_loss_during_backup_refuses_before_write_fence(self):
        before = {p: p.read_bytes() for p in self.changes}

        def final_admission():
            # The final admission is deliberately after the durable plan
            # and the boot-gate preparation, not before slow backup writes.
            self.assertTrue((self.backup / "plan.json").is_file())
            m.install_boot_gates.assert_called_once()
            self.assertFalse((self.c.CFG / m.RECOVERY).exists())
            self.assertFalse((self.c.CFG / m.WRITE_FENCE).exists())
            raise m.MaintenanceBlocked("Utility lost during backup")

        with self.assertRaisesRegex(m.MaintenanceBlocked, "Utility lost"):
            m.prepare_recovery(self.c, self.w, self.changes, {}, self.backup,
                               "table inet pveups_guard {}", True, True,
                               self.signed, before_publish=final_admission)
        self.assertEqual({p: p.read_bytes() for p in self.changes}, before)
        self.assertFalse((self.c.CFG / m.RECOVERY).exists())
        self.assertFalse((self.c.CFG / m.WRITE_FENCE).exists())
        self.w.cmd.assert_not_called()
        self.invalidate.assert_not_called()

    def test_interruption_at_each_replacement_boundary(self):
        # Each iteration begins from the identical original installation.
        for count in range(len(self.changes)+1):
            with self.subTest(count=count):
                r = self.prepare()
                r = m.write_fence(self.c,self.w,r,"writing")
                for p in list(self.changes)[:count]:
                    self.c.put(p,self.changes[p],0o600)
                self.assertEqual(m.recover_signed(self.c,self.w),"rolled_back")
                self.assertTrue(all(p.read_text()=="old "+p.name for p in self.changes))
                self.assertFalse((self.c.CFG/m.RECOVERY).exists())
                self.assertEqual(json.loads(self.operation.read_text())["state"],"rolled_back")

    def test_repeated_rollback_after_partial_restore(self):
        r = self.prepare()
        r = m.write_fence(self.c,self.w,r,"writing")
        for p,new in self.changes.items():
            self.c.put(p,new,0o600)
        old_put = self.c.put
        calls = [0]
        def interrupted(p, raw, *args):
            if p in self.changes:
                calls[0] += 1
                if calls[0] == 3:
                    raise OSError("interrupted rollback")
            old_put(p,raw,*args)
        self.c.put = interrupted
        with self.assertRaises(OSError):
            m.recover_signed(self.c,self.w)
        self.c.put = old_put
        self.assertTrue((self.c.CFG/m.RECOVERY).exists())
        self.assertEqual(m.recover_signed(self.c,self.w),"rolled_back")

    def test_committed_activation_is_not_rolled_back(self):
        r = self.prepare()
        for p,new in self.changes.items():
            self.c.put(p,new,0o600)
        m.marker(self.c,r,"committed")
        self.assertEqual(m.recover_signed(self.c,self.w),"committed")
        self.assertTrue(all(p.read_text()==new for p,new in self.changes.items()))
        self.assertEqual(json.loads(self.operation.read_text())["state"],"completed")
        self.services.assert_not_called()

    def test_firewall_guard_never_runs_normal_firewall_with_write_fence(self):
        ns = {"__name__": "fixture"}
        exec(compile(m.FIREWALL_GUARD_SOURCE, "guard", "exec"), ns)
        runner = Mock(return_value=SimpleNamespace(returncode=0))
        fence = self.root / "write-fence"
        self.assertEqual(ns["guard"](fence, runner), 0)
        runner.assert_not_called()
        fence.symlink_to(self.root/"missing")
        self.assertEqual(ns["guard"](fence, runner), 1)
        self.assertEqual(runner.call_count, 3)
        self.assertEqual(runner.call_args_list[0].args[0], [ns["NFT"],"list","table","inet","pveups_guard"])
        self.assertEqual(runner.call_args_list[1].args[0], [ns["NFT"],"-c","-f","-"])
        self.assertEqual(runner.call_args_list[2].args[0], [ns["NFT"],"-f","-"])
        batch = runner.call_args_list[2].kwargs["input"]
        self.assertTrue(batch.startswith("delete table inet pveups_guard"))
        self.assertEqual(batch.count("policy drop"), 3)
        self.assertNotIn("flush ruleset", batch)
        runner.reset_mock()
        runner.return_value = SimpleNamespace(returncode=1)
        self.assertEqual(ns["guard"](fence, runner), 1)
        self.assertTrue(runner.call_args_list[-1].kwargs["input"].startswith("table inet pveups_guard"))

    def test_index_invalidation_absent_and_existing_stamp(self):
        spec = importlib.util.spec_from_file_location("index_upgrade", "updates/pveups-upgrade.py")
        real = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(real)
        state = self.root / "state"
        state.mkdir(mode=0o700)
        c = SimpleNamespace(STATE=state, MON="fixture-monitor")
        with patch.object(real.pwd, "getpwnam", side_effect=KeyError):
            real.invalidate_pending_indexes(c)
        directory = state/"automatic-pending"
        directory.mkdir(mode=0o700)
        ready = directory/"ready.json"
        pending = directory/("a"*32+".json")
        for path in (ready,pending):
            path.write_text("fixture")
            path.chmod(0o600)
        with patch.object(real.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.geteuid())):
            real.invalidate_pending_indexes(c)
        self.assertFalse(ready.exists())
        self.assertTrue(pending.exists())

    def test_unresolved_manual_job_blocks_signed_maintenance(self):
        for state in ("queued", "running", "uncertain"):
            with self.subTest(state=state):
                with self.assertRaises(m.MaintenanceBlocked):
                    m.signed_idle(SimpleNamespace(read_manual_job=lambda: {"state":state}))
        m.signed_idle(SimpleNamespace(read_manual_job=lambda: {"state":"completed"}))
        with self.assertRaises(m.MaintenanceBlocked):
            m.signed_idle(SimpleNamespace(read_manual_job=lambda: None), {"manual_override": True})

    def test_drift_and_corrupt_backup_refused(self):
        self.prepare()
        p = next(iter(self.changes))
        p.write_text("unexpected")
        with self.assertRaises(m.MaintenanceBlocked):
            m.recover_signed(self.c,self.w)
        self.assertTrue((self.c.CFG/m.RECOVERY).exists())
        p.write_text("old "+p.name)
        (self.backup/p.name).write_text("tampered")
        with self.assertRaises(m.MaintenanceBlocked):
            m.recover_signed(self.c,self.w)
        self.services.assert_not_called()

if __name__ == "__main__":
    unittest.main(verbosity=2)
