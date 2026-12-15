"""Persistent maintenance fence and actual bundled dispatch gates."""
import fcntl
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

m = runpy.run_path("src/pveups_modules/controller_maintenance.py")
core = runpy.run_path("src/pveups.py")
Refused = m["MaintenanceRefused"]
REV, ENROLL, ID = "a"*32, "b"*32, "c"*64


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg = self.root / "config"
        self.state = self.root / "state"
        self.cfg.mkdir(mode=0o700)
        self.state.mkdir(mode=0o700)
        self.broker = self.root / "broker.lock"
        self.shutdown = self.state / "shutdown-controller-host.lock"
        for path in (self.broker, self.shutdown):
            path.touch(mode=0o600)
        self.lease = self.new_lease()

    def new_lease(self):
        return m["MaintenanceLease"](self.cfg, self.broker, self.shutdown, owner=os.geteuid())

    def begin(self):
        with self.lease.exclusive():
            return self.lease.begin(REV, ENROLL, ID, lambda _: True)

    def test_persists_after_interruption_and_reconstruction(self):
        with self.assertRaises(RuntimeError):
            with self.lease.exclusive():
                self.lease.begin(REV, ENROLL, ID, lambda _: True)
                raise RuntimeError("interrupted")
        self.assertTrue(m["maintenance_blocked"](self.cfg))
        with self.new_lease().exclusive() as lease:
            self.assertEqual(lease.read(), m["maintenance_record"](REV, ENROLL, ID))
            with self.assertRaises(Refused):
                lease.begin(REV, ENROLL, ID, lambda _: True)
            lease.release(REV, ENROLL, ID, lambda _: True)
        self.assertFalse(m["maintenance_blocked"](self.cfg))

    def test_active_management_or_shutdown_blocks_begin(self):
        for path, mode in ((self.broker, fcntl.LOCK_EX), (self.shutdown, fcntl.LOCK_SH),
                           (self.shutdown, fcntl.LOCK_EX)):
            with self.subTest(path=path, mode=mode), path.open("rb") as lock:
                fcntl.flock(lock, mode | fcntl.LOCK_NB)
                with self.assertRaises(Refused):
                    self.begin()
        self.assertFalse(m["maintenance_blocked"](self.cfg))

    def test_guard_and_exact_identity_required(self):
        with self.lease.exclusive():
            with self.assertRaises(Refused):
                self.lease.begin(REV, ENROLL, ID, lambda _: False)
            self.lease.begin(REV, ENROLL, ID, lambda _: True)
            for revision, guard in (("d"*32, lambda _: True), (REV, lambda _: False)):
                with self.assertRaises(Refused):
                    self.lease.release(revision, ENROLL, ID, guard)
        self.assertTrue(m["maintenance_blocked"](self.cfg))

    def test_corrupt_and_dangling_fence_fail_closed(self):
        path = self.lease.path
        path.symlink_to("missing")
        self.assertTrue(m["maintenance_blocked"](self.cfg))
        with self.lease.exclusive():
            with self.assertRaises(OSError):
                self.lease.read()
        path.unlink()
        path.write_text("corrupt")
        path.chmod(0o600)
        with self.lease.exclusive():
            with self.assertRaises(ValueError):
                self.lease.release(REV, ENROLL, ID, lambda _: True)
        self.assertTrue(m["maintenance_blocked"](self.cfg))

    def test_no_lease_no_write(self):
        with self.assertRaises(Refused):
            self.lease.begin(REV, ENROLL, ID, lambda _: True)
        self.assertFalse(m["maintenance_blocked"](self.cfg))

    def test_actual_controller_gate_blocks_manual_and_automatic_targets(self):
        self.begin()
        g = core["acquire_targets"].__globals__
        with patch.dict(g, CFG=self.cfg, STATE=self.state):
            self.assertIsNone(core["acquire_targets"]([{"ip": "192.0.2.2"}]))
            self.assertIsNone(core["acquire_targets"]([{"ip": "192.0.2.2", "local": True}]))
            with patch.dict(g, ssh=lambda *_: self.fail("SSH must not run")):
                self.assertIsNone(core["guarded_request"]({"ip": "192.0.2.2"}, None, "pveups-poweroff-v1"))
            with self.lease.exclusive():
                self.lease.release(REV, ENROLL, ID, lambda _: True)
            locks = core["acquire_targets"]([{"ip": "192.0.2.2"}])
            self.assertIsNotNone(locks)
            core["release_targets"](locks)

    def test_existing_lock_symlink_refused(self):
        self.broker.unlink()
        self.broker.symlink_to(self.shutdown)
        with self.assertRaises(OSError):
            self.begin()


if __name__ == "__main__":
    unittest.main(verbosity=2)
