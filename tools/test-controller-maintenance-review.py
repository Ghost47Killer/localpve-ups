"""Controller review and updater/removal fence tests, no host operations."""
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

review = runpy.run_path("tools/check-controller-maintenance.py")
core = runpy.run_path("src/pveups.py")
upgrade = runpy.run_path("updates/pveups-upgrade.py")
browser = runpy.run_path("updates/browser-update.py")
Refused = review["ReviewRefused"]
REV, ENROLL, ID = "a"*32, "b"*32, "c"*64


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg, self.state, self.web, self.update = [self.root / x for x in ("cfg","state","web","update")]
        for path in (self.cfg, self.state, self.web, self.update):
            path.mkdir(mode=0o700)
        self.config = dict(protection=False, revision=REV, generation="fixture", poll=10,
                           nodes=[dict(enrollment_id=ENROLL, receiver="live", hostkey="fixture")],
                           ups=[dict(ip="192.0.2.5")])
        self.telemetry = dict(at=100, generation="fixture", readings={"192.0.2.5": "utility"})
        self.write(self.cfg / "config.json", self.config)
        self.write(self.state / "telemetry.json", self.telemetry)
        self.c = dict(core, utility_reading=lambda r: r == "utility")

    def write(self, path, data):
        path.write_text(json.dumps(data))
        path.chmod(0o600)

    def inspect(self):
        return review["inspect_snapshot"](self.cfg, self.state, self.web, self.update,
                                           REV, ENROLL, ID, self.c, monitor_owner=os.geteuid(),
                                           root_owner=os.geteuid(), clock=lambda: 101)

    def test_clean_review_no_authorization_or_mutation(self):
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        self.assertFalse(self.inspect()["migration_authorized"])
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})

    def test_armed_stale_or_ambiguous_config(self):
        for change in (dict(protection=True), dict(authorization="old"), dict(revision="other"),
                       dict(manual_override={"ip":"x"}), dict(nodes=self.config["nodes"]*2)):
            with self.subTest(change=change):
                self.write(self.cfg / "config.json", dict(self.config, **change))
                with self.assertRaises(Refused):
                    self.inspect()

    def test_pending_or_uncertain_operations(self):
        for path, data in (
            (self.web / ".manual-job.json", {"state":"queued"}),
            (self.web / ".manual-job.json", {"state":"uncertain"}),
            (self.update / "request.json", {"at":1}),
            (self.update / "operation.json", {"state":"failed"}),
            (self.state / "manual-operation.json", {"status":"running"}),
            (self.state / "automatic-operation-abc.json", {"status":"finished","nodes":{"n":{"state":"uncertain"}}}),
            (self.state / "incident.json", {"sent":{"delivery":{"n":{"state":"dispatching"}}}}),
        ):
            with self.subTest(path=path, data=data):
                self.write(path, data)
                with self.assertRaises(Refused):
                    self.inspect()
                path.unlink()

    def test_terminal_history_is_not_replayed(self):
        self.write(self.state / "manual-operation.json", {"status":"finished","nodes":{"n":{"state":"accepted"}}})
        self.write(self.web / ".manual-job.json", {"state":"completed"})
        self.assertEqual(self.inspect()["status"], "local_preflight_pass")

    def test_stale_or_unknown_utility(self):
        for change in (dict(at=0), dict(at=102), dict(generation="wrong"), dict(readings={})):
            self.write(self.state / "telemetry.json", dict(self.telemetry, **change))
            with self.assertRaises(Refused):
                self.inspect()

    def test_dangling_marker_and_unsafe_record(self):
        marker = self.cfg / ".removal"
        marker.symlink_to("missing")
        with self.assertRaises(Refused):
            self.inspect()
        marker.unlink()
        path = self.state / "incident.json"
        path.symlink_to("missing")
        with self.assertRaises(OSError):
            self.inspect()

    def test_console_upgrade_refuses_fence_before_other_checks(self):
        (self.cfg / ".receiver-maintenance.json").symlink_to("missing")
        from types import SimpleNamespace
        with self.assertRaises(upgrade["MaintenanceBlocked"]):
            upgrade["maintenance_preflight"](SimpleNamespace(CFG=self.cfg, STATE=self.state), None, {}, False)

    def test_browser_update_fence(self):
        (self.cfg / ".receiver-maintenance.json").write_text("corrupt")
        with patch.dict(browser["require_receiver_idle"].__globals__, CFG=self.cfg):
            with self.assertRaises(browser["Blocked"]):
                browser["require_receiver_idle"]()
            self.assertEqual(browser["status"]()["state"], "receiver_maintenance")

    def test_removal_recovery_refuses_fence(self):
        (self.cfg / ".receiver-maintenance.json").write_text("corrupt")
        marker = self.cfg / ".removal"
        marker.write_text("192.0.2.5")
        with patch.dict(core["finish_removal"].__globals__, CFG=self.cfg):
            with self.assertRaises(RuntimeError):
                core["finish_removal"]()
        self.assertTrue(marker.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
