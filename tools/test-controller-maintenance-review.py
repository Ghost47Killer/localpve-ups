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


    def test_removed_endpoint_review_requires_fresh_identity(self):
        address="192.0.2.11"
        def inspect():
            return review["inspect_snapshot"](self.cfg,self.state,self.web,self.update,
                REV,ENROLL,ID,self.c,monitor_owner=os.geteuid(),root_owner=os.geteuid(),
                clock=lambda:101,absent_target=address)
        with self.assertRaises(Refused):
            inspect()
        self.write(self.cfg/"config.json",dict(self.config,nodes=[]))
        self.assertEqual(inspect()["status"],"local_preflight_pass")
        self.write(self.cfg/"config.json",dict(self.config,nodes=[dict(ip=address,enrollment_id="d"*32)]))
        with self.assertRaises(Refused):
            inspect()

    def test_fresh_fence_precedes_key_and_resumes(self):
        from types import SimpleNamespace
        from contextlib import contextmanager
        from hashlib import sha256
        adapter=runpy.run_path("tools/controller-receiver-maintenance.py")
        broker,shutdown=self.root/"broker",self.root/"shutdown"
        for p in (broker,shutdown):
            p.touch(mode=0o600)
        lease=core["MaintenanceLease"](self.cfg,broker,shutdown,owner=os.geteuid())
        @contextmanager
        def locked():
            with lease.exclusive():
                yield lease
        digest=lambda d:sha256(json.dumps(d,sort_keys=True).encode()).hexdigest()
        config=dict(self.config,nodes=[])
        put=lambda p,v,m:(p.write_text(v),p.chmod(m))
        # Fixture reader uses current test owner; no actual root operations.
        def safe_json(path,owner,optional=False):
            return review["safe_json"](path,os.geteuid(),optional=optional)
        c=SimpleNamespace(cfg=self.cfg,locked=locked,config=lambda:config,
            source=lambda target:"192.0.2.10",c=dict(core,put=put),
            r=dict(review,safe_json=safe_json),t=dict(digest=digest,artifacts=lambda:{"candidate":"fixture"}),
            pre=dict(fingerprint=lambda key:"SHA256:"+"N"*43))
        def reviewer(c,data,plan,identity,fence=None):
            if fence is not None:
                self.assertEqual(lease.read(),fence)
            return True
        calls=[]
        def key_stage(c,plan):
            self.assertEqual(lease.read()["enrollment"],plan["enrollment"])
            calls.append(plan["enrollment"])
            if len(calls)==1:
                raise ValueError("interrupted after fence")
            return dict(source=plan["source"],target=plan["target"],host_pin=plan["host_pin"],
                enrollment=plan["enrollment"],key_pin="SHA256:"+"N"*43,public_key="fixture")
        begin=adapter["begin_fresh"]
        args=(c,"192.0.2.11","SHA256:"+"H"*43,"SHA256:"+"K"*43)
        with self.assertRaises(ValueError):
            begin(*args,key_stage=key_stage,reviewer=reviewer)
        self.assertTrue((self.cfg/".receiver-maintenance.json").exists())
        result=begin(*args,key_stage=key_stage,reviewer=reviewer)
        self.assertEqual(calls[0],calls[1])
        self.assertEqual(result["status"],"fresh_key_staged")
        self.assertFalse(result["activation_authorized"])
        with self.assertRaises(ValueError):
            begin(c,"192.0.2.12",args[2],args[3],key_stage=key_stage,reviewer=reviewer)
        self.assertEqual(len(calls),2)
        self.assertTrue((self.cfg/".receiver-maintenance.json").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
