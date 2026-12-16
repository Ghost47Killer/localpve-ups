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


    def test_fresh_publication_receipt_and_disabled_policy(self):
        from types import SimpleNamespace
        from hashlib import sha256
        adapter=runpy.run_path("tools/controller-receiver-maintenance.py")
        digest=lambda value:sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()
        host,key="SHA256:"+"H"*43,"SHA256:"+"N"*43
        c=SimpleNamespace(c=dict(keyline=lambda s:s),t=dict(digest=digest),
                          pre=dict(fingerprint=lambda s:host))
        original=dict(self.config,nodes=[])
        plan=dict(target="192.0.2.11",host_pin=host,enrollment=ENROLL,revision=REV,config_sha256=digest(original))
        stage=dict(status="staged_key_absent",enrollment=ENROLL,key_pin=key,stage_sha256="a"*64,
                   ledger_sha256="b"*64,shutdown_access_enabled=False)
        publication=adapter["fresh_publication_plan"](c,plan,stage,"host-public",dict(key_pin=key))
        updated=adapter["fresh_updated_config"](c,original,plan,publication)
        self.assertEqual(original["nodes"],[])
        self.assertFalse(updated["protection"])
        node=updated["nodes"][0]
        self.assertEqual(node["policy_mode"],"disabled")
        self.assertEqual(node["receiver_protocol"],2)
        self.assertFalse(node["local"])
        self.assertEqual(node["cluster"],"")
        receipt=dict(status="restricted_key_published",enrollment=ENROLL,
                     fence_identity=publication["ticket"]["fence_identity"],key_pin=key,
                     ledger_sha256=stage["ledger_sha256"],controller_must_remain_fenced=True,
                     physical_poweroff_verified=False)
        adapter["validate_activation_receipt"](publication,receipt)
        for change in (dict(ledger_sha256="c"*64),dict(enrollment="d"*32),dict(physical_poweroff_verified=True)):
            with self.assertRaises(ValueError):
                adapter["validate_activation_receipt"](publication,dict(receipt,**change))
        with self.assertRaises(ValueError):
            adapter["fresh_publication_plan"](c,plan,dict(stage,shutdown_access_enabled=True),"host-public",dict(key_pin=key))
        with self.assertRaises(ValueError):
            adapter["fresh_updated_config"](c,dict(original,poll=20),plan,publication)

    def test_fresh_publish_verification_failure_retains_fence(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        from unittest.mock import Mock
        from hashlib import sha256
        adapter=runpy.run_path("tools/controller-receiver-maintenance.py")
        digest=lambda value:sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()
        host,key="SHA256:"+"H"*43,"SHA256:"+"N"*43
        original=dict(self.config,nodes=[])
        plan=dict(schema=1,target="192.0.2.11",source="192.0.2.10",host_pin=host,
                  retired_key_pin="SHA256:"+"K"*43,revision=REV,enrollment=ENROLL,
                  config_sha256=digest(original),artifacts={"fixture":1})
        self.write(self.cfg/".fresh-receiver-plan.json",plan)
        broker,shutdown=self.root/"broker",self.root/"shutdown"
        for p in (broker,shutdown):
            p.touch(mode=0o600)
        lease=core["MaintenanceLease"](self.cfg,broker,shutdown,owner=os.geteuid())
        @contextmanager
        def locked():
            with lease.exclusive():
                yield lease
        with locked():
            lease.begin(REV,ENROLL,digest(plan),lambda _:True)
        stage=dict(status="staged_key_absent",enrollment=ENROLL,key_pin=key,stage_sha256="a"*64,
                   ledger_sha256="b"*64,shutdown_access_enabled=False)
        current=[original]
        def safe_json(path,owner,optional=False):
            return review["safe_json"](path,os.geteuid(),optional=optional)
        c=SimpleNamespace(cfg=self.cfg,locked=locked,config=lambda:current[0],
            c=dict(core,keyline=lambda s:s,put=lambda p,v,m:(p.write_text(v),p.chmod(m))),
            t=dict(digest=digest,artifacts=lambda:plan["artifacts"]),r=dict(safe_json=safe_json),
            pre=dict(fingerprint=lambda s:host),node=lambda d,a:d["nodes"][-1],
            pins=lambda d,n:(host,key),verify=Mock(side_effect=ValueError("unverified")))
        handoff=dict(key_pin=key)
        publication=adapter["fresh_publication_plan"](c,plan,stage,"host-public",handoff)
        self.write(self.cfg/".fresh-receiver-publication.json",publication)
        desired=adapter["fresh_updated_config"](c,original,plan,publication)
        receipt=dict(status="restricted_key_published",enrollment=ENROLL,
                     fence_identity=publication["ticket"]["fence_identity"],key_pin=key,
                     ledger_sha256=stage["ledger_sha256"],controller_must_remain_fenced=True,
                     physical_poweroff_verified=False)
        def reviewer(c,d,p,publication,identity,fence):
            self.assertEqual(lease.read(),fence)
            self.assertIn(d,(original,desired))
            return original,desired
        def publisher(c,p,o,d,h):
            current[0]=d
        with self.assertRaises(ValueError):
            adapter["publish_fresh"](c,receipt,key_stage=lambda *a:handoff,reviewer=reviewer,publisher=publisher)
        self.assertTrue((self.cfg/".receiver-maintenance.json").exists())
        self.assertFalse((self.cfg/".fresh-receiver-verified.json").exists())
        c.verify.side_effect=None
        result=adapter["publish_fresh"](c,receipt,key_stage=lambda *a:handoff,reviewer=reviewer,publisher=publisher)
        self.assertEqual(result["status"],"fresh_receiver_verified")
        self.assertTrue(result["active"])
        self.assertTrue((self.cfg/".receiver-maintenance.json").exists())


    def test_fresh_terminal_release_abort_and_stale_handoff(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        from unittest.mock import Mock
        from hashlib import sha256
        adapter=runpy.run_path("tools/controller-receiver-maintenance.py")
        digest=lambda value:sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()
        host,key="SHA256:"+"H"*43,"SHA256:"+"N"*43
        original=dict(self.config,nodes=[])
        plan=dict(schema=1,target="192.0.2.11",source="192.0.2.10",host_pin=host,
                  retired_key_pin="SHA256:"+"K"*43,revision=REV,enrollment=ENROLL,
                  config_sha256=digest(original),artifacts={"fixture":1})
        self.write(self.cfg/".fresh-receiver-plan.json",plan)
        broker,shutdown=self.root/"broker",self.root/"shutdown"
        for p in (broker,shutdown):
            p.touch(mode=0o600)
        lease=core["MaintenanceLease"](self.cfg,broker,shutdown,owner=os.geteuid())
        @contextmanager
        def locked():
            with lease.exclusive():
                yield lease
        with locked():
            lease.begin(REV,ENROLL,digest(plan),lambda _:True)
        stage=dict(status="staged_key_absent",enrollment=ENROLL,key_pin=key,stage_sha256="a"*64,
                   ledger_sha256="b"*64,shutdown_access_enabled=False)
        current=[original]
        def safe_json(path,owner,optional=False):
            return review["safe_json"](path,os.geteuid(),optional=optional)
        c=SimpleNamespace(cfg=self.cfg,locked=locked,config=lambda:current[0],
            c=dict(core,keyline=lambda s:s,put=lambda p,v,m:(p.write_text(v),p.chmod(m))),
            t=dict(digest=digest,artifacts=lambda:plan["artifacts"]),r=dict(safe_json=safe_json),
            pre=dict(fingerprint=lambda s:host),node=lambda d,a:d["nodes"][-1],
            pins=lambda d,n:(host,key),verify=Mock())
        handoff=dict(key_pin=key)
        publication=adapter["fresh_publication_plan"](c,plan,stage,"host-public",handoff)
        self.write(self.cfg/".fresh-receiver-publication.json",publication)
        desired=adapter["fresh_updated_config"](c,original,plan,publication)
        current[0]=desired
        receipt=dict(status="restricted_key_published",enrollment=ENROLL,
                     fence_identity=publication["ticket"]["fence_identity"],key_pin=key,
                     ledger_sha256=stage["ledger_sha256"],controller_must_remain_fenced=True,
                     physical_poweroff_verified=False)
        verified=dict(schema=1,controller_fence=digest(plan),publication_sha256=digest(publication),
                      receipt=receipt,revision=desired["revision"],enrollment=ENROLL)
        self.write(self.cfg/".fresh-receiver-verified.json",verified)
        def reviewer(c,d,p,publication,identity,fence):
            self.assertEqual(lease.read(),fence)
            self.assertIn(d,(original,desired))
            return original,desired
        kwargs=dict(key_stage=lambda *a:handoff,reviewer=reviewer)
        c.verify.side_effect=ValueError("offline")
        with self.assertRaises(ValueError):
            adapter["finish_fresh"](c,**kwargs)
        self.assertTrue((self.cfg/".receiver-maintenance.json").exists())
        self.assertFalse((self.cfg/".fresh-receiver-terminal.json").exists())
        c.verify.side_effect=None
        # First verify that a fabricated or mismatched abort cannot mutate.
        revoked=dict(status="activation_revoked",enrollment=ENROLL,
                     fence_identity=publication["ticket"]["fence_identity"],ledger_preserved=True,
                     shutdown_access_enabled=False)
        rollback=Mock(side_effect=lambda *a:current.__setitem__(0,original))
        with self.assertRaises(ValueError):
            adapter["abort_fresh"](c,dict(revoked,enrollment="d"*32),rollback=rollback,**kwargs)
        rollback.assert_not_called()
        # Test abort interruption after durable terminal intent.
        rollback.side_effect=ValueError("interrupted")
        with self.assertRaises(ValueError):
            adapter["abort_fresh"](c,revoked,rollback=rollback,**kwargs)
        self.assertTrue((self.cfg/".fresh-receiver-terminal.json").exists())
        with self.assertRaises(ValueError):
            adapter["publish_fresh"](c,receipt,**kwargs)
        with self.assertRaises(ValueError):
            adapter["finish_fresh"](c,**kwargs)
        rollback.side_effect=lambda *a:current.__setitem__(0,original)
        result=adapter["abort_fresh"](c,revoked,rollback=rollback,absent_reviewer=lambda *a:True,**kwargs)
        self.assertEqual(result["status"],"fresh_enrollment_aborted")
        self.assertFalse((self.cfg/".receiver-maintenance.json").exists())
        self.assertTrue((self.cfg/(".fresh-receiver-history-"+ENROLL+".json")).exists())
        with self.assertRaises(ValueError):
            adapter["begin_fresh"](c,plan["target"],host,plan["retired_key_pin"],**kwargs)
        # Separate success fixture: recreate the initial fenced state,
        # not a second real generation or a stale transaction retry.
        for p in (self.cfg/".fresh-receiver-terminal.json",self.cfg/(".fresh-receiver-history-"+ENROLL+".json")):
            p.unlink()
        current[0]=desired
        with locked():
            lease.begin(REV,ENROLL,digest(plan),lambda _:True)
        result=adapter["finish_fresh"](c,**kwargs)
        self.assertEqual(result["status"],"fresh_enrollment_complete")
        self.assertFalse(result["protection"])
        self.assertFalse((self.cfg/".receiver-maintenance.json").exists())


    def test_terminal_cleanup_archive_and_stale_generation(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        from unittest.mock import Mock
        from hashlib import sha256
        adapter=runpy.run_path("tools/controller-receiver-maintenance.py")
        digest=lambda value:sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()
        host,key="SHA256:"+"H"*43,"SHA256:"+"N"*43
        original=dict(self.config,nodes=[])
        plan=dict(schema=1,target="192.0.2.11",source="192.0.2.10",host_pin=host,
                  retired_key_pin="SHA256:"+"K"*43,revision=REV,enrollment=ENROLL,
                  config_sha256=digest(original),artifacts={"fixture":1})
        def safe_json(path,owner,optional=False):
            return review["safe_json"](path,os.geteuid(),optional=optional)
        @contextmanager
        def locked():
            yield None
        c=SimpleNamespace(cfg=self.cfg,locked=locked,c=dict(core,keyline=lambda s:s,
                           maintenance_sync=lambda p:None),
            t=dict(digest=digest,artifacts=lambda:plan["artifacts"]),r=dict(safe_json=safe_json),
            pre=dict(fingerprint=lambda s:host))
        stage=dict(status="staged_key_absent",enrollment=ENROLL,key_pin=key,stage_sha256="a"*64,
                   ledger_sha256="b"*64,shutdown_access_enabled=False)
        publication=adapter["fresh_publication_plan"](c,plan,stage,"host-public",dict(key_pin=key))
        revoked=dict(status="activation_revoked",enrollment=ENROLL,
                     fence_identity=publication["ticket"]["fence_identity"],
                     ledger_preserved=True,shutdown_access_enabled=False)
        terminal=dict(schema=1,action="abort",controller_fence=digest(plan),enrollment=ENROLL,
                      revision=REV,publication_sha256=digest(publication),revocation=revoked)
        history=dict(schema=1,plan=plan,publication=publication,verified=None,terminal=terminal)
        archive=self.cfg/(".fresh-receiver-history-"+ENROLL+".json")
        self.write(archive,history)
        for name,value in (("plan",plan),("publication",publication),("terminal",terminal)):
            self.write(self.cfg/(".fresh-receiver-"+name+".json"),value)
        directory=self.cfg/(".fresh-receiver-"+ENROLL)
        directory.mkdir()
        original_archive=archive.read_bytes()
        discard=Mock(side_effect=ValueError("interrupted"))
        args=dict(reviewer=lambda *a:True,discard=discard)
        cleanup=adapter["archive_completed_fresh"]
        with self.assertRaises(ValueError):
            cleanup(c,ENROLL,**args)
        self.assertTrue((self.cfg/".fresh-receiver-terminal.json").exists())
        # Simulate a crash after one matching active receipt was removed.
        (self.cfg/".fresh-receiver-plan.json").unlink()
        discard.side_effect=lambda *a:directory.rmdir()
        result=cleanup(c,ENROLL,**args)
        self.assertEqual(result["status"],"fresh_history_archived")
        self.assertFalse(result["already_complete"])
        self.assertEqual(archive.read_bytes(),original_archive)
        self.assertTrue(cleanup(c,ENROLL,**args)["already_complete"])
        with self.assertRaises(ValueError):
            adapter["reject_historical_key"](c,key,"d"*32)
        with self.assertRaises(ValueError):
            adapter["reject_historical_key"](c,plan["retired_key_pin"],"d"*32)
        adapter["reject_historical_key"](c,"SHA256:"+"Z"*43,"d"*32)
        self.write(self.cfg/".fresh-receiver-plan.json",dict(plan,enrollment="d"*32))
        with self.assertRaises(ValueError):
            cleanup(c,ENROLL,**args)
        self.assertEqual(archive.read_bytes(),original_archive)
        self.assertEqual(safe_json(self.cfg/".fresh-receiver-plan.json",0)["enrollment"],"d"*32)


if __name__ == "__main__":
    unittest.main(verbosity=2)
