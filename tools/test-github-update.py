"""Standard channel tests. No network, live files, services or power requests."""
import contextlib
import hashlib
import json
import os
import runpy
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

w = runpy.run_path("src/pveups-web.py")["gh_verify"].__globals__
old, new = "a"*40, "b"*40


class GitHubTests(unittest.TestCase):
    def setUp(self):
        self.pin = dict(commit=new, version="1.0.6", run_id=111,
                        migrations=json.loads(Path("release-channel.json").read_text())["migrations"][:20]
                        + ["1.0."+str(i) for i in range(7)])
        self.ci = dict(id=111, head_sha=new, event="push", head_branch="main", status="completed",
                       conclusion="success", repository=dict(full_name=w["GH_REPO"]),
                       path=".github/workflows/lab-regression.yml", name="PVEUPS regression checks")
        self.security = dict(self.ci, id=222, name="PVEUPS security checks",
                             path=".github/workflows/security.yml")
        self.security_runs = [self.security]
        self.compare = dict(status="ahead", merge_base_commit=dict(sha=old))
        self.files = {name:name.encode() for name in w["GH_FILES"]}
        self.manifest = "".join(hashlib.sha256(data).hexdigest()+"  "+path+"\n"
                                for path, data in self.files.items()).encode()
        self.ready = self.verify()[0]

    def fetch(self, key, limit):
        if key == "pin":
            return json.dumps(self.pin).encode()
        if key == "actions/runs/111":
            return json.dumps(self.ci).encode()
        if key == "security-runs/"+new:
            return json.dumps({"workflow_runs": self.security_runs}).encode()
        if key == "compare/"+old+"..."+new:
            return json.dumps(self.compare).encode()
        self.assertTrue(key.startswith(new+"/"))
        return self.manifest if key.endswith("SHA256SUMS") else self.files[key[41:]]

    def verify(self, expected=None):
        return w["gh_verify"](self.fetch, "1.0.5", old, expected)

    def test_grants_only_verified_bytes(self):
        self.assertEqual(self.verify(self.ready)[1], self.files)
        for name in self.files:
            with patch.dict(self.files, {name:b"changed"}), self.assertRaises(ValueError):
                self.verify(self.ready)
        self.manifest *= 2
        with self.assertRaises(ValueError):
            self.verify(dict(self.ready, digest=hashlib.sha256(self.manifest).hexdigest()))

    def test_ci_history_and_ancestry(self):
        for obj, edits in [(self.ci, dict(id=222)), (self.ci, dict(conclusion="failure")),
                           (self.ci, dict(head_sha=old)), (self.ci, dict(event="pull_request")),
                           (self.ci, dict(repository={"full_name":"other"})),
                           (self.compare, dict(status="diverged")), (self.pin, dict(version="1.0.4")),
                           (self.pin, dict(migrations=self.pin["migrations"][1:]))]:
            with patch.dict(obj, edits), self.assertRaises(ValueError):
                self.verify()
        with self.assertRaises(ValueError):
            self.verify(dict(self.ready, commit=old))
        with self.assertRaises(ValueError):
            w["gh_json"](b'{"version":1,"version":2}')

    def future_release(self):
        self.pin["version"] = "1.0.7"
        self.pin["migrations"].append("1.0.7")

    def test_future_update_requires_exact_successful_security_receipt(self):
        self.future_release()
        ready, _ = self.verify()
        self.assertEqual(ready["security_run"], 222)
        self.assertEqual(self.verify(ready)[1], self.files)
        for edits in (dict(head_sha=old), dict(event="pull_request"),
                      dict(head_branch="other"), dict(path=".github/workflows/other.yml"),
                      dict(name="other"), dict(repository={"full_name":"other"}),
                      dict(status="in_progress"), dict(conclusion="failure"),
                      dict(conclusion="cancelled"), dict(id=True)):
            with patch.dict(self.security, edits), self.assertRaises(ValueError):
                self.verify()
        self.security_runs = []
        with self.assertRaises(ValueError):
            self.verify()

    def test_newer_failed_security_run_blocks_stale_success(self):
        self.future_release()
        self.security_runs.append(dict(self.security, id=223, conclusion="failure"))
        with self.assertRaises(ValueError):
            self.verify()

    def test_security_receipt_change_requires_new_approval(self):
        self.future_release()
        ready, _ = self.verify()
        self.security_runs.append(dict(self.security, id=223))
        with self.assertRaisesRegex(ValueError, "security receipt changed"):
            self.verify(ready)

    def test_legacy_release_does_not_require_new_workflow(self):
        self.security_runs = []
        self.assertNotIn("security_run", self.verify()[0])

    def test_pin_changed_at_end(self):
        fetch = self.fetch
        def changed(key, limit):
            data = fetch(key, limit)
            if key == "pin":
                self.pin["commit"] = old
            return data
        self.fetch = changed
        with self.assertRaisesRegex(ValueError, "changed during"):
            self.verify(self.ready)

    def test_fixed_endpoints(self):
        for value in ("https://example.org", new+"/other", "actions/runs/1?url=x", "../pveups.py", "security-runs/"+new+"?x=1", "security-runs/../other"):
            with self.assertRaises(ValueError):
                w["gh_download"](None, {}, value, 10)

    def test_health(self):
        with self.assertRaises(ValueError):
            w["gh_admit"](dict(protection=True))
        with patch.dict(w, read_manual_job=lambda:None, active=lambda name:True,
                        monitor_command=lambda *a,**k:'{"generation":1,"at":0,"readings":{}}'):
            with self.assertRaises(ValueError):
                w["gh_admit"](dict(protection=False, ups=[dict(ip="192.0.2.1")], generation=1, poll=5))

    def test_signed_and_maintenance_fences(self):
        core=SimpleNamespace(CFG=Path("/fixture"),root=Mock(),vm_only=Mock())
        for marker in (".signed-release.json",".signed-provision.json",".receiver-maintenance.json",
                       ".update-recovery.json",".update-write-in-progress",".removal"):
            with patch.dict(w, core=lambda:core), patch.object(os.path, "lexists", lambda p:p.name==marker):
                with self.assertRaisesRegex(ValueError,"blocked"):
                    w["gh_guard"]()

    def test_full_update_guard_accepts_matching_versions_not_theme_baseline(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td)
            c = SimpleNamespace(CFG=cfg, VERSION="1.0.6", root=Mock(), vm_only=Mock())
            marker = [b"1.0.6"]
            def read(path, limit, mode=None):
                return marker[0] if path.name == ".managed" else (old.encode() if path.name == ".revision" else b"web")
            with patch.dict(w, core=lambda:c, WCFG=cfg, LIB=cfg, ui_update_read=read, firewall_ok=lambda:True), patch.object(os.path, "lexists", return_value=False):
                for version in ("1.0.5", "1.0.6", "1.0.7", "1.0.8", "1.0.19"):
                    c.VERSION = version
                    marker[0] = version.encode()
                    # WCFG metadata verification must remain active; emulate trusted root ownership.
                    with patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=0o40700, st_uid=0)):
                        self.assertEqual(w["gh_guard"](), old)
                        if version != "1.0.5":
                            with self.assertRaisesRegex(ValueError, "theme-only"):
                                w["ui_update_guard"]()
                marker[0] = b"1.0.5"
                with self.assertRaisesRegex(ValueError, "does not match"):
                    w["gh_guard"]()
                marker[0] = c.VERSION.encode()
                with patch.dict(w, firewall_ok=lambda:False), self.assertRaisesRegex(ValueError, "firewall"):
                    w["gh_guard"]()

    def test_full_update_provisions_shared_transport(self):
        import contextlib
        c = SimpleNamespace(administrator=Mock())
        with patch.dict(w, core=lambda:c, gh_guard=Mock(), provision_ui_update=Mock(side_effect=RuntimeError("stop after provisioning call"))):
            with self.assertRaisesRegex(RuntimeError, "stop after provisioning"):
                w["provision_github_update"]()
            w["provision_ui_update"].assert_called_once_with(theme_only=False)

    def test_confirm(self):
        state=dict(self.ready, state="ready", at=time.time())
        d=dict(revision="r",protection=False,ups=[])
        f=dict(revision="r",operation="install",confirm="yes",current="valid",commit=new)
        launch=Mock()
        with patch.dict(w,gh_guard=lambda:old,gh_unit=Mock(),gh_receipt=lambda:state,
                        read_manual_job=lambda:None,write_config=Mock(),gh_record=Mock(),
                        check_password=lambda password,r:password=="valid",auth_record=Mock(),
                        credential_identity=lambda rec:"fixture",cmd=launch):
            for edit in (dict(commit=old),dict(url="x"),dict(current=""),dict(revision="old"),dict(confirm="no")):
                with self.assertRaises(ValueError):
                    w["request_github_update"](d,dict(f,**edit))
            with patch.dict(state,at=time.time()-601),self.assertRaises(ValueError):
                w["request_github_update"](d,f)
            launch.assert_not_called()
            w["request_github_update"](d,f)
            launch.assert_called_once_with(["/usr/bin/systemctl","start","--no-block",w["GH_UNIT"]])
            with self.assertRaises(ValueError):
                w["request_github_update"](d,f)

    def test_armed_install_binds_password_and_revision_without_early_disarm(self):
        d=dict(revision="r",protection=True,authorization="a"*32,ups=[{"ip":"a"}],generation=1,poll=5)
        fields=dict(revision="r",operation="install",confirm="yes",current="valid",commit=new)
        state=dict(self.ready,state="ready",at=time.time())
        with patch.dict(w,gh_guard=lambda:old,gh_unit=Mock(),gh_receipt=lambda:state,
                        active=lambda name:True,core=lambda:SimpleNamespace(utility_reading=lambda r:r=="ok"),
                        monitor_command=lambda *a,**k:json.dumps(dict(generation=1,at=time.time(),readings={"a":"ok"})),
                        read_manual_job=lambda:None,write_config=Mock(),gh_record=Mock(),cmd=Mock(),
                        check_password=lambda password,r:password=="valid",auth_record=Mock(),
                        credential_identity=lambda rec:"fixture"):
            with self.assertRaises(ValueError):
                w["request_github_update"](d,dict(fields,current="bad"))
            w["request_github_update"](d,fields)
            self.assertTrue(w["gh_record"].call_args.kwargs["armed"])
            self.assertTrue(d["protection"])
            self.assertEqual(d["authorization"],"a"*32)
            self.assertNotEqual(d["revision"],"r")

    def test_check_while_armed_does_not_mutate_configuration(self):
        d=dict(revision="r",protection=True,authorization="authorized",ups=[])
        original=dict(d)
        with patch.dict(w,gh_guard=lambda:old,gh_unit=Mock(),gh_receipt=lambda:dict(state="idle"),
                        gh_admit=Mock(),write_config=Mock(),gh_record=Mock(),check_password=Mock(),
                        auth_record=Mock(),credential_identity=lambda rec:"fixture",cmd=Mock()):
            w["request_github_update"](d,dict(operation="check",revision="r"))
            self.assertEqual(d,original)
            for name in ("write_config","gh_admit","check_password"):
                w[name].assert_not_called()
            self.assertIsNone(w["gh_record"].call_args.kwargs["expected"])
            self.assertEqual(w["gh_record"].call_args.kwargs["revision"],"r")

    def test_worker_check_never_installs_or_demands_disarm(self):
        q=dict(state="queued",revision="r",old=old,expected=None,at=time.time(),
               auth=hashlib.sha256(json.dumps("fixture").encode()).hexdigest())
        c=SimpleNamespace(VERSION="1.0.5",root=Mock())
        with patch.dict(os.environ,INVOCATION_ID="test"), patch.dict(w,core=lambda:c,
                    ui_update_lock=lambda *a,**k:contextlib.nullcontext(),gh_receipt=lambda:q,
                    draft=lambda:dict(revision="r",protection=True),credential_identity=lambda rec:"fixture",
                    auth_record=Mock(),gh_guard=lambda:old,gh_admit=Mock(),gh_unit=Mock(),
                    ui_update_open_egress=Mock(),ui_update_nft=Mock(),ui_update_addresses=lambda user:{},
                    gh_download=lambda user,addr,k,n:self.fetch(k,n),ui_update_cleanup_rules=Mock(),
                    gh_apply=Mock(),gh_record=Mock()):
            w["run_github_update"]()
            w["gh_admit"].assert_not_called()
            w["gh_apply"].assert_not_called()
            w["ui_update_cleanup_rules"].assert_called_once()
            self.assertEqual(w["gh_record"].call_args.args[0],"ready")

    def test_worker_closes_egress_and_rechecks(self):
        calls=[]
        q=dict(state="queued",revision="r",old=old,expected=self.ready,at=time.time(),
               auth=hashlib.sha256(json.dumps("fixture").encode()).hexdigest())
        c=SimpleNamespace(VERSION="1.0.5",root=Mock())
        with patch.dict(os.environ,INVOCATION_ID="test"), patch.dict(w,core=lambda:c,
                    ui_update_lock=lambda *a,**k:contextlib.nullcontext(),gh_receipt=lambda:q,
                    draft=lambda:dict(revision="r"),credential_identity=lambda rec:"fixture",
                    auth_record=Mock(),gh_guard=lambda:old,gh_admit=Mock(),gh_unit=Mock(),
                    ui_update_open_egress=lambda user:calls.append("open"),ui_update_nft=Mock(),
                    ui_update_addresses=lambda user:{},gh_download=lambda user,addr,k,n:self.fetch(k,n),
                    ui_update_cleanup_rules=lambda:calls.append("close"),
                    gh_apply=lambda files,info,approve:calls.append("apply"),
                    gh_record=lambda state,**kw:calls.append(state)):
            w["run_github_update"]()
            self.assertEqual(calls,["checking","open","close","installing","apply","applied"])
            calls.clear()
            self.ci["status"]="queued"
            with self.assertRaises(ValueError):
                w["run_github_update"]()
            self.assertEqual(calls,["checking","open","close","failed"])


if __name__=="__main__":
    unittest.main(verbosity=2)
