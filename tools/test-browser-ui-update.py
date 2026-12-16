"""Browser UI updater: pure fixtures; no physical transport or live services."""
import hashlib
import json
from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

w = runpy.run_path("src/pveups-web.py")
verify = w["ui_update_verified"]
sha = "a"*40
raw = Path("ui/theme.json").read_bytes()
digest = hashlib.sha256(raw).hexdigest()


class BrowserThemeTests(unittest.TestCase):
    def setUp(self):
        self.head = dict(ref="refs/heads/main", object=dict(sha=sha))
        self.run = dict(id=42, head_sha=sha, head_branch="main", event="push", status="completed",
                        conclusion="success", name="PVEUPS UI theme checks", path=".github/workflows/ui-theme.yml",
                        repository=dict(full_name="Ghost47Killer/localpve-ups"))
        self.raw = raw
        self.checksum = (digest+"  ui/theme.json\n").encode()
        self.phase = Mock()
    def fetch(self,path,limit):
        data={"head":json.dumps(self.head).encode(),"runs:"+sha:json.dumps(dict(workflow_runs=[self.run])).encode(),
              sha+"/ui/theme.json":self.raw,sha+"/ui/theme.sha256":self.checksum}[path]
        self.assertLessEqual(len(data),limit)
        return data
    def test_exact_main_and_schema(self):
        self.assertEqual(verify(self.fetch,self.phase),(sha,digest,raw,42))
        self.phase.assert_any_call("downloading",available=sha)
        self.phase.assert_any_call("verifying",run=42)
    def test_ci_refusal(self):
        for key,value in (("conclusion","failure"),("head_sha","b"*40),("event","pull_request"),("path","other.yml"),
                          ("repository",{"full_name":"different/repo"})):
            with self.subTest(key=key):
                old=self.run[key];self.run[key]=value
                with self.assertRaises(ValueError): verify(self.fetch,self.phase)
                self.run[key]=old
    def test_digest_and_schema_refusal(self):
        self.raw=b'{"schema":1,"palette":"evil"}'
        with self.assertRaises(ValueError): verify(self.fetch,self.phase)
        self.checksum=(hashlib.sha256(self.raw).hexdigest()+"  ui/theme.json\n").encode()
        with self.assertRaises(ValueError): verify(self.fetch,self.phase)
    def test_fixed_curl_only(self):
        u=SimpleNamespace(pw_uid=990,pw_gid=991)
        child=Mock(return_value=b"{}")
        a={"api.github.com":"140.82.112.5","raw.githubusercontent.com":"185.199.108.133"}
        self.assertEqual(w["ui_update_download"](u,a,"head",8192,child),b"{}")
        args=child.call_args.args[1]
        self.assertEqual(args[-1],"https://api.github.com/repos/Ghost47Killer/localpve-ups/git/ref/heads/main")
        self.assertNotIn("--location",args)
        for bad in ("https://example.com","../file",sha+"/src/pveups.py"):
            with self.assertRaises(ValueError): w["ui_update_download"](u,a,bad,8192,child)
    def test_request_gate(self):
        fn=w["request_ui_update"]
        d={"revision":"r","protection":True}
        f={"revision":"r"}
        record=Mock();cmd=Mock();password=Mock(side_effect=AssertionError("Theme update must not request a password"))
        guard=Mock();unit=Mock();status=Mock(return_value={"state":"idle"})
        with patch.dict(fn.__globals__,dict(check_password=password,auth_record=Mock(),
                ui_update_guard=guard,ui_update_unit_ok=unit,ui_update_status=status,
                ui_update_record=record,cmd=cmd)):
            for invalid in ({}, {"revision":"old"}, dict(f, url="https://example.com"), dict(f, action="browser_update")):
                with self.assertRaises(ValueError): fn(d,invalid)
            guard.assert_not_called()
            for state in ("unavailable","queued","checking","downloading","verifying","installing"):
                status.return_value={"state":state}
                with self.assertRaises(ValueError): fn(d,f)
            record.assert_not_called()
            cmd.assert_not_called()
            status.return_value={"state":"idle"}
            fn(d,f)
            password.assert_not_called()
            self.assertEqual(d,{"revision":"r","protection":True})
            record.assert_called_once_with("queued",available="",run=0)
            cmd.assert_called_once_with(["/usr/bin/systemctl","start","--no-block",w["UI_FETCH_UNIT"]])
    def test_panel(self):
        html=w["ui_theme_update_panel"]("csrf",{"revision":"r","ui_theme_update":{"state":"idle"}})
        self.assertIn('name="action" value="ui_theme_update"',html)
        self.assertIn("Update UI",html)
        self.assertNotIn('name="current"',html)
        self.assertNotIn('name="confirm"',html)
        self.assertIn('name="revision" value="r"',html)
        app=w["browser_update_panel"]("csrf",{"revision":"r","browser_update":{"state":"ready","version":"1.0.3","commit":sha,"sequence":1,"candidate":sha+":1"}})
        self.assertIn('name="current"',app)
        self.assertIn('name="confirm"',app)
        self.assertIn('name="candidate"',app)
        self.assertNotIn("ui_theme_update",w["ui_theme_update_panel"]("csrf",{"ui_theme_update":{"state":"queued"}}).split("name=")[-1])
        self.assertIn("Update Application",w["browser_update_panel"]("csrf",{}))


if __name__ == "__main__":
    unittest.main()
