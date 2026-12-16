"""Stage receiver artifacts without publishing a key: inert fixtures."""
from contextlib import nullcontext
import hashlib
import ipaddress
import json
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

stage = runpy.run_path("tools/stage-receiver-v2-reenrollment.py")["stage"]
digest = lambda raw: hashlib.sha256(raw).hexdigest()


class StageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.state = root / "state"
        self.state.mkdir()
        self.ledger = self.state / "requests.json"
        self.ledger.write_bytes(b"original")
        home = root / "home"
        keys = home / ".ssh"
        keys.mkdir(parents=True)
        (home / ".managed").write_text("192.0.2.10\n")
        self.core = dict(HB=home, KEYDIR=keys, AUTHKEY=keys / "authorized_keys",
            SHELL=root / "shell", RULE=root / "rule", MATCH=root / "match", ARM=root / "arm",
            ip=lambda s:str(ipaddress.IPv4Address(s)), verify_ssh_policy=Mock(),
            put=lambda p,v,mode:p.write_text(v))
        self.helper = root / "helper"
        self.generated = {"pveups-receiver":"shell","pveups-v2.sudoers":"rule","pveups-receiver-v2-root":"helper"}
        self.identity = dict(source="192.0.2.10",target="192.0.2.11",host_pin="SHA256:"+"H"*43,key_pin="SHA256:"+"K"*43)
        self.new = dict(self.identity, key_pin="SHA256:"+"N"*43, public_key="ssh-ed25519 AAAA", enrollment="1"*32)
        retirement = self.state / "retirement.json"
        retirement.write_text(json.dumps(dict(schema=1,identity=self.identity,key="old",key_sha256=digest(b"old"),phase="retired")))
        privilege = self.state / "privilege-removal.json"
        privilege.write_text(json.dumps(dict(schema=1,identity=self.identity,phase="removed",
            retirement_sha256=digest(retirement.read_bytes()),artifacts={str(self.core["RULE"]):digest(b"rule"),str(self.helper):digest(b"helper")})))
        (self.state / "account-removal.json").write_text(json.dumps(dict(schema=1,identity=self.identity,phase="removed",
            retirement_sha256=digest(retirement.read_bytes()),privilege_sha256=digest(privilege.read_bytes()),
            shell_sha256=digest(b"shell"),uid=990,gid=991)))
        self.account = dict(uid=None,gid=None)
        self.fail = False
        self.commands = []
        self.verify = dict(check_key=Mock(),exact_file=self.exact,checked=self.checked,
            local_runner=Mock(return_value=SimpleNamespace(returncode=1,stdout="",stderr="User pveups is not allowed to run sudo on lab.\n")),
            check_directory=Mock(),absent=self.absent,inspect_host=Mock(return_value=dict(ledger_unresolved=0)))
        self.pre = dict(regular_bytes=Mock(return_value=b"host"),fingerprint=Mock(return_value=self.identity["host_pin"]),owned=Mock())
        self.archive = dict(locked=lambda *a:nullcontext(),private_bytes=lambda p,*a:p.read_bytes())
        self.migration = dict(maintenance_lock=nullcontext,drain=Mock())
        self.protocol = dict(MAX_STATE=100000,read_ledger_state=Mock(return_value=({},set())),
                             ledger_summary=Mock(return_value=dict(unresolved=0,full=False,retired_remaining=10)))
        ctx = patch.dict(stage.__globals__,STATE=self.state)
        ctx.start()
        self.addCleanup(ctx.stop)

    def exact(self,path,mode,reader,expected):
        if path.read_bytes()!=expected:
            raise ValueError("drift")

    def absent(self,path):
        if path.exists():
            raise ValueError("unexpected path")

    def checked(self,runner,args):
        self.commands.append(args)
        if args[0]=="/usr/sbin/ip":
            return "2: eth0 inet 192.0.2.11/24"
        if args[0]=="/usr/sbin/groupadd":
            self.account["gid"]=991
        if args[0]=="/usr/sbin/useradd":
            if self.fail:
                raise ValueError("interrupted")
            self.account["uid"]=990
        return ""

    def execute(self):
        return stage(self.core,self.verify,self.pre,self.archive,self.migration,self.generated,self.protocol,
                     lambda *a:dict(self.account),self.new,self.helper)

    def test_staged_key_absent_and_repeat(self):
        self.assertEqual(self.execute()["status"],"staged_key_absent")
        self.assertFalse(self.core["AUTHKEY"].exists())
        self.assertEqual(self.ledger.read_bytes(),b"original")
        self.assertEqual(self.account,dict(uid=990,gid=991))
        self.execute()
        self.assertEqual(sum(x[0]=="/usr/sbin/useradd" for x in self.commands),1)

    def test_resume_group_created(self):
        self.fail=True
        with self.assertRaises(ValueError):
            self.execute()
        self.assertEqual(self.account["gid"],991)
        self.fail=False
        self.execute()
        self.assertFalse(self.core["AUTHKEY"].exists())

    def test_reused_key_refused(self):
        self.new["key_pin"]=self.identity["key_pin"]
        with self.assertRaises(ValueError):
            self.execute()
        self.assertFalse(self.core["SHELL"].exists())

    def test_ledger_drift_refused(self):
        self.execute()
        self.ledger.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.execute()

    def test_unresolved_refused(self):
        self.protocol["ledger_summary"].return_value["unresolved"]=1
        with self.assertRaises(ValueError):
            self.execute()
        self.assertFalse(self.core["RULE"].exists())

    def test_authorization_refused(self):
        self.core["AUTHKEY"].write_text("unexpected")
        with self.assertRaises(ValueError):
            self.execute()


    def activation_ticket(self):
        self.execute()
        ticket=dict(schema=1,stage_sha256=digest((self.state/"reenrollment-stage.json").read_bytes()),
                    controller_revision="2"*32,enrollment=self.new["enrollment"])
        ticket["fence_identity"]=stage.__globals__["activation_identity"](
            ticket["stage_sha256"],ticket["controller_revision"],ticket["enrollment"])
        self.archive["sync"]=Mock()
        return ticket

    def activate(self,ticket,*,revoke=False):
        return stage.__globals__["activation"](self.core,self.verify,self.pre,self.archive,self.migration,
                    self.generated,self.protocol,lambda *a:dict(self.account),ticket,revoke=revoke,helper=self.helper)

    def test_activation_publish_resume_and_revoke(self):
        ticket=self.activation_ticket()
        retired=(self.state/"retirement.json").read_bytes()
        result=self.activate(ticket)
        self.assertEqual(result["status"],"restricted_key_published")
        self.assertTrue(result["controller_must_remain_fenced"])
        self.assertIn(self.new["public_key"],self.core["AUTHKEY"].read_text())
        self.assertEqual(self.activate(ticket),result)
        self.ledger.write_bytes(b"new evidence")
        self.assertEqual(self.activate(ticket,revoke=True)["status"],"activation_revoked")
        self.assertFalse(self.core["AUTHKEY"].exists())
        self.assertEqual(self.ledger.read_bytes(),b"new evidence")
        self.assertEqual((self.state/"retirement.json").read_bytes(),retired)
        self.assertEqual(self.activate(ticket,revoke=True)["status"],"activation_revoked")
        with self.assertRaises(ValueError):
            self.activate(ticket)

    def test_activation_refuses_mismatched_fence_and_ledger(self):
        ticket=self.activation_ticket()
        with self.assertRaises(ValueError):
            self.activate(dict(ticket,fence_identity="0"*64))
        self.ledger.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.activate(ticket)
        self.assertFalse(self.core["AUTHKEY"].exists())

    def test_activation_resume_after_key_publication_interruption(self):
        ticket=self.activation_ticket()
        original=self.core["put"]
        def interrupt(path,value,mode):
            if path.name=="reenrollment-activation.json" and json.loads(value)["phase"]=="published":
                raise ValueError("interrupted after publication")
            original(path,value,mode)
        self.core["put"]=interrupt
        with self.assertRaises(ValueError):
            self.activate(ticket)
        self.assertTrue(self.core["AUTHKEY"].exists())
        self.core["put"]=original
        self.assertEqual(self.activate(ticket)["status"],"restricted_key_published")
        self.assertEqual(self.activate(ticket,revoke=True)["status"],"activation_revoked")


    def test_revocation_before_publication_is_terminal(self):
        ticket=self.activation_ticket()
        self.assertEqual(self.activate(ticket,revoke=True)["status"],"activation_revoked")
        self.assertFalse(self.core["AUTHKEY"].exists())
        with self.assertRaises(ValueError):
            self.activate(ticket)
        self.assertEqual(self.ledger.read_bytes(),b"original")


    def advance(self):
        return stage.__globals__["advance_revoked_generation"](self.core,self.verify,self.pre,
            self.archive,self.migration,self.protocol,lambda *a:dict(self.account),self.new["enrollment"])

    def test_generation_archive_preserves_ledger_and_refuses_old_key(self):
        ticket=self.activation_ticket()
        with self.assertRaises(ValueError):
            self.advance()
        self.activate(ticket,revoke=True)
        before=self.ledger.read_bytes()
        result=self.advance()
        self.assertEqual(result["status"],"host_generation_retired")
        self.assertEqual(self.ledger.read_bytes(),before)
        retired=json.loads((self.state/"retirement.json").read_text())
        self.assertEqual(retired["identity"]["key_pin"],self.new["key_pin"])
        self.assertFalse((self.state/"reenrollment-stage.json").exists())
        history=self.state/("reenrollment-history-"+self.new["enrollment"]+".json")
        original=history.read_bytes()
        self.assertTrue(self.advance()["already_complete"])
        self.assertEqual(history.read_bytes(),original)
        with self.assertRaises(ValueError):
            stage.__globals__["reject_host_history"](self.archive,self.new)
        with self.assertRaises(ValueError):
            stage.__globals__["reject_host_history"](self.archive,dict(self.new,enrollment="2"*32,
                key_pin=self.identity["key_pin"]))
        stage.__globals__["reject_host_history"](self.archive,dict(self.new,enrollment="2"*32,
            key_pin="SHA256:"+"Z"*43))

    def test_generation_pointer_interruption_is_resumable(self):
        ticket=self.activation_ticket()
        self.activate(ticket,revoke=True)
        sync=self.archive["sync"]
        def interrupt(path):
            if not (self.state/"privilege-removal.json").exists():
                raise ValueError("interrupted")
        self.archive["sync"]=interrupt
        with self.assertRaises(ValueError):
            self.advance()
        self.assertTrue((self.state/"reenrollment-generation-transition.json").exists())
        with self.assertRaises(ValueError):
            self.activate(ticket)
        self.archive["sync"]=sync
        self.assertEqual(self.advance()["status"],"host_generation_retired")
        self.assertEqual(self.ledger.read_bytes(),b"original")
        self.assertFalse((self.state/"reenrollment-generation-transition.json").exists())


    def test_generation_refuses_archive_before_verified_revocation(self):
        ticket=self.activation_ticket()
        history=self.state/("reenrollment-history-"+self.new["enrollment"]+".json")
        with self.assertRaisesRegex(ValueError,"Complete revoked"):
            self.advance()
        self.assertFalse(history.exists())
        self.activate(ticket)
        with self.assertRaisesRegex(ValueError,"Exact revoked"):
            self.advance()
        self.assertFalse(history.exists())
        self.activate(ticket,revoke=True)
        self.protocol["ledger_summary"].return_value["unresolved"]=1
        with self.assertRaisesRegex(ValueError,"Unresolved"):
            self.advance()
        self.assertFalse(history.exists())
        self.protocol["ledger_summary"].return_value["unresolved"]=0
        path=self.state/"reenrollment-activation.json"
        valid=path.read_text()
        damaged=json.loads(valid)
        damaged["key_sha256"]="0"*64
        path.write_text(json.dumps(damaged))
        with self.assertRaisesRegex(ValueError,"evidence chain"):
            self.advance()
        self.assertFalse(history.exists())
        path.write_text(valid)
        self.assertEqual(self.advance()["status"],"host_generation_retired")
        self.assertEqual(self.ledger.read_bytes(),b"original")


if __name__=="__main__":
    unittest.main()
