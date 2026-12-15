"""Offline candidate receiver tests. Fixed commands are mocked, never run."""
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock

spec=importlib.util.spec_from_file_location("receiver","src/pveups_modules/receiver_protocol.py")
r=importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.now=100
        self.ident="a"*32
        self.raw=r.encode_request("poweroff",self.ident,self.now)
        self.run_command=Mock(return_value=Mock(returncode=0))

    def execute(self,raw=None):
        return r.execute_request(raw or self.raw,self.root,clock=lambda:self.now,
                                 runner=self.run_command,owner=os.getuid())

    def test_intent_before_fixed_command_and_duplicate(self):
        def execute(args,**kw):
            self.assertEqual(args,("/usr/bin/systemctl","poweroff"))
            data=json.loads((self.root/"requests.json").read_text())
            self.assertEqual(data[self.ident]["state"],"intent")
            return Mock(returncode=0)
        self.run_command.side_effect=execute
        self.assertEqual(self.execute(),"PVEUPS_V2_ACCEPTED")
        self.assertEqual(self.execute(),"PVEUPS_V2_ACCEPTED")
        self.run_command.assert_called_once()

    def test_expired_injected_and_future_requests_never_execute(self):
        for raw in (self.raw+"; reboot",self.raw+" extra",self.raw.replace("poweroff","reboot"),
                    self.raw.replace("100 130","200 230"),self.raw.replace("100 130","100 200")):
            with self.subTest(raw=raw),self.assertRaises(r.Refused):
                self.execute(raw)
        self.now=130
        with self.assertRaises(r.Refused):
            self.execute()
        self.run_command.assert_not_called()

    def test_uncertain_and_collision_never_replay(self):
        self.run_command.side_effect=subprocess.TimeoutExpired("mock",8)
        self.assertEqual(self.execute(),"PVEUPS_V2_UNCERTAIN")
        self.assertEqual(self.execute(),"PVEUPS_V2_UNCERTAIN")
        with self.assertRaises(r.Refused):
            self.execute(r.encode_request("guest-stop",self.ident,100))
        self.run_command.assert_called_once()

    def test_crash_after_intent(self):
        self.run_command.side_effect=KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.execute()
        self.assertEqual(self.execute(),"PVEUPS_V2_UNCERTAIN")
        self.run_command.assert_called_once()

    def test_busy_lock_and_corrupt_ledger(self):
        with (self.root/"requests.lock").open("wb") as lock:
            os.fchmod(lock.fileno(),0o600)
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.assertEqual(self.execute(),"PVEUPS_V2_BUSY")
        path=self.root/"requests.json"
        path.write_text("corrupt")
        path.chmod(0o600)
        with self.assertRaises(ValueError):
            self.execute()
        self.run_command.assert_not_called()
        self.assertEqual(path.read_text(),"corrupt")

    def test_expiry_after_persist(self):
        ticks=iter([100,100,131])
        self.assertEqual(r.execute_request(self.raw,self.root,clock=lambda:next(ticks),
                         runner=self.run_command,owner=os.getuid()),"PVEUPS_V2_UNCERTAIN")
        self.run_command.assert_not_called()

if __name__=="__main__":
    unittest.main(verbosity=2)
