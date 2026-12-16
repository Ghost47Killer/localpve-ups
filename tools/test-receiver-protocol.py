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
        # Fresh provisioning is separate from the power request handler.
        r.save_ledger(self.root,{})
        self.now=100
        self.ident="a"*32
        self.raw=r.encode_request("poweroff",self.ident,self.now)
        self.run_command=Mock(return_value=Mock(returncode=0))

    def execute(self,raw=None):
        return r.execute_request(raw or self.raw,self.root,clock=lambda:self.now,
                                 runner=self.run_command,owner=os.getuid())

    def test_missing_ledger_is_never_initialized_by_remote_request(self):
        ledger=self.root/"requests.json"
        ledger.unlink()
        with self.assertRaisesRegex(r.Refused,"ledger missing"):
            self.execute()
        self.run_command.assert_not_called()
        self.assertFalse(ledger.exists())

    def test_lost_existing_ledger_refuses_old_and_new_ids(self):
        self.assertEqual(self.execute(),"PVEUPS_V2_ACCEPTED")
        ledger=self.root/"requests.json"
        ledger.unlink()
        for wire in (self.raw,r.encode_request("poweroff","b"*32,100)):
            with self.assertRaisesRegex(r.Refused,"ledger missing"):
                self.execute(wire)
        self.run_command.assert_called_once()
        self.assertFalse(ledger.exists())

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

    def test_wall_clock_rollback_cannot_renew_execution_window(self):
        # Five seconds remained when the receiver admitted the request.
        # The wall clock moves backwards during durable intent persistence,
        # but monotonic time reaches the originally observed expiry.
        wall=iter([125,125,120])
        mono=iter([1000,1001,1005])
        answer=r.execute_request(self.raw,self.root,clock=lambda:next(wall),
            monotonic=lambda:next(mono),runner=self.run_command,owner=os.getuid())
        self.assertEqual(answer,"PVEUPS_V2_UNCERTAIN")
        self.run_command.assert_not_called()
        record=r.read_ledger(self.root/"requests.json",os.getuid())[self.ident]
        self.assertEqual(record["state"],"uncertain")
        self.now=125
        self.assertEqual(self.execute(),"PVEUPS_V2_UNCERTAIN")
        self.run_command.assert_not_called()

    def test_expiry_before_intent_never_starts_request(self):
        mono=iter([1000,1005])
        with self.assertRaises(r.Refused):
            r.execute_request(self.raw,self.root,clock=lambda:125,
                monotonic=lambda:next(mono),runner=self.run_command,owner=os.getuid())
        self.assertEqual((self.root/"requests.json").read_bytes(), b"{}")
        self.run_command.assert_not_called()

    def test_invalid_clock_refused_before_intent(self):
        for wall,mono in ((float("nan"),1000),(125,float("inf")),(float("inf"),1000)):
            with self.subTest(wall=wall,mono=mono),self.assertRaises(r.Refused):
                r.execute_request(self.raw,self.root,clock=lambda:wall,
                    monotonic=lambda:mono,runner=self.run_command,owner=os.getuid())
        self.assertEqual((self.root/"requests.json").read_bytes(), b"{}")
        self.run_command.assert_not_called()

    def test_full_ledger_never_evicts_and_duplicate_still_acknowledged(self):
        from unittest.mock import patch
        with patch.object(r, "MAX_RECORDS", 2):
            self.assertEqual(self.execute(), "PVEUPS_V2_ACCEPTED")
            second = r.encode_request("guest-stop", "b"*32, 100)
            self.assertEqual(self.execute(second), "PVEUPS_V2_ACCEPTED")
            path = self.root / "requests.json"
            original = path.read_bytes()
            self.assertTrue(r.ledger_summary(r.read_ledger(path, os.getuid()))["full"])
            self.assertEqual(self.execute(), "PVEUPS_V2_ACCEPTED")
            self.now = 10000
            with self.assertRaises(r.Refused):
                self.execute(r.encode_request("poweroff", "c"*32, self.now))
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(self.run_command.call_count, 2)

    def test_capacity_warning_and_unresolved_count(self):
        from unittest.mock import patch
        with patch.object(r, "MAX_RECORDS", 5):
            records = {str(i): {"state": state} for i, state in enumerate(
                ("accepted", "accepted", "intent", "uncertain"))}
            result = r.ledger_summary(records)
            self.assertEqual(result["remaining"], 1)
            self.assertTrue(result["warning"])
            self.assertFalse(result["full"])
            self.assertEqual(result["unresolved"], 2)

    def test_retired_identity_cannot_execute_with_fresh_timestamp(self):
        self.assertEqual(self.execute(),"PVEUPS_V2_ACCEPTED")
        r.save_ledger(self.root,{}, {self.ident})
        self.now=10000
        self.assertEqual(self.execute(r.encode_request("guest-stop",self.ident,self.now)),"PVEUPS_V2_UNCERTAIN")
        self.run_command.assert_called_once()
        self.assertEqual(self.execute(r.encode_request("poweroff","b"*32,self.now)),"PVEUPS_V2_ACCEPTED")
        records,retired=r.read_ledger_state(self.root/"requests.json",os.getuid())
        self.assertEqual(retired,{self.ident})
        self.assertEqual(set(records),{"b"*32})

    def test_invalid_ledger_timestamp_refuses_without_reset(self):
        path = self.root / "requests.json"
        path.write_text(json.dumps({self.ident: dict(verb="poweroff", issued=-30, expires=0, state="accepted")}))
        path.chmod(0o600)
        original = path.read_bytes()
        with self.assertRaises(r.Refused):
            self.execute()
        self.assertEqual(path.read_bytes(), original)
        self.run_command.assert_not_called()

if __name__=="__main__":
    unittest.main(verbosity=2)
