"""Offline receiver ledger archival with no transport or real power commands."""
import importlib.util
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock

spec=importlib.util.spec_from_file_location("archive","tools/archive-receiver-ledger.py")
a=importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
p=runpy.run_path("src/pveups_modules/receiver_protocol.py")


class Archive(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.owner=os.getuid()
        self.now=10*a.MIN_AGE
        self.records={"a"*32:dict(verb="poweroff",issued=100,expires=130,state="accepted"),
                      "b"*32:dict(verb="guest-stop",issued=100,expires=130,state="uncertain"),
                      "c"*32:dict(verb="poweroff",issued=self.now-100,expires=self.now-70,state="accepted")}
        p["save_ledger"](self.root,self.records)

    def test_export_and_idempotent_compaction_preserve_unresolved(self):
        with a.locked(self.root,self.owner):
            path,digest=a.export(self.root,self.owner,self.records,self.now,"fixture")
            result=a.compact(self.root,self.owner,p,digest,"fixture",self.now)
            self.assertEqual(result["compacted"],1)
            self.assertEqual(a.compact(self.root,self.owner,p,digest,"fixture",self.now)["compacted"],0)
        records,retired=p["read_ledger_state"](self.root/"requests.json",self.owner)
        self.assertEqual(set(records),{"b"*32,"c"*32})
        self.assertEqual(retired,{"a"*32})
        self.assertTrue(path.exists())
        runner=Mock()
        result=p["execute_request"](p["encode_request"]("poweroff","a"*32,self.now),self.root,
                    owner=self.owner,clock=lambda:self.now,runner=runner)
        self.assertEqual(result,"PVEUPS_V2_UNCERTAIN")
        runner.assert_not_called()

    def test_corrupt_archive_and_drift_refused(self):
        with a.locked(self.root,self.owner):
            path,digest=a.export(self.root,self.owner,self.records,self.now,"fixture")
            with self.assertRaises(ValueError):
                a.compact(self.root,self.owner,p,digest,"different host",self.now)
            path.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                a.compact(self.root,self.owner,p,digest,"fixture",self.now)
        self.assertEqual(p["read_ledger_state"](self.root/"requests.json",self.owner),(self.records,set()))

    def test_active_and_uncertain_records_never_selected(self):
        selected=a.eligible(self.records,self.now)
        self.assertEqual(set(selected),{"a"*32})
        self.assertEqual(a.eligible(self.records,140),{})


if __name__=="__main__":
    unittest.main(verbosity=2)
