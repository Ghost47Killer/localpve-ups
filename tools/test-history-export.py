"""Offline raw export checks; no controller, network or power operation."""
import os
from pathlib import Path
import runpy
import sqlite3
import tempfile
import unittest

raw=runpy.run_path("tools/export-history.py")["raw_page"]

class Export(unittest.TestCase):
    def test_pages_include_raw_unknowns_and_isolate_devices(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"history.sqlite3"
            db=sqlite3.connect(path)
            db.execute("CREATE TABLE samples(at INTEGER,address TEXT,source TEXT,charge INTEGER,runtime INTEGER,load INTEGER,voltage INTEGER,PRIMARY KEY(address,at)) WITHOUT ROWID")
            db.executemany("INSERT INTO samples VALUES(?,?,?,?,?,?,?)",[(i,"192.0.2.1","battery",50,20,10,119) for i in (1,2,4)]+[(3,"192.0.2.1","unknown",None,None,None,None),(2,"192.0.2.2","utility",100,60,10,119)])
            db.commit();db.close()
            one,cursor=raw(path,os.geteuid(),"192.0.2.1",1,4,limit=2)
            two,done=raw(path,os.geteuid(),"192.0.2.1",1,4,after=cursor,limit=2)
            self.assertEqual(cursor,2)
            self.assertIsNone(done)
            self.assertEqual([r[0] for r in one+two],[1,2,3,4])
            self.assertEqual(two[0][1:],("unknown",None,None,None,None))
            self.assertEqual(len(raw(path,os.geteuid(),"192.0.2.2",1,4)[0]),1)
            for args in ((1,0,None,1),(1,4,0,1),(1,4,None,10001)):
                with self.assertRaises(ValueError):
                    raw(path,os.geteuid(),"192.0.2.1",*args)
            path.unlink();path.symlink_to("/dev/null")
            with self.assertRaises(ValueError):
                raw(path,os.geteuid(),"192.0.2.1",1,4)

if __name__=="__main__":
    unittest.main(verbosity=2)
