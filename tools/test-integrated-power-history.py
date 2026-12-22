"""Integrated history migration, electrical coverage and rendering fixtures."""
import importlib.util
from pathlib import Path
import sqlite3
import tempfile
import unittest

def module(name, path):
    spec=importlib.util.spec_from_file_location(name,path)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

h=module("powercore","src/pveups.py")
w=module("powerweb","src/pveups-web.py")
ADDR="192.0.2.1"
A="a"*32
B="b"*32

def row(at,watts=None,observed=None,session=None):
    return (at,ADDR,"utility",99,50,10,119,watts,observed,session)


class IntegratedPower(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"history.sqlite3"

    def test_old_database_migrates_without_losing_records(self):
        with sqlite3.connect(self.path) as db:
            db.execute("""CREATE TABLE samples(at INTEGER NOT NULL,address TEXT NOT NULL,
                source TEXT NOT NULL,charge INTEGER,runtime INTEGER,load INTEGER,voltage INTEGER,
                PRIMARY KEY(address,at)) WITHOUT ROWID""")
            db.execute("INSERT INTO samples VALUES(?,?,?,?,?,?,?)",row(100)[:7])
        self.assertNotIn("power",h.history_read(self.path,ADDR,1,200))
        store=h.HistoryStore(self.path)
        self.addCleanup(store.close)
        store.append([row(160,100,150,A),row(220,300,210,A)],220,14)
        data=h.history_read(self.path,ADDR,1,250)
        self.assertEqual([r[0] for r in data["rows"]],[100,160,220])
        self.assertEqual(data["power"]["covered_seconds"],60)
        self.assertAlmostEqual(data["power"]["output_kwh"],12000/3600000)
        self.assertIsNone(store.db.execute("SELECT watts FROM power_samples WHERE at=100").fetchone())
        self.assertEqual(w.checked_history(data,ADDR)["power"],data["power"])

    def test_legacy_writer_and_retention_remain_compatible(self):
        store=h.HistoryStore(self.path)
        store.append([row(100,100,99,A),row(160,200,159,A)],160,14)
        self.assertEqual(store.db.execute("SELECT count(*) FROM power_samples").fetchone()[0],2)
        store.close()
        # Simulate the exact seven-column previous-version UPSERT on rollback.
        with sqlite3.connect(self.path) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("""INSERT INTO samples VALUES (?,?,?,?,?,?,?)
                ON CONFLICT(address,at) DO UPDATE SET source=excluded.source,
                charge=excluded.charge,runtime=excluded.runtime,
                load=excluded.load,voltage=excluded.voltage""",row(100)[:7])
            db.execute("DELETE FROM samples WHERE at=160")
            self.assertEqual(db.execute("SELECT count(*) FROM power_samples").fetchone()[0],0)
            self.assertEqual(db.execute("SELECT count(*) FROM samples").fetchone()[0],1)
        store=h.HistoryStore(self.path)
        self.addCleanup(store.close)
        store.append([row(220,100,219,A),row(280,200,279,A),row(280)],280,14,max_rows=1)
        self.assertEqual(store.db.execute("SELECT count(*) FROM power_samples").fetchone()[0],0)
        self.assertEqual(store.db.execute("SELECT count(*) FROM samples").fetchone()[0],1)

    def test_reused_snapshot_missing_and_session_boundary(self):
        store=h.HistoryStore(self.path)
        self.addCleanup(store.close)
        store.append([row(100,100,95,A),row(105,100,95,A),row(160,300,155,A),
                      row(170),row(220,100,215,A),row(280,100,275,B),
                      row(340,0,335,B),row(600,0,595,B)],600,14)
        data=h.history_read(self.path,ADDR,1,650)
        self.assertEqual(data["power"]["covered_seconds"],120)
        self.assertAlmostEqual(data["power"]["output_kwh"],15000/3600000)
        self.assertEqual(sum(r[7] for r in data["power"]["points"]),6)
        self.assertEqual(max(r[6] for r in data["power"]["points"] if r[6] is not None),300)
        self.assertNotIn("power",h.history_read(self.path,ADDR,720,650+720*3600))
        self.assertIn("estimated_output_kwh",w.history_power_csv(w.checked_history(data,ADDR)))
        page=w.history_power_panel(w.checked_history(data,ADDR),"ip=192.0.2.1&hours=1")
        self.assertIn("time coverage",page)
        self.assertIn("300 W",page)
        self.assertIn("format=power",page)

    def test_power_context_and_unknown_rejected(self):
        original=row(100)[:7]
        self.assertEqual(h.history_power_fields(original,{"output_watts":0},(99,A)),(0,99,A))
        for metrics,context in (({"output_watts":True},(99,A)),({"output_watts":20},(101,A)),
                                ({"output_watts":20},(0,A)),({"output_watts":20},(99,"invalid")),
                                ({"output_watts":20},None)):
            self.assertEqual(h.history_power_fields(original,metrics,context),(None,None,None))
        unknown=(100,ADDR,"unknown",None,None,None,None)
        self.assertEqual(h.history_power_fields(unknown,{"output_watts":20},(99,A)),(None,None,None))

    def test_output_voltage_migration_and_rollback_cleanup(self):
        store=h.HistoryStore(self.path)
        store.append([row(100),row(160)+(119,155,A),row(220)+(0,215,A)],220,14)
        data=h.history_read(self.path,ADDR,1,250)
        self.assertEqual(data["output_voltage"],[[100,None],[160,119],[220,0]])
        self.assertEqual(w.checked_history(data,ADDR)["output_voltage"],data["output_voltage"])
        store.close()
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE samples SET voltage=120 WHERE at=160")
            db.execute("DELETE FROM samples WHERE at=220")
            self.assertEqual(db.execute("SELECT count(*) FROM voltage_samples").fetchone()[0],0)
        self.assertNotIn("output_voltage",h.history_read(self.path,ADDR,1,250))

    def test_output_voltage_validation_and_retention(self):
        original=row(100)[:7]
        self.assertEqual(h.history_voltage_fields(original,{"output_voltage":119},(99,A)),(119,99,A))
        for metrics,context in (({"output_voltage":True},(99,A)),({"output_voltage":1001},(99,A)),({"output_voltage":119},(101,A)),({"output_voltage":119},(0,A)),({"output_voltage":119},None)):
            self.assertEqual(h.history_voltage_fields(original,metrics,context),(None,None,None))
        store=h.HistoryStore(self.path)
        self.addCleanup(store.close)
        store.append([row(100)+(119,99,A),row(160)+(118,159,A)],160,14,max_rows=1)
        self.assertEqual(store.db.execute("SELECT at FROM voltage_samples").fetchall(),[(160,)])
        data=h.history_read(self.path,ADDR,1,200)
        data["output_voltage"][0][1]=1001
        with self.assertRaises(ValueError):
            w.checked_history(data,ADDR)

    def test_fast_battery_poll_full_electrical_window(self):
        # Existing 4.25s accelerated poll retains every source transition.
        # Model the separately sampled 30s metrics, with reused observations.
        end=1800000000
        start=end-14*86400
        count=(end-start)*4//17+1
        self.assertEqual(h.polling_period(5,[(ADDR,{"source":5})],False),(4.25,True))
        self.assertEqual(h.history_power_max_rows(start,end),h.ELECTRICAL_GRAPH_MAX_ROWS)
        store=h.HistoryStore(self.path)
        self.addCleanup(store.close)
        def samples():
            for i in range(count):
                stamp=start+i*17//4
                source="battery" if i%2 else "utility"
                observed=stamp-stamp%30
                yield (stamp,ADDR,source,98,55,10,119,300,observed,A,120,observed,A)
        store.append(samples(),end,14)
        self.assertEqual(store.db.execute("SELECT rows FROM history_count").fetchone()[0],count)
        self.assertGreater(count,14*86400//5+16)
        data=h.history_read(self.path,ADDR,336,end,retention=14)
        covered=(start+(count-1)*17//4)//30*30-start
        self.assertEqual(data["power"]["covered_seconds"],covered)
        self.assertAlmostEqual(data["power"]["output_kwh"],300*covered/3600000)
        self.assertEqual(data["diagnostics"]["address_oldest"],start)
        self.assertEqual(w.checked_history(data,ADDR)["power"],data["power"])

    def test_stream_reuse_still_breaks_stale_and_invalid_observations(self):
        from time import monotonic
        samples=[(100,100,95,A),(105,100,95,A),(185,100,95,A),
                 (186,100,95,A),(200,150,195,B),(205,True,195,B)]
        self.assertEqual(list(h.history_power_stream(samples,0,250,monotonic()+5)),
                         [(95,100,A),(186,None,None),(195,150,B),(205,None,None)])
        # The row limit is tied to the requested window, not an unbounded
        # database scan. Excess or stalled work still fails closed.
        limit=h.history_power_max_rows(0,250)
        with self.assertRaises(ValueError):
            list(h.history_power_stream([(i,100,i,A) for i in range(limit+1)],
                                        0,250,monotonic()+5))
        with self.assertRaises(ValueError):
            list(h.history_power_stream(samples,0,250,monotonic()-1))

    def test_validation_refuses_inconsistent_energy(self):
        store=h.HistoryStore(self.path)
        self.addCleanup(store.close)
        store.append([row(100,100,100,A),row(160,100,160,A)],160,14)
        data=h.history_read(self.path,ADDR,1,200)
        data["power"]["output_kwh"]=99
        with self.assertRaises(ValueError):
            w.checked_history(data,ADDR)


if __name__=="__main__":
    unittest.main(verbosity=2)
