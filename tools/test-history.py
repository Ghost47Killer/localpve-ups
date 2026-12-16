"""SQLite and nonblocking history contracts; no live hardware."""
import importlib.util
from pathlib import Path
import queue
import tempfile
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("history", "src/pveups_modules/history.py")
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)

def valid(r):
    if r is None:
        raise RuntimeError("invalid")
    return r

class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/"history.sqlite3"
        self.a = "192.0.2.1"
        self.r = dict(source=5, charge=20, runtime=5)

    def test_selected_history_volume_never_falls_back(self):
        cfg = self.path.parent / "config"
        cfg.mkdir()
        state = self.path.parent
        selection = cfg / h.HISTORY_VOLUME_SELECTION
        volume = state / h.HISTORY_VOLUME_DIRECTORY
        self.assertEqual(h.history_database_path(state, cfg), self.path)
        token = b"a" * 32 + b"\n"
        selection.write_bytes(token)
        with patch.object(h, "history_volume_token", side_effect=lambda path: path.read_bytes()):
            with self.assertRaises(OSError):
                h.history_database_path(state, cfg)
            volume.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                h.history_database_path(state, cfg)
            with patch.object(h, "history_dedicated_directory", return_value=volume):
                with self.assertRaises(FileNotFoundError):
                    h.history_database_path(state, cfg)
                marker = volume / h.HISTORY_VOLUME_MARKER
                marker.write_bytes(b"b" * 32 + b"\n")
                with self.assertRaises(ValueError):
                    h.history_database_path(state, cfg)
                marker.write_bytes(token)
                self.assertEqual(h.history_database_path(state, cfg), volume / self.path.name)
            self.assertFalse(self.path.exists())

    def test_unavailable_volume_drops_optional_sample_without_legacy_database(self):
        provider = Mock(side_effect=OSError("selected mount missing"))
        writer = h.HistoryWriter(self.path, 14, valid, Mock(), path_provider=provider)
        writer.submit([(self.a, self.r)], 100)
        self.assertTrue(writer.close())
        self.assertEqual(writer.dropped, 1)
        self.assertFalse(self.path.exists())

    def test_sample_redaction_and_unknown(self):
        self.assertEqual(h.history_sample(self.a,self.r,100,valid,dict(load=12,input_voltage=119,secret="x")),
                         (100,self.a,"battery",20,5,12,119))
        self.assertEqual(h.history_sample(self.a,None,100,valid), (100,self.a,"unknown",None,None,None,None))

    def test_real_storage_retention_and_bounded_query(self):
        store = h.HistoryStore(self.path)
        self.addCleanup(store.close)
        store.append([h.history_sample(self.a,self.r,10,valid)],10,1)
        now = 86420
        store.append([h.history_sample(self.a,self.r,now-100,valid),
                      h.history_sample(self.a,None,now-10,valid)],now,1)
        result = h.history_read(self.path,self.a,1,now)
        self.assertEqual([r[1] for r in result["rows"]],["battery","unknown"])
        self.assertEqual(store.db.execute("SELECT count(*) FROM samples").fetchone()[0],2)
        store.append([h.history_sample(self.a,self.r,now,valid)],now,1,max_rows=1)
        self.assertEqual(store.db.execute("SELECT count(*) FROM samples").fetchone()[0],1)
        self.assertEqual(h.history_read(self.path,"192.0.2.2",1,now)["rows"],[])
        with self.assertRaises(ValueError):
            h.history_read(self.path,self.a,2,now)

    def test_transactional_count_migration_upsert_prune_and_rollback(self):
        import sqlite3
        with sqlite3.connect(self.path) as old:
            old.execute("""CREATE TABLE samples (at INTEGER NOT NULL,
                address TEXT NOT NULL, source TEXT NOT NULL, charge INTEGER,
                runtime INTEGER, load INTEGER, voltage INTEGER,
                PRIMARY KEY(address,at)) WITHOUT ROWID""")
            old.execute("INSERT INTO samples VALUES (?,?,?,?,?,?,?)",
                        h.history_sample(self.a,self.r,100,valid))
        old.close()
        store=h.HistoryStore(self.path)
        try:
            def check(expected):
                self.assertEqual(store.db.execute("SELECT rows FROM history_count").fetchone()[0],expected)
                self.assertEqual(store.db.execute("SELECT count(*) FROM samples").fetchone()[0],expected)
                self.assertEqual(h.history_read(self.path,self.a,1,200)["diagnostics"]["total_rows"],expected)
            check(1)
            statements=[]
            store.db.set_trace_callback(statements.append)
            store.append([h.history_sample(self.a,None,100,valid),
                          h.history_sample(self.a,self.r,105,valid)],105,14)
            store.db.set_trace_callback(None)
            self.assertFalse(any("count(*)" in x.lower() for x in statements))
            check(2)
            self.assertEqual(store.db.execute("SELECT source FROM samples WHERE at=100").fetchone()[0],"unknown")
            with self.assertRaises(sqlite3.IntegrityError):
                store.append([h.history_sample(self.a,self.r,110,valid),
                              (111,None,"utility",100,60,None,None)],111,14)
            check(2)
            store.append([h.history_sample(self.a,self.r,115,valid)],115,14,max_rows=1)
            check(1)
        finally:
            store.close()
        # Reopening repairs metadata after an older writer or interrupted
        # migration; count derives from actual stored rows, never the cache.
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE history_count SET rows=100")
        db.close()
        reopened=h.HistoryStore(self.path)
        try:
            self.assertEqual(reopened.db.execute("SELECT rows FROM history_count").fetchone()[0],1)
        finally:
            reopened.close()

    def test_nonblocking_producer_transition_and_queue_full(self):
        writer = h.HistoryWriter.__new__(h.HistoryWriter)
        writer.queue = queue.Queue(maxsize=1)
        writer.last, writer.dropped, writer.validate = {},0,valid
        writer.submit([(self.a,self.r)],100)
        writer.submit([(self.a,self.r)],101)
        self.assertEqual(writer.dropped,0)
        writer.submit([(self.a,None)],102)
        self.assertEqual(writer.dropped,1)
        writer.queue.get_nowait()
        writer.submit([(self.a,None)],103)
        self.assertEqual(writer.queue.get_nowait()[0][0][2],"unknown")

    def test_history_worker_closes_and_flushes_on_normal_exit(self):
        writer=h.HistoryWriter(self.path,14,valid,Mock())
        writer.submit([(self.a,self.r)],100)
        self.assertTrue(writer.close())
        self.assertFalse(writer.thread.is_alive())
        self.assertEqual(h.history_read(self.path,self.a,1,100)["rows"][0][0],100)

    def test_storage_pressure_preserves_incident_headroom(self):
        store=h.HistoryStore(self.path)
        try:
            row=h.history_sample(self.a,self.r,100,valid)
            store.append([row],100,14)
            for free,inodes in ((h.HISTORY_MIN_FREE_BYTES-1,1000),
                                (h.HISTORY_MIN_FREE_BYTES+1,h.HISTORY_MIN_FREE_INODES-1)):
                fake=Mock(f_bavail=free,f_frsize=1,f_files=10000,f_favail=inodes)
                with patch.object(h.os,"statvfs",return_value=fake):
                    with self.assertRaises(OSError):
                        store.append([h.history_sample(self.a,self.r,105,valid)],105,14)
                self.assertEqual(store.db.execute("SELECT count(*) FROM samples").fetchone()[0],1)
            store.append([h.history_sample(self.a,self.r,105,valid)],105,14)
            self.assertEqual(store.db.execute("SELECT count(*) FROM samples").fetchone()[0],2)
        finally:
            store.close()

    def test_twenty_ups_fourteen_days_capacity(self):
        # Include the oldest boundary and every possible five-second poll.
        devices = h.HISTORY_BASELINE_UPS
        days = h.HISTORY_BASELINE_DAYS
        now = 1800000000
        span = days * 86400
        self.assertGreaterEqual(h.HISTORY_MAX_ROWS, devices * (span // 5 + 1))
        store = h.HistoryStore(self.path)
        try:
            self.assertGreaterEqual(store.db.execute("PRAGMA max_page_count").fetchone()[0] *
                                    store.db.execute("PRAGMA page_size").fetchone()[0], h.HISTORY_MAX_BYTES)
            # Real full baseline minute-resolution dataset (403,220 rows).
            for day in range(days):
                start = now - span + day * 86400
                store.append(((at, "192.0.2.%d" % addr, "utility", 100, 60, 10, 119)
                              for at in range(start, start + 86400, 60)
                              for addr in range(1, devices + 1)), start + 86399, days)
            store.append(((now, "192.0.2.%d" % addr, "battery", 99, 59, 10, 119)
                          for addr in range(1, devices + 1)), now, days)
            self.assertEqual(store.db.execute("SELECT count(*) FROM samples").fetchone()[0],
                             devices * (span // 60 + 1))
            for addr in ("192.0.2.1", "192.0.2.20"):
                for window in h.HISTORY_WINDOWS:
                    result = h.history_read(self.path, addr, window, now, retention=days)
                    self.assertTrue(result["rows"])
                    self.assertEqual(result["diagnostics"]["address_oldest"], now - span)
                    self.assertEqual(result["diagnostics"]["max_rows"], h.HISTORY_MAX_ROWS)
        finally:
            store.close()

    def test_twenty_ups_transition_storm_retention(self):
        # Worst nominal five-second sampling, including both endpoints.
        now = 1800000000
        span = 14 * 86400
        addresses = ["192.0.2.%d" % x for x in range(1,21)]
        store = h.HistoryStore(self.path)
        try:
            for day in range(14):
                start = now - span + day * 86400
                store.append(((at, address, "utility" if at % 10 == 0 else "battery",
                               100, 60, 10, 119)
                              for at in range(start,start+86400,5)
                              for address in addresses),start+86399,14)
            store.append(((now,address,"utility",100,60,10,119) for address in addresses),now,14)
            self.assertEqual(store.db.execute("SELECT count(*) FROM samples").fetchone()[0],
                             20*(span//5+1))
            for address in (addresses[0],addresses[-1]):
                result=h.history_read(self.path,address,336,now,retention=14)
                self.assertEqual(result["diagnostics"]["address_oldest"],now-span)
                self.assertTrue(result["rows"])
                self.assertLessEqual(len(result["rows"]),h.HISTORY_POINTS+1)
            # Prune the oldest five-second batch after the next transition.
            store.append(((now+5,address,"battery",99,59,10,119) for address in addresses),now+5,14)
            self.assertEqual(store.db.execute("SELECT min(at) FROM samples").fetchone()[0],now-span+5)
        finally:
            store.close()

    def test_recorded_timeline_keeps_short_transition_and_gap(self):
        store=h.HistoryStore(self.path)
        try:
            rows=[(100,"192.0.2.1","utility",100,55,10,119),
                  (105,"192.0.2.1","battery",99,54,10,0),
                  (110,"192.0.2.1","utility",99,55,10,119),
                  (115,"192.0.2.1","unknown",None,None,None,None),
                  (120,"192.0.2.1","battery",98,53,10,0),
                  (500,"192.0.2.1","battery",90,45,10,0)]
            store.append(rows,500,30)
            data=h.history_events(self.path,"192.0.2.1",1,600)
            self.assertEqual([row[0] for row in data["events"]],[100,105,110,115,120,500])
            self.assertEqual(data["events"][-1][-2:], [120,"battery"])
            self.assertFalse(data["truncated"])
        finally:
            store.close()

if __name__ == "__main__":
    unittest.main(verbosity=2)
