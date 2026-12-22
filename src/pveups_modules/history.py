"""Bounded optional history. No network or shutdown commands."""
import ipaddress
import itertools
import os
import queue
import re
import sqlite3
import threading
import time

HISTORY_MAX_ROWS = 6000000
HISTORY_MAX_BYTES = 1024 * 1024 * 1024
HISTORY_BASELINE_DAYS = 14
HISTORY_BASELINE_UPS = 20
# Optional telemetry must yield well before emergency incident storage does.
HISTORY_MIN_FREE_BYTES = 256 * 1024 * 1024
HISTORY_MIN_FREE_INODES = 512
HISTORY_INTERVAL = 60
HISTORY_WINDOWS = (1, 6, 24, 168, 336, 720, 2160)
HISTORY_POINTS = 720
HISTORY_ELECTRICAL_SECONDS = 14 * 86400
# Fastest existing battery period is 4.25 seconds (17/4). Integer
# timestamps can round down and a small boundary allowance is intentional.
HISTORY_ELECTRICAL_BUDGET_SECONDS = 1.5


def history_sample(address, reading, stamp, validate, metrics=None):
    address = str(ipaddress.IPv4Address(address))
    at = int(stamp)
    if not 0 <= at < 2**53:
        raise ValueError("Invalid sample time.")
    try:
        r = validate(reading)
    except (RuntimeError, ValueError, TypeError, KeyError):
        return at, address, "unknown", None, None, None, None
    source = "utility" if r["source"] == 3 else "battery" if r["source"] == 5 else "other"
    metrics = metrics if isinstance(metrics, dict) else {}
    load, voltage = metrics.get("load"), metrics.get("input_voltage")
    return (at, address, source, r["charge"], r["runtime"],
            load if type(load) is int and 0 <= load <= 200 else None,
            voltage if type(voltage) is int and 0 <= voltage <= 1000 else None)


def history_power_fields(row, metrics, context):
    # Separate asynchronous metric observation time from the main poll time.
    if row[2] == "unknown" or not isinstance(metrics, dict) or context is None:
        return (None, None, None)
    observed, session = context
    watts = metrics.get("output_watts")
    if (type(watts) is not int or not 0 <= watts <= 10000000
            or type(observed) is not int or not 0 <= row[0] - observed <= 90
            or not isinstance(session, str) or not re.fullmatch(r"[0-9a-f]{32}", session)):
        return (None, None, None)
    return watts, observed, session


def history_voltage_fields(row, metrics, context):
    # Only fresh independently observed electrical telemetry is retained.
    if row[2] == "unknown" or not isinstance(metrics, dict) or context is None:
        return (None, None, None)
    observed, session = context
    voltage = metrics.get("output_voltage")
    if (type(voltage) is not int or not 0 <= voltage <= 1000
            or type(observed) is not int or not 0 <= row[0] - observed <= 90
            or not isinstance(session, str) or not re.fullmatch(r"[0-9a-f]{32}", session)):
        return (None, None, None)
    return voltage, observed, session


def history_power_max_rows(start, end):
    return (end-start)*4//17+17


def history_power_stream(rows, start, end, deadline):
    """Deduplicate reused metric snapshots; break missing/session intervals."""
    last, prior_value, prior_session = -1, None, None
    max_rows = history_power_max_rows(start,end)
    for index, (at, watts, observed, session) in enumerate(rows):
        if index >= max_rows or index % 256 == 0 and time.monotonic() >= deadline:
            raise ValueError("Electrical history budget exceeded.")
        # The metrics worker publishes at most once per 30 seconds; the
        # fast battery poll often reuses the same already-validated observation.
        # Recheck its timestamp bounds (a stale reuse still breaks coverage).
        if (prior_value is not None and type(watts) is int and watts == prior_value
                and type(observed) is int and observed == last
                and isinstance(session, str) and session == prior_session
                and 0 <= at-observed <= 90):
            continue
        valid = (type(watts) is int and 0 <= watts <= 10000000
                 and type(observed) is int and start <= observed <= min(at, end)
                 and at-observed <= 90 and isinstance(session, str)
                 and re.fullmatch(r"[0-9a-f]{32}", session))
        if valid and observed > last:
            last, prior_value, prior_session = observed, watts, session
            yield observed, watts, session
        elif valid and (observed, watts, session) == (last, prior_value, prior_session):
            continue  # Reusing an old metrics.json is not a new measurement.
        elif prior_value is not None and at > last:
            last, prior_value, prior_session = at, None, None
            yield at, None, None


def history_power_read(db, address, start, end, *, deadline=None):
    if not 0 < end-start <= HISTORY_ELECTRICAL_SECONDS:
        return None
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='power_samples'").fetchone():
        return None  # Read before the writer migration; legacy rows stay readable.
    if not db.execute("""SELECT 1 FROM power_samples WHERE address=? AND at>=? AND at<=?
                          LIMIT 1""", (address,start,end)).fetchone():
        return None
    deadline = time.monotonic()+HISTORY_ELECTRICAL_BUDGET_SECONDS if deadline is None else deadline
    raw = db.execute("""SELECT s.at,p.watts,p.observed,p.session FROM samples s
                         LEFT JOIN power_samples p ON p.address=s.address AND p.at=s.at
                         WHERE s.address=? AND s.at>=? AND s.at<=? ORDER BY s.at
                         LIMIT ?""", (address,start,end,history_power_max_rows(start,end)+1))
    graph = power_graph(history_power_stream(raw,start,end,deadline),
                        start,end,max_gap=180,session_boundaries=True)
    points = [[r[k] for k in ("start","end","covered_seconds","average_watts","output_kwh",
                              "minimum_sample_watts","maximum_sample_watts","valid_samples",
                              "missing_samples","continuous")] for r in graph["points"]]
    if not graph["covered_seconds"] and not any(r[7] for r in points):
        return None
    return dict(schema=1, covered_seconds=graph["covered_seconds"], output_kwh=graph["output_kwh"],
                points=points)


def history_storage_available(path):
    """Best-effort headroom check; other processes can still consume storage."""
    v = os.statvfs(path.parent)
    return (v.f_bavail * v.f_frsize >= HISTORY_MIN_FREE_BYTES
            and (v.f_files == 0 or v.f_favail >= HISTORY_MIN_FREE_INODES))


class HistoryStore:
    def __init__(self, path):
        self.path = path
        if not history_storage_available(path):
            raise OSError("Optional history paused to preserve incident storage headroom.")
        self.db = sqlite3.connect(str(path), timeout=0.25)
        self.db.execute("PRAGMA trusted_schema=OFF")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("PRAGMA wal_autocheckpoint=128")
        # Best-effort truncation after checkpoint; not an absolute WAL cap.
        self.db.execute("PRAGMA journal_size_limit=16777216")
        page_size = self.db.execute("PRAGMA page_size").fetchone()[0]
        self.db.execute("PRAGMA max_page_count=%d" % (HISTORY_MAX_BYTES // page_size))
        self.db.execute("""CREATE TABLE IF NOT EXISTS samples (
            at INTEGER NOT NULL, address TEXT NOT NULL, source TEXT NOT NULL,
            charge INTEGER, runtime INTEGER, load INTEGER, voltage INTEGER,
            PRIMARY KEY(address, at)) WITHOUT ROWID""")
        self.db.execute("CREATE INDEX IF NOT EXISTS samples_at ON samples(at)")
        # Rebuild the counter once on opening (including upgrade from an older
        # database). SQLite maintains it atomically with every row mutation.
        # UPSERT below avoids REPLACE deleting an existing primary key.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            # Keep the original seven-column table unchanged, including
            # for rollback to the previous writer. Related electrical data
            # shares this database, page cap, retention and transaction.
            self.db.execute("""CREATE TABLE IF NOT EXISTS power_samples (
                address TEXT NOT NULL, at INTEGER NOT NULL, watts INTEGER NOT NULL
                CHECK(watts>=0 AND watts<=10000000), observed INTEGER NOT NULL,
                session TEXT NOT NULL, PRIMARY KEY(address,at)) WITHOUT ROWID""")
            self.db.execute("""CREATE TRIGGER IF NOT EXISTS power_samples_delete AFTER DELETE ON samples
                BEGIN DELETE FROM power_samples WHERE address=OLD.address AND at=OLD.at; END""")
            self.db.execute("""CREATE TRIGGER IF NOT EXISTS power_samples_update AFTER UPDATE ON samples
                BEGIN DELETE FROM power_samples WHERE address=OLD.address AND at=OLD.at; END""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS voltage_samples (
                address TEXT NOT NULL, at INTEGER NOT NULL, voltage INTEGER NOT NULL
                CHECK(voltage>=0 AND voltage<=1000), observed INTEGER NOT NULL,
                session TEXT NOT NULL, PRIMARY KEY(address,at)) WITHOUT ROWID""")
            # Separate triggers survive rollback to the old seven-column writer.
            self.db.execute("""CREATE TRIGGER IF NOT EXISTS voltage_samples_delete AFTER DELETE ON samples
                BEGIN DELETE FROM voltage_samples WHERE address=OLD.address AND at=OLD.at; END""")
            self.db.execute("""CREATE TRIGGER IF NOT EXISTS voltage_samples_update AFTER UPDATE ON samples
                BEGIN DELETE FROM voltage_samples WHERE address=OLD.address AND at=OLD.at; END""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS history_count (
                id INTEGER PRIMARY KEY CHECK(id=1),
                rows INTEGER NOT NULL CHECK(rows>=0))""")
            self.db.execute("DROP TRIGGER IF EXISTS history_count_insert")
            self.db.execute("DROP TRIGGER IF EXISTS history_count_delete")
            self.db.execute("DELETE FROM history_count")
            self.db.execute("INSERT INTO history_count SELECT 1,count(*) FROM samples")
            self.db.execute("""CREATE TRIGGER history_count_insert AFTER INSERT ON samples
                BEGIN UPDATE history_count SET rows=rows+1 WHERE id=1; END""")
            self.db.execute("""CREATE TRIGGER history_count_delete AFTER DELETE ON samples
                BEGIN UPDATE history_count SET rows=rows-1 WHERE id=1; END""")

    def append(self, rows, now, retention, max_rows=HISTORY_MAX_ROWS):
        if not 1 <= retention <= 90 or not 1 <= max_rows <= HISTORY_MAX_ROWS:
            raise ValueError("Invalid history retention.")
        if not history_storage_available(self.path):
            raise OSError("Optional history paused to preserve incident storage headroom.")
        with self.db:
            pending=iter(rows)
            while True:
                batch=list(itertools.islice(pending,1024))
                if not batch:
                    break
                self.db.executemany("""INSERT INTO samples VALUES (?,?,?,?,?,?,?)
                    ON CONFLICT(address,at) DO UPDATE SET source=excluded.source,
                    charge=excluded.charge,runtime=excluded.runtime,
                    load=excluded.load,voltage=excluded.voltage""", (row[:7] for row in batch))
                # Last entry wins within a batch, including a missing value.
                electrical={}
                voltage={}
                for row in batch:
                    if len(row) not in (7,10,13):
                        raise ValueError("Invalid history sample.")
                    key=(row[1],row[0])
                    if len(row)>=10 and row[7] is not None:
                        electrical[key]=(*key,*row[7:10])
                    else:
                        electrical.pop(key,None)
                    if len(row)==13 and row[10] is not None:
                        reading, observed, session = row[10:13]
                        if history_voltage_fields(row, {"output_voltage":reading}, (observed,session)) != (reading,observed,session):
                            raise ValueError("Invalid output voltage sample.")
                        voltage[key]=(*key,reading,observed,session)
                    else:
                        voltage.pop(key,None)
                self.db.executemany("INSERT INTO power_samples VALUES (?,?,?,?,?)",
                                    electrical.values())
                self.db.executemany("INSERT INTO voltage_samples VALUES (?,?,?,?,?)",
                                    voltage.values())
            self.db.execute("DELETE FROM samples WHERE at < ?", (int(now)-retention*86400,))
            # At 20 UPS and the 4.25-second battery poll, even a transition on
            # every poll fits a 14-day window (under 5.7 million samples).
            # The database and row bounds remain independent safety limits.
            count = self.db.execute("SELECT rows FROM history_count WHERE id=1").fetchone()
            if count is None or type(count[0]) is not int or count[0] < 0:
                raise sqlite3.DatabaseError("History row count unavailable.")
            excess = max(0, count[0]-max_rows)
            if excess:
                self.db.execute("""DELETE FROM samples WHERE (address,at) IN
                    (SELECT address,at FROM samples ORDER BY at,address LIMIT ?)""", (excess,))

    def close(self):
        self.db.close()


def history_read(path, address, hours, now, retention=None, dropped=None):
    address = str(ipaddress.IPv4Address(address))
    if type(hours) is not int or hours not in HISTORY_WINDOWS:
        raise ValueError("Invalid history window.")
    end = int(now)
    start = max(0, end-hours*3600)
    width = max(1, (end-start+HISTORY_POINTS-1)//HISTORY_POINTS)
    empty = dict(address=address, start=start, end=end, bucket_seconds=width, rows=[])
    if not path.exists():
        return dict(empty, diagnostics=dict(total_rows=0,max_rows=HISTORY_MAX_ROWS, oldest=None,
                    newest=None, address_oldest=None, address_newest=None, estimated_days=None,
                    configured_days=retention, dropped_session=dropped))
    # Only the monitor identity opens its own database. Read-only SQL and a
    # progress budget bound this diagnostic independently of the writer.
    if path.is_symlink() or not path.is_file():
        raise ValueError("Unsafe history database.")
    db = sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True, timeout=0.25)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        deadline = time.monotonic()+1
        db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
        db.execute("BEGIN")  # Consistent read snapshot across all diagnostics.
        # Keep the latest actual sample in each bucket; never interpolate a
        # missing reading or invent a utility interval.
        rows = db.execute("""SELECT at,source,charge,runtime,load,voltage
            FROM samples WHERE address=? AND at IN (
              SELECT max(at) FROM samples
              WHERE address=? AND at>=? AND at<=?
              GROUP BY (at-?)/?
            ) ORDER BY at LIMIT ?""",
            (address,address,start,end,start,width,HISTORY_POINTS+1)).fetchall()
        # Use the transactional count on current databases; older databases
        # remain readable until the first successful writer migration.
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='history_count'").fetchone():
            total, = db.execute("SELECT rows FROM history_count WHERE id=1").fetchone()
        else:
            total, = db.execute("SELECT count(*) FROM samples").fetchone()
        oldest, = db.execute("SELECT min(at) FROM samples").fetchone()
        newest, = db.execute("SELECT max(at) FROM samples").fetchone()
        first,last = db.execute("SELECT min(at),max(at) FROM samples WHERE address=?", (address,)).fetchone()
        recent, recent_first, recent_last = db.execute(
            "SELECT count(*),min(at),max(at) FROM samples WHERE at>=? AND at<=?",
            (max(0,end-86400),end)).fetchone()
        estimate = None
        if recent_first is not None and recent_last-recent_first >= 3600 and recent > 0:
            estimate = round(HISTORY_MAX_ROWS*(recent_last-recent_first)/recent/86400,2)
            if retention is not None:
                estimate = min(retention,estimate)
        result = dict(empty, rows=[list(row) for row in rows], diagnostics=dict(
            total_rows=total,max_rows=HISTORY_MAX_ROWS,oldest=oldest,newest=newest,
            address_oldest=first,address_newest=last,estimated_days=estimate,
            configured_days=retention,dropped_session=dropped))
        # Aligned with selected actual samples; old/unavailable values remain
        # null. Avoid modifying the legacy CSV or six-column history contract.
        try:
            if rows and db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='voltage_samples'").fetchone():
                stamps = [row[0] for row in rows]
                placeholders = ",".join("?" for _ in stamps)
                records = db.execute("SELECT at,voltage,observed,session FROM voltage_samples WHERE address=? AND at IN (" + placeholders + ")", (address,*stamps)).fetchall()
                values = {at: voltage for at,voltage,observed,session in records
                          if type(voltage) is int and 0<=voltage<=1000
                          and type(observed) is int and 0<=at-observed<=90
                          and isinstance(session,str) and re.fullmatch(r"[0-9a-f]{32}",session)}
                if values:
                    result["output_voltage"] = [[row[0],values.get(row[0]) if row[1]!="unknown" else None] for row in rows]
        except (sqlite3.Error, ValueError):
            pass
        # Optional electrical work is isolated from ordinary retained history.
        try:
            # The ordinary query retains its own one-second SQLite budget.
            # Optional power history has one shared SQL + streaming time
            # budget, independent of how long ordinary diagnostics took.
            electrical_deadline = time.monotonic()+HISTORY_ELECTRICAL_BUDGET_SECONDS
            db.set_progress_handler(lambda: int(time.monotonic() >= electrical_deadline), 1000)
            power = history_power_read(db,address,start,end,deadline=electrical_deadline)
            if power is not None:
                result["power"] = power
        except (sqlite3.Error, ValueError):
            pass
        return result
    finally:
        db.close()


def history_events(path, address, hours, now):
    """Recorded transitions; gaps are missing evidence, never restored power."""
    address = str(ipaddress.IPv4Address(address))
    if type(hours) is not int or hours not in HISTORY_WINDOWS:
        raise ValueError("Invalid history window.")
    end = int(now)
    start = max(0, end-hours*3600)
    result = dict(address=address,start=start,end=end,events=[],truncated=False)
    if not path.exists():
        return result
    if path.is_symlink() or not path.is_file():
        raise ValueError("Unsafe history database.")
    db = sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=.25)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        deadline = time.monotonic()+1
        db.set_progress_handler(lambda:int(time.monotonic()>=deadline),1000)
        rows = db.execute("""WITH observations AS (
            SELECT at,source,charge,runtime,
            lag(at) OVER (ORDER BY at) AS previous_at,
            lag(source) OVER (ORDER BY at) AS previous_source
            FROM samples WHERE address=? AND at>=? AND at<=?
            )
            SELECT at,source,charge,runtime,previous_at,previous_source
            FROM observations
            WHERE previous_at IS NULL OR source!=previous_source OR at-previous_at>120
            ORDER BY at LIMIT 513""",(address,start,end)).fetchall()
        result["truncated"] = len(rows)>512
        result["events"] = [list(row) for row in rows[:512]]
        return result
    finally:
        db.close()


class HistoryWriter:
    """A bounded nonblocking producer and a single optional background writer."""
    def __init__(self, path, retention, validate, log):
        self.path = path
        self.retention = retention
        self.validate = validate
        self.log = log
        self.queue = queue.Queue(maxsize=16)
        self.last = {}
        self.dropped = 0
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True, name="pveups-history")
        self.thread.start()

    def submit(self, readings, stamp, metrics=None, power_context=None):
        rows, pending = [], {}
        metrics = metrics or {}
        for address, reading in readings:
            row = history_sample(address, reading, stamp, self.validate, metrics.get(address))
            previous = self.last.get(address)
            if not previous or row[0]-previous[0] >= HISTORY_INTERVAL or row[2] != previous[1] or row[0] < previous[0]:
                rows.append(row + history_power_fields(row,metrics.get(address),power_context)
                            + history_voltage_fields(row,metrics.get(address),power_context))
                pending[address] = (row[0], row[2])
        if not rows:
            return
        try:
            self.queue.put_nowait((rows, stamp))
            self.last.update(pending)
        except queue.Full:
            self.dropped += len(rows)

    def close(self, timeout=2):
        # Called only after the producer exits. Bounded join; telemetry can
        # never hold emergency dispatch or prevent controller termination.
        self.stopping.set()
        self.thread.join(timeout)
        return not self.thread.is_alive()

    def run(self):
        store = None
        warned = False
        try:
            while not self.stopping.is_set() or not self.queue.empty():
                try:
                    rows, stamp = self.queue.get(timeout=.1)
                except queue.Empty:
                    continue
                try:
                    if store is None:
                        store = HistoryStore(self.path)
                    store.append(rows, stamp, self.retention)
                    warned = False
                except Exception:
                    self.dropped += len(rows)
                    if store is not None:
                        try:
                            store.close()
                        except Exception:
                            pass
                        store = None
                    if not warned:
                        self.log.warning("Optional history writer unavailable; shutdown monitoring continues.")
                        warned = True
                finally:
                    self.queue.task_done()
        finally:
            if store is not None:
                store.close()
