"""Bounded optional history. No network or shutdown commands."""
import ipaddress
import os
import queue
import sqlite3
import stat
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


HISTORY_VOLUME_DIRECTORY = "history-volume"
HISTORY_VOLUME_SELECTION = "history-volume.id"
HISTORY_VOLUME_MARKER = ".pveups-history-volume.id"


def history_volume_token(path):
    """A root-controlled, bounded volume identity; reject links and writable markers."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1
                or stat.S_IMODE(st.st_mode) not in (0o640, 0o644) or st.st_size != 33):
            raise ValueError("Unsafe history volume identity.")
        data = os.read(fd, 34)
        if (len(data) != 33 or data[-1:] != b"\n"
                or any(ch not in b"0123456789abcdef" for ch in data[:32])):
            raise ValueError("Invalid history volume identity.")
        return data
    finally:
        os.close(fd)


def history_dedicated_directory(state, owner):
    directory = state / HISTORY_VOLUME_DIRECTORY
    st = directory.lstat()
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid != owner
            or stat.S_IMODE(st.st_mode) != 0o700
            or not os.path.ismount(directory) or st.st_dev == state.stat().st_dev):
        raise ValueError("Dedicated history filesystem is unavailable or unsafe.")
    return directory


def history_database_path(state, config, owner=None):
    """A selected missing or mismatched volume must never fall back to state."""
    owner = os.geteuid() if owner is None else owner
    selection = config / HISTORY_VOLUME_SELECTION
    try:
        token = history_volume_token(selection)
    except FileNotFoundError:
        if os.path.lexists(selection):
            raise ValueError("Unsafe history volume selection.")
        return state / "history.sqlite3"
    directory = history_dedicated_directory(state, owner)
    if history_volume_token(directory / HISTORY_VOLUME_MARKER) != token:
        raise ValueError("Dedicated history volume identity differs.")
    return directory / "history.sqlite3"


def history_volume_status(state, config, owner=None):
    try:
        path = history_database_path(state, config, owner)
        return dict(mode="dedicated" if path.parent != state else "shared",
                    status="ready" if history_storage_available(path) else "low")
    except (OSError, ValueError):
        return dict(mode="dedicated", status="unavailable")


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
            self.db.executemany("""INSERT INTO samples VALUES (?,?,?,?,?,?,?)
                ON CONFLICT(address,at) DO UPDATE SET source=excluded.source,
                charge=excluded.charge,runtime=excluded.runtime,
                load=excluded.load,voltage=excluded.voltage""", rows)
            self.db.execute("DELETE FROM samples WHERE at < ?", (int(now)-retention*86400,))
            # At 20 UPS and the minimum five-second poll, even a transition on
            # every poll fits a 14-day window (4,838,420 inclusive samples).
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
        return dict(empty, rows=[list(row) for row in rows], diagnostics=dict(
            total_rows=total,max_rows=HISTORY_MAX_ROWS,oldest=oldest,newest=newest,
            address_oldest=first,address_newest=last,estimated_days=estimate,
            configured_days=retention,dropped_session=dropped))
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
    def __init__(self, path, retention, validate, log, *, path_provider=None):
        self.path = path
        self.path_provider = path_provider
        self.retention = retention
        self.validate = validate
        self.log = log
        self.queue = queue.Queue(maxsize=16)
        self.last = {}
        self.dropped = 0
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True, name="pveups-history")
        self.thread.start()

    def submit(self, readings, stamp, metrics=None):
        rows, pending = [], {}
        metrics = metrics or {}
        for address, reading in readings:
            row = history_sample(address, reading, stamp, self.validate, metrics.get(address))
            previous = self.last.get(address)
            if not previous or row[0]-previous[0] >= HISTORY_INTERVAL or row[2] != previous[1] or row[0] < previous[0]:
                rows.append(row)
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
        store_identity = None
        warned = False
        try:
            while not self.stopping.is_set() or not self.queue.empty():
                try:
                    rows, stamp = self.queue.get(timeout=.1)
                except queue.Empty:
                    continue
                try:
                    path = self.path_provider() if self.path_provider else self.path
                    parent = path.parent.stat()
                    identity = (path, parent.st_dev, parent.st_ino)
                    if store is not None and store_identity != identity:
                        store.close()
                        store = None
                    if store is None:
                        store = HistoryStore(path)
                        store_identity = identity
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
