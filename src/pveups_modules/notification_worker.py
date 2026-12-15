"""Durable notification worker, independent of the shutdown/monitor process.

One exclusive owner operates this state directory. An interruption after
persisting 'sending' is recorded as uncertain, never retried blindly.
"""
import fcntl
import json
import os
from pathlib import Path
import tempfile
import time

TERMINAL = frozenset(("accepted", "failed", "uncertain"))
MAX_HISTORY = 1024
MAX_FILE = 2 * 1024 * 1024


def job_key(job):
    return job["destination"] + ":" + job["event"]["id"]


def atomic_state(path, state):
    data = json.dumps(state, allow_nan=False, separators=(",", ":")).encode()
    if len(data) > MAX_FILE:
        raise ValueError("Notification state exceeds limit.")
    fd, temporary = tempfile.mkstemp(prefix=".queue-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


class DurableQueue:
    def __init__(self, directory, logic, clock=time.time):
        self.directory = Path(directory)
        self.path = self.directory / "notifications.json"
        self.logic = logic
        self.clock = clock
        self.lock = None
        self.state = None

    def __enter__(self):
        st = self.directory.stat()
        if self.directory.is_symlink() or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise RuntimeError("Notification state directory must be private and owned by sender.")
        self.lock = os.fdopen(os.open(self.directory / "queue.lock",
                                     os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "a+")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if self.path.exists():
                with os.fdopen(os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
                    data = stream.read(MAX_FILE + 1)
                if len(data) > MAX_FILE:
                    raise RuntimeError("Notification queue is oversized; inspect before restart.")
                state = json.loads(data)
                if (not isinstance(state, dict) or set(state) != {"schema", "jobs", "history", "dropped"}
                        or state["schema"] != 1 or not isinstance(state["jobs"], list)
                        or len(state["jobs"]) > self.logic.MAX_QUEUE or not isinstance(state["history"], list)
                        or len(state["history"]) > MAX_HISTORY or type(state["dropped"]) is not int
                        or state["dropped"] < 0):
                    raise RuntimeError("Invalid notification queue; inspect before restart.")
                self.state = state
            else:
                self.state = dict(schema=1, jobs=[], history=[], dropped=0)
            self.state["jobs"] = self.logic.recover_queue(self.state["jobs"], self.clock())
            self.compact()
            self.persist()
            return self
        except BaseException:
            self.lock.close()
            self.lock = None
            raise

    def __exit__(self, *args):
        self.lock.close()
        self.lock = None

    def persist(self):
        atomic_state(self.path, self.state)

    def compact(self):
        active = []
        for job in self.state["jobs"]:
            if job["status"] in TERMINAL:
                self.state["history"].append(dict(key=job_key(job), status=job["status"],
                                                  attempts=job["attempts"], at=job.get("finished", self.clock())))
            else:
                active.append(job)
        self.state["jobs"] = active
        self.state["history"] = self.state["history"][-MAX_HISTORY:]

    def submit(self, events, destinations):
        now = self.clock()
        done = {item["key"] for item in self.state["history"]}
        # Filter per destination; a result from one endpoint never suppresses another.
        for dest in destinations:
            fresh = [e for e in events if dest["id"] + ":" + e["id"] not in done]
            jobs, dropped = self.logic.enqueue(self.state["jobs"], fresh, [dest], now)
            self.state["jobs"] = jobs
            self.state["dropped"] = min(2**63 - 1, self.state["dropped"] + dropped)
        self.persist()

    def tick(self, destinations, send):
        """Send at most one job. The caller owns the isolated network process."""
        self.compact()
        now = self.clock()
        job = self.logic.next_due(self.state["jobs"], now)
        if job is None:
            return False
        index = self.state["jobs"].index(job)
        started = self.logic.begin_attempt(job, now)
        self.state["jobs"][index] = started
        self.persist()  # before network I/O; failure means no send
        dest = destinations.get(job["destination"])
        if not dest or not dest.get("enabled"):
            result = "permanent"
        else:
            try:
                result = send(dest, job["event"])
                if result not in ("accepted", "permanent", "retryable", "uncertain"):
                    result = "uncertain"
            except Exception:
                # Do not expose exception text or credentials in queue storage.
                result = "uncertain"
        self.state["jobs"][index] = self.logic.finish_attempt(started, result, self.clock())
        self.compact()
        self.persist()
        return True

    def summary(self):
        return dict(queued=len(self.state["jobs"]), dropped=self.state["dropped"],
                    recent=[dict(status=x["status"], attempts=x["attempts"], at=x["at"])
                            for x in self.state["history"][-20:]])
