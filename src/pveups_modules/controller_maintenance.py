"""Persistent receiver maintenance fence and exclusive lease foundation.

The runtime checks the fence even after a process restart. The writer is a
candidate console integration primitive, not a deployed migration command.
All callers must hold management then controller shutdown locks in that order.
Never remove the fence automatically after a timeout or crash.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import tempfile


MAINTENANCE_NAME = ".receiver-maintenance.json"


def maintenance_blocked(directory, name=MAINTENANCE_NAME):
    # Presence alone blocks dispatch, including corrupt records and dangling
    # symlinks. A permission/I/O error is also a closed gate.
    try:
        (Path(directory) / name).lstat()
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def receiver_maintenance_active():
    return any(maintenance_blocked(CFG, name) for name in
               (MAINTENANCE_NAME, ".update-recovery.json", ".update-write-in-progress"))


class MaintenanceRefused(ValueError):
    pass


def maintenance_record(revision, enrollment, identity):
    if not all(isinstance(value, str) and re.fullmatch(pattern, value)
               for value, pattern in ((revision, r"[0-9a-f]{32}"),
                                      (enrollment, r"[0-9a-f]{32}"),
                                      (identity, r"[0-9a-f]{64}"))):
        raise MaintenanceRefused("Invalid reviewed maintenance identity.")
    return dict(schema=1, revision=revision, enrollment=enrollment, identity=identity)


def maintenance_sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class MaintenanceLease:
    """Existing lock inodes only. No live CLI; tests use private fixtures.

    The eventual root console adapter must establish the actual lock paths,
    owners, disarmed revision, idle journal/queue and host verification.
    A failed guard or interrupted operation never clears a persistent fence.
    """
    def __init__(self, directory, broker_lock, shutdown_lock, *, owner=0, shutdown_owner=None):
        self.directory = Path(directory)
        self.path = self.directory / MAINTENANCE_NAME
        self.owner = owner
        self.paths = [(Path(broker_lock), owner),
                      (Path(shutdown_lock), owner if shutdown_owner is None else shutdown_owner)]
        self.held = False
        st = self.directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022 or os.geteuid() != owner:
            raise MaintenanceRefused("Unsafe maintenance directory or caller.")

    @contextmanager
    def exclusive(self):
        if self.held:
            raise MaintenanceRefused("Nested maintenance lease.")
        streams = []
        try:
            for path, owner in self.paths:
                stream = os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")
                streams.append(stream)
                st = os.fstat(stream.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_nlink != 1 or st.st_mode & 0o022:
                    raise MaintenanceRefused("Unsafe maintenance lock.")
                try:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as exc:
                    raise MaintenanceRefused("Controller operation still active.") from exc
                if not os.path.samestat(st, path.lstat()):
                    raise MaintenanceRefused("Maintenance lock inode changed.")
            self.held = True
            yield self
        finally:
            self.held = False
            for stream in reversed(streams):
                stream.close()

    def _require(self):
        if not self.held:
            raise MaintenanceRefused("Exclusive controller lease required.")

    def read(self):
        self._require()
        with os.fdopen(os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != self.owner or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
                raise MaintenanceRefused("Unsafe maintenance record.")
            raw = stream.read(4097)
        if len(raw) > 4096:
            raise MaintenanceRefused("Oversized maintenance record.")
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise MaintenanceRefused("Duplicate maintenance record field.")
                result[key] = value
            return result
        record = json.loads(raw, object_pairs_hook=unique)
        if not isinstance(record, dict) or set(record) != {"schema", "revision", "enrollment", "identity"} or type(record["schema"]) is not int or record["schema"] != 1:
            raise MaintenanceRefused("Invalid maintenance record.")
        return maintenance_record(record["revision"], record["enrollment"], record["identity"])

    def begin(self, revision, enrollment, identity, guard):
        self._require()
        record = maintenance_record(revision, enrollment, identity)
        if maintenance_blocked(self.directory) or guard(record) is not True:
            raise MaintenanceRefused("Existing fence or controller not disarmed and idle.")
        fd, name = tempfile.mkstemp(prefix=".maintenance-", dir=self.directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(json.dumps(record, sort_keys=True).encode())
                stream.flush()
                os.fsync(stream.fileno())
            # Publish only if absent; never overwrite unresolved maintenance.
            os.link(name, self.path)
            os.unlink(name)
            maintenance_sync(self.directory)
        finally:
            if os.path.exists(name):
                os.unlink(name)
        return record

    def release(self, revision, enrollment, identity, guard):
        self._require()
        record = maintenance_record(revision, enrollment, identity)
        if self.read() != record or guard(record) is not True:
            raise MaintenanceRefused("Maintenance identity or explicit recovery verification failed.")
        self.path.unlink()
        maintenance_sync(self.directory)
