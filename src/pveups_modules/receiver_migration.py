"""Offline-tested receiver migration sequencing; no live host adapter or CLI.

The trusted adapter must hold the host migration lock for the entire call,
validate the controller maintenance lease and pin, and make every operation
idempotent with durable filesystem writes. Never expose this via SSH or web.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import tempfile


class MigrationRefused(ValueError):
    pass


PHASES = ("prepared", "revoked", "staged", "verified", "complete",
          "rollback_revoked", "rollback_restored", "rolled_back")


def check_identity(identity):
    if not isinstance(identity, str) or not re.fullmatch(r"[0-9a-f]{64}", identity):
        raise MigrationRefused("Expected digest of the reviewed enrollment and artifacts.")


class MigrationJournal:
    def __init__(self, directory, owner=0):
        self.directory = Path(directory)
        self.owner = owner
        self.path = self.directory / "migration.json"
        st = self.directory.lstat()
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid != owner
                or st.st_mode & 0o077 or os.geteuid() != owner):
            raise MigrationRefused("Unsafe private migration directory.")

    @contextmanager
    def locked(self):
        fd = os.open(self.directory / "migration.lock", os.O_CREAT | os.O_RDWR |
                     os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "a+b") as lock:
            st = os.fstat(lock.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != self.owner
                    or st.st_nlink != 1 or st.st_mode & 0o077):
                raise MigrationRefused("Unsafe migration lock.")
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise MigrationRefused("Migration already active.") from exc
            yield

    def read(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != self.owner
                    or st.st_nlink != 1 or st.st_mode & 0o077):
                raise MigrationRefused("Unsafe migration record.")
            raw = stream.read(4097)
        if len(raw) > 4096:
            raise MigrationRefused("Oversized migration record.")
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise MigrationRefused("Duplicate migration record key.")
                result[key] = value
            return result
        record = json.loads(raw, object_pairs_hook=unique)
        if (not isinstance(record, dict) or set(record) != {"identity", "phase"}
                or record["phase"] not in PHASES):
            raise MigrationRefused("Invalid migration record.")
        check_identity(record["identity"])
        return record

    def save(self, identity, phase):
        check_identity(identity)
        if phase not in PHASES:
            raise MigrationRefused("Invalid migration phase.")
        fd, name = tempfile.mkstemp(prefix=".migration-", dir=self.directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(json.dumps(dict(identity=identity, phase=phase), sort_keys=True).encode())
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.path)
            dfd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        finally:
            if os.path.exists(name):
                os.unlink(name)


def migrate(journal, adapter, identity):
    """Fresh migration only. Interrupted transactions require explicit rollback.

    Adapter contract: guard validates disarm/idle/pin and held locks; backup
    validates exact v1 bytes and persists them before returning; revoke removes
    receiver access; drain proves no receiver/helper work remains; stage_v2
    installs reviewed artifacts with access revoked; verify_v2 validates all
    effective privileges and files while access is revoked; enable_v2 restores
    only the reviewed restricted key. Every callback must raise on failure.
    """
    with journal.locked():
        check_identity(identity)
        if journal.read() is not None:
            raise MigrationRefused("Existing migration record; console review required.")
        adapter.guard(identity)
        adapter.backup(identity)
        journal.save(identity, "prepared")
        adapter.revoke()
        journal.save(identity, "revoked")
        adapter.drain()
        adapter.guard(identity)
        adapter.stage_v2()
        journal.save(identity, "staged")
        adapter.verify_v2()
        journal.save(identity, "verified")
        adapter.guard(identity)
        adapter.enable_v2()
        journal.save(identity, "complete")


def rollback(journal, adapter, identity):
    """Explicit console recovery only; never delete the v2 request ledger.

    Restore old bytes without enabling access. The adapter must independently
    verify that controller v2 dispatch is blocked, no power operation is active,
    and v1 enrollment can safely be restored before enable_v1 is called.
    """
    with journal.locked():
        check_identity(identity)
        record = journal.read()
        if not record or record["identity"] != identity or record["phase"] == "rolled_back":
            raise MigrationRefused("No matching recoverable migration record.")
        adapter.guard(identity)
        adapter.revoke()
        journal.save(identity, "rollback_revoked")
        adapter.drain()
        adapter.guard(identity)
        adapter.restore_v1()
        journal.save(identity, "rollback_restored")
        adapter.verify_v1()
        adapter.guard(identity)
        adapter.enable_v1()
        journal.save(identity, "rolled_back")
