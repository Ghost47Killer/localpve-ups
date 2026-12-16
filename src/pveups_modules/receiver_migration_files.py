"""Concrete migration file transactions in a private disposable host tree.

No production entry point. The root must be a private fixture, never /. The
controller lease, live session drain and effective SSH/sudo checks are supplied
by mandatory callbacks, which must return exactly True on success. This lets
the migration coordinator exercise real file transitions without touching hosts.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile


class FileMigrationRefused(ValueError):
    pass


LIMIT = 1024 * 1024
PATHS = {
    "key": "var/lib/pveups-host/.ssh/authorized_keys",
    "shell": "usr/local/libexec/pveups-receiver",
    "rule": "etc/sudoers.d/pveups",
    "helper": "usr/local/libexec/pveups-receiver-v2-root",
    "marker": "var/lib/pveups-host/.managed",
}
MODES = {"key": 0o644, "shell": 0o755, "rule": 0o440, "helper": 0o755,
         "marker": 0o600}


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class FixtureHostFiles:
    """Use the real managed relative paths and exact reviewed file bytes."""

    def __init__(self, root, old, new, enrollment, guard, drain, verify):
        self.root = Path(root).absolute()
        self.owner = os.geteuid()
        if self.root == Path("/") or self.root.resolve() != self.root:
            raise FileMigrationRefused("Expected a private disposable host tree.")
        self._directory(self.root, private=True)
        self._initialize(old, new, enrollment, guard, drain, verify,
                         self.root / "migration-backup.json")

    def _initialize(self, old, new, enrollment, guard, drain, verify, snapshot):
        if set(old) != {"key", "shell", "rule", "marker"} or set(new) != {"shell", "rule", "helper"}:
            raise FileMigrationRefused("Unexpected artifact inventory.")
        if any(type(x) is not bytes or not 0 < len(x) <= LIMIT
               for x in (*old.values(), *new.values(), enrollment)):
            raise FileMigrationRefused("Invalid reviewed artifact bytes.")
        self.old, self.new = dict(old), dict(new)
        self.guard_callback, self.drain_callback, self.verify_callback = guard, drain, verify
        self.snapshot = snapshot
        self.ledger = self.root / "var/lib/pveups-host-v2"
        self.backup_bytes = json.dumps({
            "enrollment": base64.b64encode(enrollment).decode(),
            "old": {k: [MODES[k], base64.b64encode(v).decode()] for k, v in old.items()},
            "new": {k: hashlib.sha256(v).hexdigest() for k, v in new.items()},
        }, sort_keys=True, separators=(",", ":")).encode()
        if len(self.backup_bytes) > LIMIT:
            raise FileMigrationRefused("Oversized backup.")
        self.identity = hashlib.sha256(self.backup_bytes).hexdigest()

    def _directory(self, path, private=False):
        st = path.lstat()
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid != self.owner
                or st.st_mode & (0o077 if private else 0o022)):
            raise FileMigrationRefused("Unsafe directory: " + str(path))

    def _parents(self, path):
        relative = path.relative_to(self.root)
        parent = self.root
        self._directory(parent, private=True)
        for part in relative.parts[:-1]:
            parent = parent / part
            self._directory(parent)

    def _read(self, path, mode, missing=False):
        self._parents(path)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            if missing:
                return None
            raise
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != self.owner
                    or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != mode):
                raise FileMigrationRefused("Unsafe file: " + str(path))
            data = stream.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise FileMigrationRefused("Oversized managed file.")
        return data

    def _path(self, name):
        return self.root / PATHS[name]

    def _get(self, name, missing=False):
        return self._read(self._path(name), MODES[name], missing)

    def _atomic(self, path, mode, data, allowed):
        # All ancestors are owned and not group/world writable; the trusted
        # caller must exclude concurrent privileged edits in the fixture.
        before = self._read(path, mode, missing=True)
        if before not in allowed:
            raise FileMigrationRefused("Unexpected managed bytes: " + str(path))
        if before == data:
            return
        fd, name = tempfile.mkstemp(prefix=".migration-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), mode)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            if self._read(path, mode, missing=True) != before:
                raise FileMigrationRefused("Managed file changed during transaction.")
            os.replace(name, path)
            sync_directory(path.parent)
        finally:
            if os.path.exists(name):
                os.unlink(name)

    def _replace(self, name, data, allowed):
        self._atomic(self._path(name), MODES[name], data, allowed)

    def _remove(self, name, expected):
        value = self._get(name, missing=True)
        if value is None:
            return
        if value != expected:
            raise FileMigrationRefused("Refusing removal of unknown file.")
        path = self._path(name)
        path.unlink()
        sync_directory(path.parent)

    def _require_revoked(self):
        if self._get("key", missing=True) is not None:
            raise FileMigrationRefused("Receiver access has not been revoked.")

    def _require_backup(self):
        if self._read(self.snapshot, 0o600) != self.backup_bytes:
            raise FileMigrationRefused("Backup identity or reviewed artifacts differ.")

    def guard(self, identity):
        if identity != self.identity or self.guard_callback(identity) is not True:
            raise FileMigrationRefused("Maintenance guard refused.")

    def verify_untouched_v1(self, identity):
        """No journal recovery: prove the original state, never repair it."""
        self.guard(identity)
        for name, data in self.old.items():
            if self._get(name) != data:
                raise FileMigrationRefused("Original enrollment changed; manual review required.")
        if self._get("helper", missing=True) is not None or os.path.lexists(self.ledger):
            raise FileMigrationRefused("Unexpected v2 artifacts; manual review required.")
        backup = self._read(self.snapshot, 0o600, missing=True)
        if backup is not None and backup != self.backup_bytes:
            raise FileMigrationRefused("Unexpected orphaned backup; manual review required.")
        if self.verify_callback(1) is not True or self.drain_callback() is not True:
            raise FileMigrationRefused("Original policy or receiver drain not verified.")

    def backup(self, identity):
        self.guard(identity)
        for name, data in self.old.items():
            if self._get(name) != data:
                raise FileMigrationRefused("Existing enrollment differs from reviewed bytes.")
        if self._get("helper", missing=True) is not None or os.path.lexists(self.ledger):
            raise FileMigrationRefused("Existing v2 artifacts; explicit review required.")
        self._atomic(self.snapshot, 0o600, self.backup_bytes, (None,))
        self._require_backup()

    def revoke(self):
        self._require_backup()
        self._remove("key", self.old["key"])
        self._require_revoked()

    def drain(self):
        self._require_revoked()
        if self.drain_callback() is not True:
            raise FileMigrationRefused("Receiver drain not established.")

    def stage_v2(self):
        self._require_backup()
        self._require_revoked()
        self._parents(self.ledger)
        # The verified v1 preimage has no v2 directory. Only the fresh
        # staging transaction may establish an empty ledger. Never infer
        # an empty ledger from a previously existing directory.
        if os.path.lexists(self.ledger):
            raise FileMigrationRefused("Existing receiver ledger directory; explicit recovery required.")
        self.ledger.mkdir(mode=0o700)
        sync_directory(self.ledger.parent)
        self._directory(self.ledger, private=True)
        self._atomic(self.ledger / "requests.json", 0o600, b"{}", (None,))
        self._replace("helper", self.new["helper"], (None, self.new["helper"]))
        self._replace("rule", self.new["rule"], (self.old["rule"], self.new["rule"]))
        self._replace("shell", self.new["shell"], (self.old["shell"], self.new["shell"]))

    def _verify(self, protocol):
        self._require_revoked()
        self._require_backup()
        expected = self.new if protocol == 2 else {k: self.old[k] for k in ("shell", "rule")}
        for name, data in expected.items():
            if self._get(name) != data:
                raise FileMigrationRefused("Staged file verification failed.")
        if self._get("marker") != self.old["marker"]:
            raise FileMigrationRefused("Enrollment marker changed.")
        if protocol == 2:
            self._directory(self.ledger, private=True)
            # Both verification calls precede access restoration on this
            # fresh migration. No request can legitimately exist yet.
            if self._read(self.ledger / "requests.json", 0o600) != b"{}":
                raise FileMigrationRefused("Fresh receiver ledger differs.")
        elif self._get("helper", missing=True) is not None:
            raise FileMigrationRefused("Unexpected v2 helper.")
        if self.verify_callback(protocol) is not True:
            raise FileMigrationRefused("Effective receiver policy not verified.")

    def verify_v2(self):
        self._verify(2)

    def verify_v1(self):
        self._verify(1)

    def _enable(self, protocol):
        self.guard(self.identity)
        self._verify(protocol)
        self._replace("key", self.old["key"], (None,))

    def enable_v2(self):
        self._enable(2)

    def enable_v1(self):
        self._enable(1)

    def restore_v1(self):
        self._require_backup()
        self._require_revoked()
        self._replace("rule", self.old["rule"], (self.new["rule"], self.old["rule"]))
        self._replace("shell", self.old["shell"], (self.new["shell"], self.old["shell"]))
        self._remove("helper", self.new["helper"])
        # The v2 ledger and backup are never deleted, even on rollback.
