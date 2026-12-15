"""Integrated controller/host migration rehearsal in a disposable tree.

No CLI, network transport, actual sudo, or live configuration writes. The
reviewed host artifacts and controller config are bound to one fence identity.
Separate migrate, rollback and finish steps allow fault injection and recovery.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import tempfile

ROOT = Path(__file__).resolve().parents[1]


class RehearsalRefused(ValueError):
    pass


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


class MigrationRehearsal:
    def __init__(self, root, revision, enrollment, *, drain, verify, remote_check, clock):
        self.root = Path(root).absolute()
        self.owner = os.geteuid()
        if self.root == Path("/") or self.root.resolve() != self.root:
            raise RehearsalRefused("Private disposable rehearsal tree required.")
        st = self.root.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != self.owner or st.st_mode & 0o077:
            raise RehearsalRefused("Unsafe rehearsal root.")
        self.core = runpy.run_path(str(ROOT / "src/pveups.py"))
        self.review = runpy.run_path(str(ROOT / "tools/check-controller-maintenance.py"))
        self.files = runpy.run_path(str(ROOT / "src/pveups_modules/receiver_migration_files.py"))
        self.migration = runpy.run_path(str(ROOT / "src/pveups_modules/receiver_migration.py"))
        self.gen = runpy.run_path(str(ROOT / "tools/build-receiver-v2.py"))
        self.cfg, self.state, self.web, self.update, self.host = (
            self.root / name for name in ("cfg", "state", "web", "update", "host"))
        for directory in (self.cfg, self.state, self.web, self.update, self.host):
            self.review["safe_directory"](directory, self.owner, private=True)
        self.path = self.cfg / "config.json"
        self.plan = self.root / "reviewed-config.json"
        self.revision, self.enrollment = revision, enrollment
        self.clock, self.remote_check = clock, remote_check
        self.lease = self.core["MaintenanceLease"](
            self.cfg, self.root / "broker.lock", self.state / "shutdown-controller-host.lock", owner=self.owner)
        self.journal = self.migration["MigrationJournal"](self.host, self.owner)
        # Capture the exact reviewed config once. Reopened rehearsals read it
        # from private durable storage, never from an already changed config.
        original = self.review["safe_json"](self.plan, self.owner, optional=True)
        self.original = original if original is not None else self.read_config()
        self.node = self.find(self.original)
        if self.original.get("revision") != revision or self.node.get("receiver_protocol", 1) != 1:
            raise RehearsalRefused("Expected original reviewed v1 enrollment.")
        # Fixture enrollment includes exact original config digest and key.
        # No real credentials or key material should be supplied to rehearsal.
        key = self.host / self.files["PATHS"]["key"]
        if original is None:
            auth = key.read_bytes()
        else:
            # The original key may be absent during interrupted migration.
            backup = self.review["safe_json"](self.host / "migration-backup.json", self.owner, optional=True)
            if backup is None:
                auth = key.read_bytes()
            else:
                import base64
                auth = base64.b64decode(backup["old"]["key"][1], validate=True)
        marker = (self.host / self.files["PATHS"]["marker"]).read_bytes()
        old = {"key": auth, "marker": marker, "shell": self.core["RECEIVER"].encode(),
               "rule": self.core["SUDO_RULE"].encode()}
        artifacts = self.gen["artifacts"]()
        new = {"shell": artifacts["pveups-receiver"].encode(),
               "rule": artifacts["pveups-v2.sudoers"].encode(),
               "helper": artifacts["pveups-receiver-v2-root"].encode()}
        binding = canonical(dict(revision=revision, enrollment=enrollment,
                                 config_sha256=hashlib.sha256(canonical(self.original)).hexdigest()))
        self.adapter = self.files["FixtureHostFiles"](self.host, old, new, binding,
                                                       self.guard, drain, verify)
        self.identity = self.adapter.identity
        self.record = self.core["maintenance_record"](revision, enrollment, self.identity)

    def find(self, config):
        matches = [n for n in config["nodes"] if n.get("enrollment_id") == self.enrollment]
        if len(matches) != 1 or not matches[0].get("hostkey"):
            raise RehearsalRefused("Enrollment identity is missing or ambiguous.")
        return matches[0]

    def read_config(self):
        return self.review["safe_json"](self.path, self.owner)

    def selected_config(self, protocol):
        if type(protocol) is not int or protocol not in (1, 2):
            raise RehearsalRefused("Unknown protocol.")
        data = copy.deepcopy(self.original)
        data["protection"] = False
        data.pop("authorization", None)
        data.pop("manual_override", None)
        data["revision"] = hashlib.sha256(
            canonical(dict(fence=self.record, protocol=protocol))).hexdigest()[:32]
        self.find(data)["receiver_protocol"] = protocol
        return data

    def atomic(self, path, data):
        fd, tmp = tempfile.mkstemp(prefix=".rehearsal-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(canonical(data))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, path)
            self.core["maintenance_sync"](path.parent)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def local_review(self, current, *, fenced):
        self.review["inspect_snapshot"](
            self.cfg, self.state, self.web, self.update, current["revision"],
            self.enrollment, self.identity, self.core, monitor_owner=self.owner,
            root_owner=self.owner, clock=self.clock,
            expected_fence=self.record if fenced else None)
        return True

    def guard(self, identity):
        if identity != self.identity or not self.lease.held or self.lease.read() != self.record:
            return False
        current = self.read_config()
        if current not in (self.original, self.selected_config(1), self.selected_config(2)):
            return False
        return self.local_review(current, fenced=True)

    def migrate(self):
        with self.lease.exclusive():
            if self.read_config() != self.original or self.journal.read() is not None:
                raise RehearsalRefused("Original configuration or host journal differs.")
            self.local_review(self.original, fenced=False)
            if self.plan.exists():
                if self.review["safe_json"](self.plan, self.owner) != self.original:
                    raise RehearsalRefused("Reviewed config snapshot differs.")
            else:
                self.atomic(self.plan, self.original)
            self.lease.begin(self.revision, self.enrollment, self.identity,
                             lambda _: self.local_review(self.original, fenced=False))
            # Never clear on exception. No automatic fallback or replay.
            self.migration["migrate"](self.journal, self.adapter, self.identity)

    def rollback(self):
        with self.lease.exclusive():
            if not self.guard(self.identity):
                raise RehearsalRefused("Matching maintenance fence required.")
            self.migration["rollback"](self.journal, self.adapter, self.identity)

    def abort_unstarted(self):
        """Explicitly cancel only a fence whose host has not begun migration.

        Hold both controller locks and host journal lock until the original
        state, the original protocol and independent receiver checks agree.
        Retain any orphaned backup; never remove a journal or retry a write.
        """
        with self.lease.exclusive(), self.journal.locked():
            if not self.guard(self.identity) or self.journal.read() is not None:
                raise RehearsalRefused("Not an unstarted matching migration.")
            if self.read_config() not in (self.original, self.selected_config(1)):
                raise RehearsalRefused("Unexpected controller protocol or configuration.")
            self.adapter.verify_untouched_v1(self.identity)
            if self.remote_check(1, self.adapter) is not True:
                raise RehearsalRefused("Original receiver not independently verified.")
            updated = self.selected_config(1)
            if self.read_config() != updated:
                self.atomic(self.path, updated)
            def verify_release(_):
                if not self.guard(self.identity) or self.read_config() != updated or self.journal.read() is not None:
                    return False
                self.adapter.verify_untouched_v1(self.identity)
                return self.remote_check(1, self.adapter) is True
            self.lease.release(self.revision, self.enrollment, self.identity, verify_release)
            return updated["revision"]

    def finish(self, protocol):
        if type(protocol) is not int or protocol not in (1, 2):
            raise RehearsalRefused("Unknown receiver protocol.")
        # Explicit completion, separate from host transaction. If interrupted
        # after publishing config, repeat only this verification/finalization;
        # neither migration nor power commands are replayed.
        with self.lease.exclusive():
            if not self.guard(self.identity):
                raise RehearsalRefused("Matching maintenance fence required.")
            expected = {1: "rolled_back", 2: "complete"}.get(protocol)
            if expected is None or self.journal.read() != dict(identity=self.identity, phase=expected):
                raise RehearsalRefused("Host transaction is not in the requested terminal phase.")
            if self.remote_check(protocol, self.adapter) is not True:
                raise RehearsalRefused("Independent read-only receiver verification failed.")
            updated = self.selected_config(protocol)
            if self.read_config() != updated:
                self.atomic(self.path, updated)
            self.lease.release(self.revision, self.enrollment, self.identity,
                               lambda _: self.guard(self.identity)
                               and self.read_config() == updated
                               and self.remote_check(protocol, self.adapter) is True)
            return updated["revision"]
