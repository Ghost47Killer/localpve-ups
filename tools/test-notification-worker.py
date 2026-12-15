"""Durable queue contracts, including crash and deduplication boundaries."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock


def load(name):
    spec = importlib.util.spec_from_file_location(name, "src/pveups_modules/" + name + ".py")
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


n = load("notifications")
w = load("notification_worker")


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.now = 100
        self.dest = dict(id="mail", enabled=True, minimum="warning", password="secret")
        self.event = n.make_event("utility_lost", "192.0.2.1", "incident", 100)

    def queue(self):
        return w.DurableQueue(self.path, n, clock=lambda: self.now)

    def test_write_before_send_and_no_secrets(self):
        with self.queue() as q:
            q.submit([self.event], [self.dest])
            def send(destination, event):
                persisted = json.loads(q.path.read_text())
                self.assertEqual(persisted["jobs"][0]["status"], "sending")
                self.assertNotIn("secret", str(persisted))
                return "accepted"
            self.assertTrue(q.tick({"mail": self.dest}, send))
            self.assertEqual(q.summary()["queued"], 0)
            self.assertEqual(q.summary()["recent"][0]["status"], "accepted")
        with self.queue() as q:
            q.submit([self.event], [self.dest])
            self.assertEqual(q.summary()["queued"], 0)

    def test_interrupted_send_never_replayed(self):
        with self.queue() as q:
            q.submit([self.event], [self.dest])
            q.state["jobs"][0] = n.begin_attempt(q.state["jobs"][0], self.now)
            q.persist()
        with self.queue() as q:
            send = Mock()
            self.assertFalse(q.tick({"mail": self.dest}, send))
            send.assert_not_called()
            self.assertEqual(q.summary()["recent"][0]["status"], "uncertain")

    def test_retry_persisted_and_destination_separate(self):
        other = dict(self.dest, id="web")
        with self.queue() as q:
            q.submit([self.event], [self.dest, other])
            q.tick({"mail": self.dest}, Mock(return_value="retryable"))
            q.tick({"web": other}, Mock(return_value="accepted"))
        self.now = 130
        with self.queue() as q:
            self.assertEqual(q.summary()["queued"], 1)
            q.submit([self.event], [self.dest, other])
            self.assertEqual(q.summary()["queued"], 1)
            q.tick({"mail": self.dest}, Mock(return_value="accepted"))
            self.assertEqual(q.summary()["queued"], 0)

    def test_exclusive_worker_and_no_corrupt_state_reset(self):
        with self.queue():
            with self.assertRaises(BlockingIOError):
                with self.queue():
                    pass
        (self.path / "notifications.json").write_text("corrupt")
        with self.assertRaises(ValueError):
            with self.queue():
                pass
        self.assertEqual((self.path / "notifications.json").read_text(), "corrupt")


if __name__ == "__main__":
    unittest.main(verbosity=2)
