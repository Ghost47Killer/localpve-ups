"""Offline notification contracts; never open an external connection."""
import importlib.util
import unittest
from unittest.mock import Mock
import ssl


def load(name):
    spec = importlib.util.spec_from_file_location(name, "src/pveups_modules/" + name + ".py")
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


n = load("notifications")
t = load("notification_transport")


class NotificationTests(unittest.TestCase):
    def setUp(self):
        self.event = n.make_event("utility_lost", "192.0.2.10", "incident-a", 100)
        self.dest = dict(id="mail", enabled=True, minimum="warning")
        self.web = dict(address="192.0.2.8", hostname="notify.example.test", port=443, path="/hook", token="secret")
        self.mail = dict(address="192.0.2.8", hostname="mail.example.test", port=587, mode="starttls",
                         sender="ups@example.test", recipients=["admin@example.test"], username="test", password="secret")

    def test_power_unknown_does_not_restore(self):
        state, events = n.power_transitions({}, {"a": "battery"}, 1, "a")
        self.assertEqual([e["kind"] for e in events], ["utility_lost"])
        state, events = n.power_transitions(state, {"a": "unknown"}, 2, "b")
        self.assertEqual([e["kind"] for e in events], ["ups_unreachable"])
        state, events = n.power_transitions(state, {"a": "utility"}, 3, "c")
        self.assertEqual([e["kind"] for e in events], ["ups_reachable", "utility_restored"])

    def test_queue_dedup_filter_and_bound(self):
        queue, dropped = n.enqueue([], [self.event, self.event], [self.dest], 100)
        self.assertEqual((len(queue), dropped), (1, 0))
        info = n.make_event("utility_restored", "a", "b", 101)
        self.assertEqual(n.enqueue(queue, [info], [self.dest], 101), (queue, 0))
        events = [n.make_event("ups_unreachable", "a", str(i), 100) for i in range(200)]
        full, dropped = n.enqueue(queue, events, [self.dest], 100)
        self.assertEqual(len(full), n.MAX_QUEUE)
        self.assertEqual(dropped, 73)

    def test_explicit_test_reaches_enabled_destinations_despite_severity_filter(self):
        event = n.make_event("test_notification", "UPS Control", "test", 100)
        queue, dropped = n.enqueue([], [event], [dict(self.dest, minimum="critical"),
                                                   dict(self.dest, id="off", enabled=False)], 100)
        self.assertEqual((len(queue), dropped), (1, 0))

    def test_queue_retry_and_interruption(self):
        queue, _ = n.enqueue([], [self.event], [self.dest], 100)
        job = n.begin_attempt(n.next_due(queue, 100), 100)
        retry = n.finish_attempt(job, "retryable", 100)
        self.assertEqual(retry["due"], 130)
        self.assertIsNone(n.next_due([retry], 129))
        self.assertEqual(n.recover_queue([job], 101)[0]["status"], "uncertain")
        self.assertEqual(n.finish_attempt(job, "accepted", 101)["status"], "accepted")

    def test_delivery_events_no_raw_diagnostics(self):
        op = dict(id="incident", nodes={"a": dict(state="accepted", result="secret")})
        events = n.delivery_events(op, 100)
        self.assertEqual(events[0]["kind"], "shutdown_accepted")
        self.assertNotIn("secret", str(events))

    def test_webhook_fixed_destination_no_redirect(self):
        conn = Mock()
        factory = Mock(return_value=conn)
        conn.getresponse.return_value.status = 302
        self.assertEqual(t.webhook(self.web, self.event, factory), "permanent")
        factory.assert_called_once_with("192.0.2.8", "notify.example.test", 443)
        conn.request.assert_called_once()
        conn.close.assert_called_once()
        self.assertEqual(conn.request.call_args.kwargs["headers"]["Idempotency-Key"], self.event["id"])

    def test_webhook_uncertain_not_retryable(self):
        conn = Mock()
        conn.request.side_effect = TimeoutError()
        self.assertEqual(t.webhook(self.web, self.event, Mock(return_value=conn)), "uncertain")
        conn.connect.side_effect = ssl.SSLCertVerificationError()
        self.assertEqual(t.webhook(self.web, self.event, Mock(return_value=conn)), "permanent")

    def test_starttls_precedes_login_and_send(self):
        conn = Mock()
        conn.send_message.return_value = {}
        factory = Mock(return_value=conn)
        self.assertEqual(t.email(self.mail, self.event, smtp=factory), "accepted")
        calls = [call[0] for call in conn.method_calls]
        self.assertLess(calls.index("starttls"), calls.index("login"))
        self.assertLess(calls.index("login"), calls.index("send_message"))
        conn.send_message.return_value = {"admin@example.test": (450, b"busy")}
        self.assertEqual(t.email(self.mail, self.event, smtp=factory), "uncertain")

    def test_invalid_endpoints_never_connect(self):
        factory = Mock()
        for changes in (dict(address="127.0.0.1"), dict(address="169.254.169.254"),
                        dict(path="//evil.test"), dict(hostname="x\r\nInjected"), dict(token="a\r\nb")):
            with self.assertRaises(ValueError):
                t.webhook(dict(self.web, **changes), self.event, factory)
        factory.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
