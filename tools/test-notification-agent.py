"""Offline sender policy and peer-authentication tests."""
import importlib.util
import json
import socket
import struct
import unittest
from unittest.mock import Mock

spec = importlib.util.spec_from_file_location("agent", "src/pveups-notify.py")
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.dest = dict(id="hook", enabled=True, minimum="warning", type="webhook",
                         address="192.0.2.50", hostname="notify.example.test", port=443, path="/hook", token="secret")
        self.event = a.logic.make_event("utility_lost", "192.0.2.10", "incident", 100)

    def test_fixed_egress_only_and_config_generation(self):
        config = a.validate_destinations([self.dest])
        inp, out = a.firewall_rules(config)
        self.assertEqual(out, ['meta skuid "pveups-notify" ip daddr 192.0.2.50 tcp dport 443 accept'])
        self.assertEqual(inp, ["ip saddr 192.0.2.50 tcp sport 443 ct state established accept"])
        self.assertNotIn("secret", next(iter(config)))
        changed = a.validate_destinations([dict(self.dest, path="/other")])
        self.assertNotEqual(list(config), list(changed))
        with self.assertRaises(ValueError):
            a.firewall_rules(config, ["192.0.2.50"])
        with self.assertRaises(ValueError):
            a.validate_destinations([self.dest, self.dest])
        with self.assertRaises(ValueError):
            a.validate_destinations([dict(self.dest, url="https://evil.test")])

    def test_invalid_transport_config_rejected_before_egress(self):
        for changes in (dict(port=22), dict(path="//other"), dict(token="bad\nvalue")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                a.validate_destinations([dict(self.dest, **changes)])

    def test_kernel_peer_credentials_required(self):
        sock = Mock()
        raw = json.dumps(self.event).encode()
        sock.recvmsg.return_value = (raw, [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS,
                                           struct.pack("3i", 123, 1001, 1001))], 0, None)
        self.assertEqual(a.receive(sock, {1001}, 100), self.event)
        self.assertIsNone(a.receive(sock, {1002}, 100))
        sock.recvmsg.return_value = (raw, [], 0, None)
        self.assertIsNone(a.receive(sock, {1001}, 100))

    def test_test_notification_requires_root_peer(self):
        sock = Mock()
        event = a.logic.make_event("test_notification", "UPS Control", "fixture", 100)
        raw = json.dumps(event).encode()
        for uid in (1001, 0):
            sock.recvmsg.return_value = (raw, [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS,
                                               struct.pack("3i", 123, uid, 1001))], 0, None)
            self.assertEqual(a.receive(sock, {1001, 0}, 100), event if uid == 0 else None)

    def test_reject_malformed_stale_or_oversized(self):
        for event in (dict(self.event, severity="critical"), dict(self.event, subject="x\nbad"),
                      dict(self.event, at=10**12), dict(self.event, password="secret")):
            self.assertIsNone(a.accepted_event(json.dumps(event).encode(), 100))
        self.assertIsNone(a.accepted_event(b"x" * 17000, 100))


if __name__ == "__main__":
    unittest.main(verbosity=2)
