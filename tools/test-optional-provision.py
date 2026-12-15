"""Offline provisioning policy checks. Never modifies the host."""
import importlib.util
import hashlib
from unittest.mock import patch
import json
import os
from pathlib import Path
import tempfile
import unittest


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


p = load("tools/provision-optional.py", "provision")
a = load("src/pveups-notify.py", "agent")


class ProvisionTests(unittest.TestCase):
    def test_egress_derived_only_from_enabled_valid_destinations(self):
        config = dict(id="hook", enabled=True, type="webhook", address="192.0.2.50",
                      hostname="hook.example.test", port=443, path="/event")
        dests = a.validate_destinations([config, dict(config, id="off", enabled=False, address="192.0.2.51")])
        self.assertEqual(p.egress_entries(a, dests, set()), [dict(address="192.0.2.50", port=443)])
        with self.assertRaises(ValueError):
            p.egress_entries(a, dests, {"192.0.2.50"})

    def test_trust_baseline_rejects_invalid_state(self):
        self.assertEqual(p.trust_state("development", "1.0.2", "a"*40, 3)["sequence"], 3)
        for args in (("bad", "1.0.2", "a"*40, 3), ("development", "0.5.4", "a"*40, 3),
                     ("development", "1.0.2", "bad", 3), ("development", "1.0.2", "a"*40, -1),
                     ("development", "1.0.2", "a"*40, True)):
            with self.subTest(args=args), self.assertRaises(RuntimeError):
                p.trust_state(*args)

    def test_bootstrap_transition_is_exact_and_idempotent(self):
        old=b"reviewed predecessor"
        new=b"reviewed successor"
        with patch.object(p,"LEGACY_BOOTSTRAP_SHA",hashlib.sha256(old).hexdigest()):
            self.assertTrue(p.bootstrap_transition(old,new))
            self.assertFalse(p.bootstrap_transition(new,new))
            with self.assertRaises(RuntimeError):
                p.bootstrap_transition(b"modified predecessor",new)

    def test_source_symlink_and_oversize_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            target = root / "source"
            target.write_bytes(b"data")
            self.assertEqual(p.read_regular(target), b"data")
            (root / "link").symlink_to(target)
            with self.assertRaises(OSError):
                p.read_regular(root / "link")
            with self.assertRaises(RuntimeError):
                p.read_regular(target, limit=1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
