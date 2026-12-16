"""BUG-001 regression: exercise the bundled pure decision and replay kernel."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pveups_core", ROOT / "src/pveups.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
ADDR = "192.0.2.10"
POLICY = dict(poll=5, charge=20, runtime=5, confirm=2, loss_timeout=60,
              max_battery_seconds=600, recovery_seconds=0, ups_policy="any")
BATTERY = dict(source=5, battery_status=2, seconds=0, charge=80, runtime=45)
UTILITY = dict(BATTERY, source=3)

class Continuity(unittest.TestCase):
    def setUp(self):
        self.state = dict(history={}, sent=None, clock_boot_id="boot-a")

    def evaluate(self, now, reading=BATTERY, policy=POLICY):
        return c.evaluate(policy, self.state["history"], ADDR, reading, now)[0]

    def establish(self, until=540):
        for stamp in range(0, until + 1, 5):
            self.assertFalse(self.evaluate(stamp))

    def test_single_missed_and_invalid_samples_keep_confirmed_timer(self):
        for missing in (None, {}):
            self.setUp()
            self.establish()
            self.assertFalse(self.evaluate(545, missing))
            self.assertEqual(self.state["history"][ADDR]["battery_since"], 0)
            for stamp in range(550, 600, 5):
                self.assertFalse(self.evaluate(stamp))
            self.assertTrue(self.evaluate(600))

    def test_returning_samples_requalify_at_deadline(self):
        self.establish(590)
        self.assertFalse(self.evaluate(595, None))
        self.assertFalse(self.evaluate(600))
        self.assertEqual(self.state["history"][ADDR]["battery_since"], 0)
        self.assertTrue(self.evaluate(605))

    def test_unconfirmed_and_long_gap_do_not_inherit_timer(self):
        self.assertFalse(self.evaluate(0))
        self.assertFalse(self.evaluate(5, None))
        self.assertFalse(self.evaluate(10))
        self.assertEqual(self.state["history"][ADDR]["battery_since"], 10)
        self.assertFalse(self.evaluate(15))
        self.assertFalse(self.evaluate(40, None))
        self.assertFalse(self.evaluate(45))
        self.assertEqual(self.state["history"][ADDR]["battery_since"], 45)

    def test_confirmed_loss_timeout_still_operates(self):
        self.establish()
        self.assertFalse(self.evaluate(545, None))
        self.assertTrue(self.evaluate(600, None))

    def test_threshold_requires_consecutive_valid_samples(self):
        self.establish()
        low = dict(BATTERY, charge=15)
        self.assertFalse(self.evaluate(545, low))
        self.assertFalse(self.evaluate(550, None))
        self.assertFalse(self.evaluate(555, low))
        self.assertTrue(self.evaluate(560, low))

    def test_utility_clears_timing_new_outage_does_not_inherit(self):
        self.establish()
        self.assertFalse(self.evaluate(545, UTILITY))
        self.assertFalse(self.evaluate(550, UTILITY))
        self.assertFalse(self.evaluate(555))
        self.assertFalse(self.evaluate(560))
        self.assertEqual(self.state["history"][ADDR]["battery_since"], 555)
        self.assertFalse(self.evaluate(565))

    def test_same_boot_restart_requalifies_fresh_samples(self):
        self.establish(590)
        c.initialize_decision_clock(self.state, "boot-a")
        self.assertFalse(self.evaluate(595, None))
        self.assertFalse(self.evaluate(600))
        self.assertTrue(self.evaluate(605))

    def test_reboot_and_backward_clock_clear_outage(self):
        self.establish()
        c.initialize_decision_clock(self.state, "boot-b")
        self.assertFalse(self.evaluate(10))
        self.assertEqual(self.state["history"][ADDR]["battery_since"], 10)
        self.assertFalse(self.evaluate(15))
        self.assertFalse(self.evaluate(12))
        self.assertEqual(self.state["history"][ADDR]["battery_since"], 12)

    def test_incident_and_replay_preserve_timer_without_dispatch(self):
        self.establish(590)
        c.incident_step(POLICY, self.state, [(ADDR, None)], 595, "cluster")
        inputs = [(ADDR, BATTERY)]
        self.assertEqual(c.incident_step(POLICY, self.state, inputs, 600, "cluster"), [])
        snapshot = c.capture_replay_input(POLICY, self.state, inputs, 605, False)
        reasons = c.incident_step(POLICY, self.state, inputs, 605, "cluster")
        self.assertEqual(reasons, [ADDR + " maximum time on battery reached"])
        record = c.capture_replay_result(snapshot, reasons, self.state)
        self.assertTrue(c.replay_node_trigger(record)["match"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
