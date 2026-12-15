"""One injected clock across the bundled planner and receiver transport."""
import importlib.util
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("core","src/pveups.py")
c=importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)


class ClockTests(unittest.TestCase):
    def test_injected_clock_through_request_and_journal(self):
        ticks=[100]
        wall=[1700000000]
        def sleep(s):
            ticks[0]+=s
            wall[0]+=s
        clock=c.RuntimeClock(wall=lambda:wall[0],monotonic=lambda:ticks[0],sleep=sleep)
        with patch.object(c,"RUNTIME_CLOCK",clock):
            self.assertEqual(c.runtime_monotonic(),100)
            c.runtime_sleep(2)
            self.assertEqual(c.runtime_monotonic(),102)
            node={"receiver_protocol":2,"ip":"192.0.2.2"}
            wire=c.power_wire(node,"pveups-poweroff-v1",112,clock=c.runtime_wall,
                              monotonic=c.runtime_monotonic,token=lambda n:"a"*32)
            self.assertEqual(wire.split()[-2:],["1700000002","1700000007"])
            record=c.OperationJournal([node],"manual",lambda data:None)
            self.assertEqual(record.record["started"],1700000002)
            c.runtime_sleep(3)
            record.update(node["ip"],"dispatching")
            self.assertEqual(record.record["updated"],1700000005)
            self.assertIsNone(c.power_wire(node,"pveups-poweroff-v1",110,clock=c.runtime_wall,monotonic=c.runtime_monotonic))

    def test_default_provider_observes_current_system_clock_functions(self):
        with patch.object(c.time,"monotonic",return_value=500),patch.object(c.time,"time",return_value=12345):
            self.assertEqual(c.runtime_monotonic(),500)
            self.assertEqual(c.runtime_wall(),12345)
            self.assertTrue(c.v2_capability({"receiver_protocol":2},
                lambda n,cmd:(0,"PVEUPS_CAP_GRACEFUL_V2 12345")))


if __name__=="__main__":
    unittest.main(verbosity=2)
