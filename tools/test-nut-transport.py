"""Offline NUT parser and local loopback protocol regression."""
from pathlib import Path
import runpy
import socket
import threading
import unittest

m = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                      "src/pveups_modules/nut_transport.py"))
error = m["NutReadError"]
parse = m["parse_variables"]
normalize = m["normalize"]


def response(status="OB LB", charge="22", runtime="119"):
    return (f'BEGIN LIST VAR lab\nVAR lab ups.status "{status}"\n'
            f'VAR lab battery.charge "{charge}"\nVAR lab battery.runtime "{runtime}"\n'
            'VAR lab device.model "Test UPS"\nEND LIST VAR lab\n').encode()


class NutTests(unittest.TestCase):
    def test_units_and_low_battery(self):
        result = normalize(parse(response(), "lab"))
        self.assertEqual(result["power"], "battery")
        self.assertTrue(result["low_battery"])
        self.assertEqual(result["runtime_minutes"], 1)
        self.assertIsNone(result["elapsed_on_battery_seconds"])
        self.assertTrue(result["diagnostic_only"])

    def test_utility(self):
        result = normalize(parse(response("OL CHRG", "99.9", "600"), "lab"))
        self.assertEqual(result["power"], "utility")
        self.assertEqual(result["charge_percent"], 99)

    def test_ambiguous_flags(self):
        for status in ("OL OB", "WAIT", "OL FSD", "OL DISCHRG", "OB CAL",
                       "OB CHRG", "OB OB", "LB", "OL BYPASS", ""):
            with self.subTest(status=status), self.assertRaises(error):
                normalize(parse(response(status), "lab"))

    def test_invalid_values(self):
        for charge, runtime in (("101", "5"), ("-1", "5"), ("NaN", "5"),
                                ("50", "604801"), ("50", "-1"), ("50", "1e3")):
            with self.subTest(charge=charge, runtime=runtime), self.assertRaises(error):
                normalize(parse(response(charge=charge, runtime=runtime), "lab"))

    def test_invalid_frames(self):
        for data in (response()[:-1], response().replace(b"VAR lab ups", b"VAR other ups"),
                     response().replace(b'VAR lab device.model "Test UPS"', b'VAR lab ups.status "OL"'),
                     response().replace(b'VAR lab battery.charge "22"\n', b""),
                     response() + b"EXTRA\n", b"ERR DATA-STALE\n",
                     b"x" * 65537, response().replace(b"Test UPS", b"x" * 4097)):
            with self.subTest(data=data[:80]), self.assertRaises(error):
                parse(data, "lab")

    def test_injection_refused_before_network(self):
        for name in ("lab\nFSD lab", "lab x", "", "a"*65):
            with self.assertRaises(error):
                m["read_variables"]("127.0.0.1", name)

    def test_loopback_only_list(self):
        received = []
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(3)
            port = listener.getsockname()[1]
            def server():
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(3)
                    buf = b""
                    while not buf.endswith(b"\n"):
                        part = conn.recv(128)
                        if not part:
                            return
                        buf += part
                    received.append(buf)
                    data = response()
                    conn.sendall(data[:17])
                    conn.sendall(data[17:])
            thread = threading.Thread(target=server, daemon=True)
            thread.start()
            result = m["read_observation"]("127.0.0.1", "lab", port)
            thread.join(4)
            self.assertEqual(received, [b"LIST VAR lab\n"])
            self.assertEqual(result["runtime_seconds"], 119)


    def test_candidate_profile_is_explicit_and_closed(self):
        profile = dict(ip="192.168.50.20", driver="nut", nut_device="lab",
                       nut_isolated_network=True)
        self.assertEqual(m["nut_candidate_endpoint"](profile), ("192.168.50.20","lab",3493))
        calls = []
        def reader(*args):
            calls.append(args)
            return normalize(parse(response(), "lab"))
        actual = m["read_nut_candidate"](profile, reader=reader)
        self.assertEqual(actual, dict(transport="nut", battery_status=3, seconds=None,
                                      runtime=1, runtime_seconds=119, charge=22, source=5))
        self.assertEqual(calls, [("192.168.50.20","lab",3493)])
        for patch in ({"nut_isolated_network":False},{"nut_isolated_network":1},
                      {"ip":"8.8.8.8"},{"ip":"127.0.0.1"},{"ip":"example.com"},
                      {"ip":"169.254.1.1"},{"nut_device":"lab\nFSD lab"},
                      {"port":True},{"port":0},{"version":"3"},{"password":"bad"}):
            with self.subTest(patch=patch), self.assertRaises(error):
                m["read_nut_candidate"](dict(profile, **patch), reader=reader)
        self.assertEqual(len(calls),1)

    def test_tagged_contract_preserves_unknown_duration(self):
        r = m["nut_controller_reading"](normalize(parse(response("OL CHRG","99","600"),"lab")))
        self.assertEqual(r["source"],3)
        self.assertIsNone(r["seconds"])
        for patch in ({"seconds":0},{"transport":"snmp"},{"source":4},
                      {"battery_status":4},{"charge":True},{"runtime_seconds":601,"runtime":9},
                      {"charge":0},{"secret":"not permitted"}):
            with self.subTest(patch=patch), self.assertRaises(error):
                m["validate_nut_controller_reading"](dict(r,**patch))

    def test_candidate_decisions_use_existing_engine(self):
        from unittest.mock import patch
        decision = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                                      "src/pveups_modules/decision.py"))
        original = decision["validate_reading"]
        evaluate = decision["evaluate"]
        c = dict(poll=5,loss_timeout=30,max_battery_seconds=10,charge=20,runtime=2,confirm=2)
        a = "192.168.50.20"
        h = {}
        def reading(status="OB", charge="90", runtime="600"):
            return m["nut_controller_reading"](normalize(parse(response(status,charge,runtime),"lab")))
        def validate(r):
            return m["candidate_reading_validator"](r,original)
        with self.assertRaises(RuntimeError):
            original(reading())
        # This deliberately exercises the existing decision kernel in isolation,
        # not a modified installed controller or a live network.
        with patch.dict(evaluate.__globals__,validate_reading=validate):
            self.assertFalse(evaluate(c,h,a,reading(),100)[0])
            self.assertFalse(evaluate(c,h,a,reading(),105)[0])
            self.assertTrue(evaluate(c,h,a,reading(),110)[0])
            self.assertTrue(decision["utility_reading"](reading("OL")))
            self.assertFalse(evaluate(c,h,a,reading("OL"),115)[0])
            self.assertFalse(h[a]["confirmed"])
            self.assertTrue(evaluate(c,h,a,reading("OB LB"),120)[0])
            self.assertFalse(evaluate(c,h,a,reading(),125)[0])
            self.assertTrue(evaluate(c,h,a,None,155)[0])
            invalid=dict(reading(),seconds=0)
            self.assertFalse(evaluate(c,h,a,invalid,160)[0])
            # Unmodified SNMP retains the exact original contract.
            legacy=dict(source=3,battery_status=2,seconds=0,runtime=10,charge=99)
            self.assertIs(validate(legacy),legacy)
            with self.assertRaises(RuntimeError):
                validate(dict(legacy,seconds=None))


    def test_parallel_candidate_inventory_and_stale_batch(self):
        first=dict(ip="192.168.50.20",driver="nut",nut_device="lab",nut_isolated_network=True)
        second=dict(first,ip="192.168.50.21",port=3494)
        calls=[]
        def reader(a,n,p):
            calls.append((a,n,p))
            if a==second["ip"]:
                raise error("stale")
            return normalize(parse(response(),"lab"))
        clock=iter([100,103]).__next__
        result=m["nut_poll_inventory"]([first,second],reader=reader,clock=clock)
        self.assertTrue(result["fresh"])
        self.assertEqual(result["readings"][first["ip"]]["runtime_seconds"],119)
        self.assertIsNone(result["readings"][second["ip"]])
        self.assertCountEqual(calls,[(first["ip"],"lab",3493),(second["ip"],"lab",3494)])
        self.assertFalse(m["nut_poll_inventory"]([first],reader=reader,clock=iter([100,106]).__next__)["fresh"])
        self.assertEqual(len(calls),3)
        with self.assertRaises(error):
            m["nut_poll_inventory"]([first,dict(second,nut_isolated_network=False)],reader=reader)
        with self.assertRaises(error):
            m["nut_poll_inventory"]([first,first],reader=reader)
        self.assertEqual(len(calls),3)

    def test_exact_nut_firewall_candidates(self):
        p=dict(ip="192.168.50.20",driver="nut",nut_device="lab",nut_isolated_network=True)
        incoming,outgoing=m["nut_firewall_candidates"]([p,dict(p,ip="192.168.50.21",port=3494)])
        self.assertEqual(incoming,["ip saddr 192.168.50.20 tcp sport 3493 ct state established accept",
                                   "ip saddr 192.168.50.21 tcp sport 3494 ct state established accept"])
        self.assertEqual(outgoing,['meta skuid "pveups-monitor" ip daddr 192.168.50.20 tcp dport 3493 ct state new,established accept',
                                   'meta skuid "pveups-monitor" ip daddr 192.168.50.21 tcp dport 3494 ct state new,established accept'])
        self.assertEqual(m["nut_firewall_candidates"]([]),([],[]))
        with self.assertRaises(error):
            m["nut_firewall_candidates"]([dict(p,ip="192.168.50.20 accept")])
        with self.assertRaises(error):
            m["nut_firewall_candidates"]([p,p])


    def test_assembled_runtime_nut_monitor_only_and_firewall(self):
        from unittest.mock import patch
        root=Path(__file__).resolve().parents[1]
        core=runpy.run_path(str(root/"src/pveups.py"))
        profile=dict(ip="192.168.50.20",driver="nut",nut_device="lab",nut_isolated_network=True)
        result=m["nut_controller_reading"](normalize(parse(response(),"lab")))
        with patch.dict(core["read_ups"].__globals__,read_nut_candidate=lambda u:result,
                        snmp=lambda *a,**k:self.fail("SNMP fallback")):
            self.assertEqual(core["read_ups"](profile),result)
            self.assertEqual(core["local_read_metrics"](profile),{})
        self.assertEqual(core["validate_telemetry_reading"](result),result)
        with self.assertRaises(RuntimeError):
            core["validate_reading"](result)
        with self.assertRaises(RuntimeError):
            core["require_snmp_protection"]({"ups":[profile]})
        core["require_snmp_protection"]({"ups":[{"ip":"192.168.50.21"}]})
        text=core["firewall_text"]({"ups":[profile],"nodes":[]})
        self.assertIn("ip daddr 192.168.50.20 tcp dport 3493",text)
        self.assertNotIn("ip daddr 192.168.50.20 udp dport",text)
        # Even a direct invocation of the automatic planner cannot use NUT.
        with patch.dict(core["automatic_step"].__globals__,scoped_automatic_step=lambda *a:self.fail("dispatch")):
            core["automatic_step"]({"protection":True,"authorization":"fixture","ups":[profile]}, {}, [], 0)


if __name__ == "__main__":
    unittest.main()
