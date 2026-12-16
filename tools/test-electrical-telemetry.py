"""Inert optional electrical telemetry and energy calculation tests."""
from pathlib import Path
import runpy
import unittest

m=runpy.run_path(str(Path(__file__).resolve().parents[1]/"src/pveups_modules/electrical_telemetry.py"))


class ElectricalTests(unittest.TestCase):
    def test_exact_output_oids_and_units(self):
        self.assertEqual(m["output_line_oids"](1),[
            ".1.3.6.1.2.1.33.1.4.4.1.2.1",
            ".1.3.6.1.2.1.33.1.4.4.1.3.1",
            ".1.3.6.1.2.1.33.1.4.4.1.4.1",
            ".1.3.6.1.2.1.33.1.4.4.1.5.1"])
        r=m["decode_output"](2,[120,12,110,10,120,20,200,20],600)
        self.assertEqual(r["output_true_watts"],310)
        self.assertEqual(r["lines"][0]["current_deci_a"],12)
        self.assertIsNone(r["outlet_groups"])
        self.assertEqual(r["output_frequency_deci_hz"],600)

    def test_missing_not_zero_and_no_partial_total(self):
        r=m["decode_output"](2,[120,12,0,0,120,None,None,20])
        self.assertEqual(r["lines"][0]["true_watts"],0)
        self.assertIsNone(r["output_true_watts"])
        self.assertIsNone(r["lines"][1]["current_deci_a"])
        self.assertIsNone(m["decode_output"](1,[120,12,True,10])["output_true_watts"])
        for count in (0,17,True):
            with self.assertRaises(ValueError): m["output_line_oids"](count)

    def test_read_only_inventory_change_refused(self):
        counts=iter([1,2])
        with self.assertRaises(ValueError):
            m["read_output_candidate"](lambda _:next(counts),lambda _:[120,12,110,10])
        seen=[]
        def scalar(oid):
            seen.append(oid)
            if oid==m["OUTPUT_FREQUENCY_OID"]:
                raise RuntimeError("unsupported")
            return 1
        r=m["read_output_candidate"](scalar,lambda _:[120,12,110,10])
        self.assertEqual(r["output_true_watts"],110)
        self.assertIsNone(r["output_frequency_deci_hz"])
        self.assertEqual(seen,[m["OUTPUT_LINES_OID"],m["OUTPUT_LINES_OID"],m["OUTPUT_FREQUENCY_OID"]])

    def test_energy_no_gap_extrapolation(self):
        r=m["summarize_power"]([(0,100),(60,300),(120,None),(180,200),(600,200)],0,600)
        self.assertAlmostEqual(r["output_kwh"],12000/3600000)
        self.assertEqual(r["covered_seconds"],60)
        self.assertEqual(r["coverage"],0.1)
        self.assertFalse(r["full_window"])
        self.assertEqual(r["peak_sample_watts"],300)
        self.assertIsNone(m["summarize_power"]([(0,100),(600,100)],0,600)["output_kwh"])
        zero=m["summarize_power"]([(0,0),(60,0)],0,60)
        self.assertEqual(zero["output_kwh"],0)
        self.assertTrue(zero["full_window"])

    def test_clipped_window_and_duplicate_rejection(self):
        r=m["summarize_power"]([(0,0),(60,600)],15,45)
        self.assertAlmostEqual(r["output_kwh"],9000/3600000)
        self.assertEqual(r["covered_seconds"],30)
        with self.assertRaises(ValueError):
            m["summarize_power"]([(0,100),(0,100)],0,60)

    def test_aggregate_requires_all_units(self):
        agg=m["aggregate_aligned_output"]
        self.assertEqual(agg(["a","b"],{"a":100,"b":0}),100)
        self.assertIsNone(agg(["a","b"],{"a":100,"b":None}))
        with self.assertRaises(ValueError):
            agg(["a","b"],{"a":100})


if __name__=="__main__":
    unittest.main()
