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


    def test_graph_bucket_boundaries_and_missing_intervals(self):
        import csv
        import io
        graph=m["power_graph"]([(0,100),(30,300),(60,None),(90,200),(120,200)],
                              0,120,bucket_seconds=30)
        self.assertEqual(len(graph["points"]),4)
        self.assertEqual(graph["covered_seconds"],60)
        self.assertAlmostEqual(graph["output_kwh"],12000/3600000)
        self.assertEqual([p["average_watts"] for p in graph["points"]],[200,None,None,200])
        self.assertEqual([p["continuous"] for p in graph["points"]],[True,False,False,True])
        self.assertEqual(graph["points"][2]["missing_samples"],1)
        rows=list(csv.DictReader(io.StringIO(m["electrical_graph_csv"](graph))))
        self.assertEqual(len(rows),4)
        self.assertEqual(rows[1]["average_watts"],"")
        self.assertEqual(rows[0]["average_watts"],"200.0")

    def test_graph_budget_and_explicit_generation_breaks(self):
        duration=m["ELECTRICAL_RETENTION"]
        graph=m["power_graph"]([],0,duration)
        self.assertLessEqual(len(graph["points"]),720)
        self.assertIsNone(graph["output_kwh"])
        self.assertTrue(all(not p["continuous"] for p in graph["points"]))
        with self.assertRaises(ValueError):
            m["power_graph"]([],0,duration,bucket_seconds=30)
        # The existing history integration must map foreign generations to
        # explicit missing samples before using these pure graph helpers.
        rows=[(0,100),(30,300),(60,None),(90,0),(120,0)]
        graph=m["power_graph"](rows,0,120,bucket_seconds=30)
        self.assertEqual(graph["covered_seconds"],60)
        self.assertEqual([p["average_watts"] for p in graph["points"]],[200,None,None,0])
        self.assertAlmostEqual(graph["output_kwh"],m["summarize_power"](rows,0,120)["output_kwh"])


if __name__=="__main__":
    unittest.main()
