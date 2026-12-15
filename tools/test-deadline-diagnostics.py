"""Read-only diagnostic projection; no real power actions."""
import runpy
import unittest

c=runpy.run_path("src/pveups.py")


class Diagnostics(unittest.TestCase):
    def test_stale_or_cross_boot_evidence_refused(self):
        config=dict(protection=True,authorization="auth",generation="g",poll=5,nodes=[],ups=[])
        state=dict(battery_cutoff_boot="boot",battery_cutoff_checkpoint=dict(boot="boot",mono=101,reliable=True))
        t=dict(generation="g",boot_id="boot",sample_started=100)
        fn=c["deadline_diagnostics"]
        self.assertEqual(fn(config,state,t,102,"boot")["status"],"retained_estimates")
        self.assertEqual(fn(config,state,t,200,"boot")["status"],"unavailable")
        self.assertEqual(fn(config,state,t,102,"other")["status"],"unavailable")
        self.assertEqual(fn(dict(config,protection=False),state,t,102,"boot")["status"],"disarmed")
        self.assertEqual(fn(config,state,dict(t,generation="old"),102,"boot")["status"],"unavailable")
        self.assertEqual(fn(config,state,dict(t,sample_started=103),104,"boot")["status"],"unavailable")


if __name__=="__main__":
    unittest.main(verbosity=2)
