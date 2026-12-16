"""Reproduce real trigger decisions without transport, authorization or live state."""
import copy
import json
import runpy
import unittest

c = runpy.run_path("src/pveups.py")
A, B, N = "192.0.2.10", "192.0.2.11", "192.0.2.20"
P = dict(poll=5, charge=25, runtime=8, confirm=2, loss_timeout=15, recovery_seconds=5,
         max_battery_seconds=0, ups_policy="any", ups=[dict(ip=A, auth_pass="never retain"), dict(ip=B)])
R = dict(source=5, battery_status=2, seconds=30, runtime=7, charge=20)
U = dict(source=3, battery_status=2, seconds=0, runtime=120, charge=100)


class Tests(unittest.TestCase):
    def setUp(self):
        self.p = copy.deepcopy(P)
        self.s = dict(history={}, sent=None)
    def step(self, readings, clock, blocked=False):
        before = c["capture_replay_input"](self.p,self.s,readings,clock,blocked)
        reasons = c["incident_step"](self.p,self.s,readings,clock,"cluster",blocked,allow_latched=True)
        record = c["capture_replay_result"](before,reasons,self.s)
        frozen = copy.deepcopy(record)
        result = c["replay_node_trigger"](record)
        self.assertTrue(result["match"])
        self.assertEqual(result["reasons"],reasons)
        self.assertEqual(record,frozen)
        self.assertNotIn("never retain",json.dumps(record))
        return record,reasons
    def test_threshold_counters_and_exact_clock(self):
        self.assertFalse(self.step([(A,R)],100.125)[1])
        record,reasons=self.step([(A,R)],105.125)
        self.assertTrue(reasons)
        self.assertEqual(record["input"]["clock"],105.125)
        self.assertEqual(record["input"]["state"]["history"][A]["threshold_count"],1)
        record["expected"]["reasons"]=[]
        self.assertFalse(c["replay_node_trigger"](record)["match"])
    def test_loss_distinguished_from_malformed(self):
        self.step([(A,R)],100)
        self.step([(A,R)],105)
        bad,reasons=self.step([(A,dict(R,charge=101,private="never retain"))],120)
        self.assertFalse(reasons)
        self.assertEqual(bad["input"]["readings"][0][1],{})
        self.assertTrue(self.step([(A,None)],121)[1])
    def test_and_override_and_recovery(self):
        self.p["ups_policy"]="all"
        low=dict(R,battery_status=3)
        self.assertFalse(self.step([(A,low),(B,U)],100)[1])
        self.assertTrue(self.step([(A,low),(B,low)],105)[1])
        self.s["sent"]={"incident_id":"never retain"}
        self.step([(A,U),(B,U)],110)
        self.step([(A,U),(B,U)],115,True)
        self.assertIsNotNone(self.s["sent"])
        self.step([(A,U),(B,U)],120)
        self.step([(A,U),(B,U)],125)
        self.assertIsNone(self.s["sent"])
        self.p["ups_policy"]="any"
        self.p["ups"][0]["thresholds"]={"charge":90,"runtime":100}
        normal=dict(R,charge=80,runtime=80)
        self.step([(A,normal)],130)
        self.assertTrue(self.step([(A,normal)],135)[1])
        self.p["_node_threshold_override"]=True
        self.assertFalse(self.step([(A,normal)],140)[1])
    def test_stale_kernel_and_tampered_projection(self):
        record,_=self.step([(A,R)],100)
        wrong=copy.deepcopy(record);wrong["input"]["kernel"]="0"*64
        with self.assertRaises(ValueError): c["replay_node_trigger"](wrong)
        wrong=copy.deepcopy(record);wrong["input"]["policy"]["secret"]="x"
        with self.assertRaises(ValueError): c["replay_node_trigger"](wrong)
        wrong=copy.deepcopy(record);wrong["input"]["clock"]=float("inf")
        with self.assertRaises(ValueError): c["replay_node_trigger"](wrong)
    def test_scoped_planner_capture_and_bounded_observation(self):
        config=dict(self.p,nodes=[dict(ip=N)],authorization="never retain")
        state=dict(history={},sent=None)
        captured={}
        result=c["scoped_plan"](config,state,[(A,dict(R,battery_status=3)),(B,U)],100,
                                replay_capture=captured)
        self.assertEqual([n["ip"] for n in result[0]],[N])
        self.assertIn(N,captured)
        self.assertNotIn("never retain",json.dumps(captured))
        observation=c["incident_observation"](config,result[-1],result[0],100,100,{}, {})
        c["attach_decision_replay"](observation,result[0],captured)
        self.assertEqual(c["replay_observation"](observation)["status"],"matched")
        self.assertLessEqual(len(json.dumps(observation)),24576)
        other=copy.deepcopy(observation)
        other["decision_replay"]["records"]={}
        other["decision_replay"]["missing"]=[N]
        self.assertEqual(c["replay_observation"](other)["status"],"partial")
        del other["decision_replay"]
        self.assertEqual(c["replay_observation"](other)["status"],"unavailable")
    def test_capture_failure_does_not_change_live_plan(self):
        from unittest.mock import patch
        config=dict(self.p,nodes=[dict(ip=N)],authorization="a")
        state=dict(history={},sent=None)
        args=(config,state,[(A,dict(R,battery_status=3)),(B,U)],100)
        expected=c["scoped_plan"](config,copy.deepcopy(state),args[2],100)
        with patch.dict(c["scoped_plan"].__globals__,{"capture_replay_input":lambda *a: (_ for _ in ()).throw(ValueError("capture unavailable"))}):
            actual=c["scoped_plan"](*args,replay_capture={})
        self.assertEqual(actual,expected)


    def test_planner_selection_replay_and_cluster_member_inclusion(self):
        from unittest.mock import patch
        first,second,third,fourth = N,"192.0.2.21","192.0.2.22","192.0.2.23"
        config = dict(self.p,authorization="never retain",clusters={"group":{"mode":"coordinated"}},
                      nodes=[dict(ip=first,cluster="group",ups_ips=[A]),
                             dict(ip=second,cluster="group",ups_ips=[B],policy_mode="disabled"),
                             dict(ip=third,ups_ips=[B]),dict(ip=fourth,ups_ips=[A])])
        state = dict(history={},sent=None)
        trace, triggers = {}, {}
        readings=[(A,dict(R,battery_status=3)),(B,U)]
        result=c["scoped_plan"](config,state,readings,100,replay_capture=triggers,planner_capture=trace)
        self.assertEqual([n["ip"] for n in result[0]],[fourth,first,second])
        replay=c["replay_planner_trace"](trace)
        self.assertTrue(replay["match"])
        self.assertEqual(replay["actual"]["targets"],[fourth,first,second])
        # The coordinator can withhold a node independently of planner selection.
        observation=c["incident_observation"](config,result[-1],result[0][1:],100,100,{}, {})
        c["attach_planner_trace"](observation,trace,result[0][1:])
        c["attach_decision_replay"](observation,result[0][1:],triggers)
        recorded=c["replay_observation"](observation)
        self.assertTrue(recorded["planner"]["match"])
        self.assertEqual(recorded["planner"]["available_after_coordinator"],[first,second])
        self.assertNotIn("never retain",json.dumps(observation))
        bad=copy.deepcopy(trace);bad["nodes"][0]["choice"]="hold"
        self.assertFalse(c["replay_planner_trace"](bad)["match"])
        bad=copy.deepcopy(trace);bad["groups"][0]["members"].pop()
        with self.assertRaises(ValueError): c["replay_planner_trace"](bad)

    def test_planner_latched_retry_and_cluster_hold(self):
        config=dict(self.p,authorization="current",nodes=[dict(ip=N,enrollment_id="secret-enrollment")])
        state=dict(history={},sent=None,clock_boot_id="boot",
                   node_scopes={N:dict(history={},sent={"incident_id":"old"},recovery=0,
                                       authorization="current",retry_blocked=False)},
                   incidents=[dict(incident_id="old",clock_boot_id="boot",decision_at=50,
                                   delivery={N:dict(state="readiness_failed",attempt=1,enrollment_id="secret-enrollment")})])
        trace={}
        result=c["scoped_plan"](config,state,[(A,dict(R,battery_status=3,runtime=7)),(B,None)],100,
                                planner_capture=trace)
        self.assertEqual(result[2],{N:2})
        self.assertTrue(c["replay_planner_trace"](trace)["match"])
        self.assertNotIn("secret-enrollment",json.dumps(trace))
        state["incidents"][0]["delivery"][N]["state"]="uncertain"
        trace={}
        result=c["scoped_plan"](config,state,[(A,dict(R,battery_status=3,runtime=7)),(B,None)],105,
                                planner_capture=trace)
        self.assertFalse(result[0])
        self.assertEqual(trace["nodes"][0]["choice"],"hold")
        self.assertTrue(c["replay_planner_trace"](trace)["match"])


    def test_stage_allocation_replay_preserves_old_limits(self):
        M = "192.0.2.21"
        config = dict(self.p, nodes=[dict(ip=N, stage=1), dict(ip=M, stage=2)])
        targets = config["nodes"]
        state = dict(clock_boot_id="boot", battery_cutoff_boot="boot",
                     battery_cutoffs={N:dict(cutoff=160, positive_estimate=True, stage_cutoff=125,
                                              feeds=[A,B], recovery=0)})
        trace = {}
        actual = c["retain_stage_cutoffs"](config,state,targets,100,99,{N:2},replay_capture=trace)
        self.assertEqual(actual,{N:136,M:172})
        self.assertEqual(state["battery_cutoffs"][N]["stage_cutoff"],125)
        self.assertEqual(state["battery_cutoffs"][N]["positive_cutoff"],160)
        observation={"planned":{N:{},M:{}}}
        c["attach_stage_trace"](observation,trace,targets)
        result=c["replay_stage_observation"](observation)
        self.assertEqual(result["status"],"matched")
        self.assertTrue(result["results"][N]["retained"])
        later={}
        self.assertEqual(c["retain_stage_cutoffs"](config,state,targets,110,109,{N:2},replay_capture=later),actual)
        c["attach_stage_trace"](observation,later,targets)
        self.assertEqual(c["replay_stage_observation"](observation)["status"],"matched")
        bad=copy.deepcopy(observation)
        bad["stage_replay"]["rows"][0]["result"]+=1
        self.assertEqual(c["replay_stage_observation"](bad)["status"],"mismatch")
        bad=copy.deepcopy(observation)
        bad["stage_replay"]["rows"][1]["allocated"]=0
        with self.assertRaises(ValueError): c["replay_stage_observation"](bad)

    def test_stage_capture_never_changes_allocation(self):
        from unittest.mock import patch
        config=dict(self.p,nodes=[dict(ip=N)])
        state=dict(clock_boot_id="boot",battery_cutoff_boot="boot",battery_cutoffs={})
        expected=c["retain_stage_cutoffs"](config,copy.deepcopy(state),config["nodes"],100,99)
        capture={}
        with patch.dict(c["retain_stage_cutoffs"].__globals__,{"stage_record_projection":lambda *a: (_ for _ in ()).throw(ValueError("capture unavailable"))}):
            actual=c["retain_stage_cutoffs"](config,state,config["nodes"],100,99,replay_capture=capture)
        self.assertEqual(actual,expected)
        self.assertTrue(capture["invalid"])


    def test_battery_retention_replay_all_and_zero_estimate(self):
        from unittest.mock import patch
        config=dict(self.p,nodes=[dict(ip=N,ups_policy="all")])
        state=dict(clock_boot_id="boot",coordinator_epoch="private-epoch",battery_cutoffs={})
        def run(clock, readings, blocked=()):
            trace={}
            with patch.dict(c["retain_battery_cutoffs"].__globals__,{"runtime_wall":lambda:10000+clock}):
                actual=c["retain_battery_cutoffs"](config,state,readings,clock,clock-1,blocked,replay_capture=trace)
            self.assertIn(N,trace)
            observation={"planned":{N:{}}}
            c["attach_battery_replay"](observation,trace,config["nodes"])
            replay=c["replay_battery_observation"](observation)
            self.assertEqual(replay["status"],"matched")
            self.assertEqual(replay["results"][N]["cutoff"],actual.get(N))
            self.assertNotIn("private-epoch",json.dumps(observation))
            return actual,observation
        zero=dict(R,runtime=0)
        self.assertEqual(run(100,[(A,zero),(B,U)])[0],{})
        self.assertEqual(run(105,[(A,zero),(B,dict(R,runtime=8))])[0][N],584)
        self.assertEqual(run(110,[(A,dict(R,runtime=2)),(B,zero)])[0][N],584)
        state["battery_cutoffs"][N]["stage_cutoff"]=140
        state["battery_cutoffs"][N]["positive_cutoff"]=584
        self.assertEqual(run(115,[(A,dict(R,runtime=15)),(B,dict(R,runtime=20))])[0][N],584)
        # A recovery block prevents clearing the retained evidence.
        run(120,[(A,U),(B,U)],(N,))
        self.assertIn(N,state["battery_cutoffs"])
        run(125,[(A,U),(B,U)])
        actual,observation=run(130,[(A,U),(B,U)])
        self.assertNotIn(N,actual)
        self.assertNotIn(N,state["battery_cutoffs"])
        bad=copy.deepcopy(observation)
        bad["battery_replay"]["records"][N]["expected"]={"feeds":[A],"cutoff":100}
        self.assertEqual(c["replay_battery_observation"](bad)["status"],"mismatch")

    def test_battery_replay_invalid_or_missing_capture_not_authority(self):
        from unittest.mock import patch
        config=dict(self.p,nodes=[dict(ip=N)])
        state=dict(clock_boot_id="boot",coordinator_epoch="private",battery_cutoffs={})
        trace={}
        with patch.dict(c["retain_battery_cutoffs"].__globals__,{
                "battery_replay_input":lambda *a: (_ for _ in ()).throw(ValueError("capture unavailable")),
                "runtime_wall":lambda:10000}):
            actual=c["retain_battery_cutoffs"](config,state,[(A,R),(B,None)],100,99,(),replay_capture=trace)
        self.assertEqual(actual,{N:519})
        self.assertEqual(trace,{})
        observation={"planned":{N:{}}}
        c["attach_battery_replay"](observation,trace,config["nodes"])
        self.assertEqual(c["replay_battery_observation"](observation)["status"],"partial")


    def test_clock_replay_reboot_and_unreliable_time(self):
        from unittest.mock import patch
        config=dict(self.p,nodes=[dict(ip=N)])
        def fixture():
            return dict(clock_boot_id="private-new-boot",battery_cutoff_boot="private-old-boot",
                        coordinator_epoch="private-epoch",
                        battery_cutoff_checkpoint=dict(boot="private-old-boot",mono=100,wall=1000,reliable=True),
                        battery_cutoffs={N:dict(cutoff=200,positive_cutoff=200,stage_cutoff=160,
                            retry_stage_cutoff=170,feeds=[A],recovery=1,recovery_since=95,recovery_last=100,
                            recovery_epoch="private-epoch",feed_cutoffs={A:dict(cutoff=200,zero_only=False,
                                recovery=1,recovery_since=95,recovery_last=100,recovery_epoch="private-epoch")})})
        def run(state,wall,clock):
            capture={}
            with patch.dict(c["retain_battery_cutoffs"].__globals__,{"runtime_wall":lambda:wall}):
                actual=c["retain_battery_cutoffs"](config,state,[(A,None),(B,None)],clock,None,(),
                                                  clock_capture=capture)
            observation={}
            c["attach_clock_replay"](observation,capture)
            self.assertNotIn("private-",json.dumps(observation))
            result=c["replay_clock_observation"](observation)
            self.assertEqual(result["status"],"matched")
            return result,actual,observation
        result,actual,obs=run(fixture(),1030,5)
        self.assertTrue(result["reboot"])
        self.assertEqual(actual[N],75)
        self.assertEqual(result["cutoffs"][N]["stage_cutoff"],35)
        bad=copy.deepcopy(obs)
        bad["clock_replay"]["expected"]["battery_cutoffs"][N]["cutoff"]=999
        self.assertEqual(c["replay_clock_observation"](bad)["status"],"mismatch")
        result,actual,_=run(fixture(),900,5)
        self.assertEqual(actual[N],5)
        state=fixture()
        state["clock_boot_id"]="private-old-boot"
        result,actual,_=run(state,1200,105)
        self.assertFalse(result["reboot"])
        self.assertFalse(result["reliable"])
        self.assertEqual(actual[N],200)
        self.assertEqual(c["replay_clock_observation"]({})["status"],"unavailable")

    def test_clock_capture_failure_never_changes_checkpoint(self):
        from unittest.mock import patch
        config=dict(self.p,nodes=[dict(ip=N)])
        state=dict(clock_boot_id="boot",battery_cutoffs={})
        capture={}
        with patch.dict(c["retain_battery_cutoffs"].__globals__,{
                "clock_replay_input":lambda *a: (_ for _ in ()).throw(ValueError("unavailable")),
                "runtime_wall":lambda:1000}):
            c["retain_battery_cutoffs"](config,state,[],100,None,(),clock_capture=capture)
        self.assertEqual(capture,{})
        self.assertEqual(state["battery_cutoff_checkpoint"]["mono"],100)


    def test_admission_replay_records_contention_and_stage_hold(self):
        from unittest.mock import patch
        M,L = "192.0.2.21","192.0.2.22"
        config=dict(self.p,nodes=[dict(ip=N,stage=1),dict(ip=M,stage=1),dict(ip=L,stage=2)])
        trace={}
        # Fake lease handles, never real locks or receiver operations.
        handle=object()
        with patch.dict(c["acquire_automatic_batch"].__globals__,{
                "acquire_targets":lambda unit: None if unit[0]["ip"]==M else [handle],
                "coordinator_import_leased":lambda *a: None,"coordinator_blocked":lambda n:False}):
            admitted,locks=c["acquire_automatic_batch"](config,config["nodes"],(),replay_capture=trace)
        self.assertEqual([n["ip"] for n in admitted],[N])
        self.assertEqual(locks,[handle])
        obs={"planned":{n["ip"]:{} for n in config["nodes"]}}
        c["attach_admission_replay"](obs,trace)
        result=c["replay_admission_observation"](obs)
        self.assertEqual(result["status"],"matched")
        self.assertEqual(result["deferred"],[M,L])
        bad=copy.deepcopy(obs)
        bad["admission_replay"]["expected"]=[M]
        self.assertEqual(c["replay_admission_observation"](bad)["status"],"mismatch")
        bad=copy.deepcopy(obs)
        bad["admission_replay"]["events"].append(dict(stage=2,members=[L],outcome="admitted"))
        with self.assertRaises(ValueError): c["replay_admission_observation"](bad)

    def test_delivery_evidence_never_claims_physical_shutdown(self):
        M="192.0.2.21"
        record=dict(delivery={N:dict(state="dispatching",attempt=1,enrollment_id="private-key"),
                              M:dict(state="dispatching",attempt=2)})
        self.assertEqual(c["replay_delivery_evidence"](c["delivery_replay_evidence"](record))["status"],"pending")
        c["record_delivery_results"](record,[(N,"SENT — ACCEPTED — physical poweroff unverified"),
                    (M,"NOT SENT — capability or SSH unavailable"),(M,"private transport text")])
        evidence=c["delivery_replay_evidence"](record)
        self.assertNotIn("private",json.dumps(evidence))
        result=c["replay_delivery_evidence"](evidence)
        self.assertEqual(result["status"],"matched")
        self.assertEqual(result["results"][N]["state"],"accepted")
        self.assertFalse(result["results"][N]["physical_poweroff_verified"])
        self.assertEqual(result["results"][M]["state"],"uncertain")
        evidence["rows"][M]["recorded_state"]="accepted"
        self.assertEqual(c["replay_delivery_evidence"](evidence)["status"],"mismatch")


if __name__=="__main__":
    unittest.main()
