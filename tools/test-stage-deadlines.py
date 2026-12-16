"""Absolute stage deadlines with fake monotonic clock and no live commands."""
import importlib.util
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("core","src/pveups.py")
c=importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

def node(ip,stage=1,local=False,cluster=""):
    return dict(ip=ip,stage=stage,local=local,cluster=cluster)

class Tests(unittest.TestCase):
    def test_cumulative_cutoff_never_extends_for_delayed_stage(self):
        self.assertEqual(c.stage_cutoff(100,36,150,36),172)
        self.assertEqual(c.stage_cutoff(100,36,110,36),146)
        self.assertEqual(c.stage_cutoff(100,36,180,36),172)

    def test_late_stage_no_dispatch(self):
        nodes=[node("192.0.2.2"),node("192.0.2.3",stage=2),node("192.0.2.4",local=True)]
        now=[100]
        calls=[]
        def send(cfg,members,readings):
            calls.append(cfg["_stage_deadline"])
            now[0]=190
            return [(n["ip"],"SENT — ACCEPTED") for n in members]
        with patch.object(c.time,"monotonic",side_effect=lambda:now[0]),patch.object(c,"dispatch_stage",side_effect=send):
            results=c.dispatch_scopes(dict(nodes=nodes,clusters={},_batch_started=100),nodes,[])
        self.assertEqual(calls,[136,208])
        self.assertEqual(c.delivery_status(results[1][1]),"expired")

    def test_worker_queue_delay_consumes_initial_window(self):
        nodes=[node("192.0.2.2")]
        with patch.object(c.time,"monotonic",return_value=140),patch.object(c,"dispatch_stage") as send:
            result=c.dispatch_scopes(dict(nodes=nodes,clusters={},_batch_started=100),nodes,[])
        send.assert_not_called()
        self.assertEqual(c.delivery_status(result[0][1]),"expired")

    def test_native_parallel_group_keeps_shorter_window(self):
        nodes=[node("192.0.2.2",cluster="lab"),node("192.0.2.3")]
        cfg=dict(nodes=nodes,clusters={"lab":dict(mode="coordinated",deadline=180)},
                 _stage_started=100,_stage_deadline=316)
        self.assertEqual(c.stage_window(cfg,nodes,c.cluster_mode,c.cluster_settings),216)
        with patch.object(c.time,"monotonic",return_value=110),patch.object(c,"coordinated_dispatch",return_value=[]),patch.object(c,"live_dispatch",return_value=[]) as native:
            c.dispatch_stage(cfg,nodes,[])
        self.assertEqual(native.call_args.args[0]["_poweroff_deadline"],136)

    def test_redundant_budget_uses_last_confirmed_power_path(self):
        a, b = "192.0.2.10", "192.0.2.11"
        n = dict(node("192.0.2.2"), ups_ips=[a,b], ups_policy="all")
        c1 = dict(ups=[dict(ip=a),dict(ip=b)], nodes=[n])
        def r(runtime, source=5):
            return dict(source=source, seconds=0, runtime=runtime, charge=20, battery_status=3)
        self.assertEqual(c.runtime_budget(c1,[n],[(a,r(0)),(b,r(10))],0),600)
        self.assertIsNone(c.runtime_budget(c1,[n],[(a,r(0)),(b,r(10,3))],0))
        self.assertEqual(c.runtime_budget(c1,[n],[(a,None),(b,r(10))],0),600)
        self.assertEqual(c.runtime_budget(c1,[dict(n,ups_policy="any")],[(a,r(0)),(b,r(10))],0),0)
        self.assertEqual(c.runtime_budget(c1,[n,dict(n,ups_policy="any")],[(a,r(0)),(b,r(10))],0),0)

    def test_low_battery_runtime_quantization(self):
        a="192.0.2.10"
        n=node("192.0.2.2")
        def sample(minutes):
            return [(a,dict(source=5,seconds=10,runtime=minutes,charge=5,battery_status=3))]
        base=dict(ups=[dict(ip=a)],nodes=[n],poll=5,_sample_started=100)
        cases=(
            # Fresh zero estimate, no established positive cutoff: retain stage cap.
            (0,105,136,{},136),
            # A positive one-minute estimate anchors to sample start.
            (1,105,200,{},160),
            # Zero quantization must never erase a previously established positive bound.
            (0,105,136,{"_retained_positive_cutoffs":{n["ip"]:110}},110),
            # Stale zero sample is not authority for a fresh emergency window.
            (0,130,166,{},100),
            # An expired stage allocation remains expired.
            (0,105,101,{},101),
        )
        for minutes,now,stage,extra,expected in cases:
            with self.subTest(minutes=minutes,now=now,extra=extra):
                cfg=dict(base,_initial_readings=sample(minutes),**extra)
                with patch.object(c.time,"monotonic",return_value=now),patch.object(c,"latest_runtime_sample",return_value=([],None)):
                    deadline,_=c.native_runtime_deadline(cfg,n,stage)
                self.assertEqual(deadline,expected)
        # A fresh zero observation may not extend the earlier nonzero bound.
        cfg=dict(base,_initial_readings=sample(1))
        with patch.object(c.time,"monotonic",return_value=105),patch.object(c,"latest_runtime_sample",return_value=(sample(0),105)):
            deadline,refresh=c.native_runtime_deadline(cfg,n,200)
            self.assertEqual(deadline,160)
            self.assertEqual(refresh(),160)

    def test_quantized_zero_before_and_after_first_positive_bound(self):
        a="192.0.2.10"
        n=node("192.0.2.2")
        cfg=dict(ups=[dict(ip=a)], nodes=[n], poll=5)
        for sequence, expected in (((0,1,1),165),((0,1,0),165),((1,0,1),160)):
            for status in (2,3,4):
                with self.subTest(sequence=sequence,status=status):
                    state=dict(clock_boot_id="boot",coordinator_epoch="epoch")
                    for tick,minutes in enumerate(sequence):
                        now=100+tick*5
                        readings=[(a,dict(source=5,seconds=tick*5,runtime=minutes,
                                          charge=50,battery_status=status))]
                        with patch.object(c,"runtime_wall",return_value=1000+tick*5):
                            retained=c.retain_battery_cutoffs(cfg,state,readings,now,now,set())
                        if tick==1:
                            c.retain_stage_cutoffs(cfg,state,[n],now,now)
                    self.assertEqual(retained[n["ip"]],expected)
                    self.assertEqual(state["battery_cutoffs"][n["ip"]]["positive_cutoff"],expected)
                    self.assertEqual(state["battery_cutoffs"][n["ip"]]["stage_cutoff"],141)
                    snapshot=dict(cfg,_sample_started=110,_initial_readings=readings,
                                  _retained_battery_cutoffs=retained,
                                  _retained_positive_cutoffs={n["ip"]:expected},
                                  _retained_stage_cutoffs={n["ip"]:141})
                    with patch.object(c.time,"monotonic",return_value=110),patch.object(c,"latest_runtime_sample",return_value=([],None)):
                        deadline,_=c.native_runtime_deadline(snapshot,n,146)
                    self.assertEqual(deadline,141)

    def test_reboot_preserves_remaining_stage_and_battery_budget(self):
        for new_wall, expected in ((1010, 76), (900, 50), (2000, -914)):
            with self.subTest(wall=new_wall):
                state = dict(battery_cutoff_boot="old",
                    battery_cutoff_checkpoint=dict(boot="old", mono=100, wall=1000, reliable=True),
                    battery_cutoffs={"node": dict(stage_cutoff=136, cutoff=700,
                                                  positive_cutoff=700, feed_cutoffs={"a":{"cutoff":700}})})
                c.checkpoint_battery_clock(dict(poll=5), state, "new", 50, new_wall)
                self.assertEqual(state["battery_cutoffs"]["node"]["stage_cutoff"], expected)
                if new_wall == 900:
                    self.assertEqual(state["battery_cutoffs"]["node"]["positive_cutoff"],50)

    def test_coordinated_final_readiness_observes_new_group_cutoff(self):
        nodes = [node("192.0.2.2", cluster="lab"),
                 node("192.0.2.3", cluster="lab")]
        cfg = dict(nodes=nodes, authorization="test",
                   clusters={"lab": dict(mode="coordinated", deadline=180,
                                         reserve=60, fallback="hold", outside=True)})
        cutoff = [500]
        def ready(*args, **kwargs):
            cutoff[0] = 106
            return True
        with patch.object(c, "runtime_monotonic", return_value=100), \
                patch.object(c, "latest_battery_cutoff", side_effect=lambda *a: cutoff[0]), \
                patch.object(c, "parallel", side_effect=lambda items, fn: [fn(n) for n in items]), \
                patch.object(c, "cluster_preflight", return_value=True), \
                patch.object(c, "guarded_request", return_value=(0, "PVEUPS_GUEST_STOP_ACCEPTED_V1")), \
                patch.object(c, "guests_stopped", return_value=True), \
                patch.object(c, "receiver_ready", side_effect=ready) as check, \
                patch.object(c, "guarded_power") as power:
            result = c.coordinated_dispatch(cfg, "lab", nodes)
        check.assert_called_once()
        power.assert_not_called()
        self.assertEqual([c.delivery_status(r) for _, r in result], ["expired", "expired"])

    def test_coordinated_final_cutoff_shared_across_members(self):
        nodes = [node("192.0.2.2", cluster="lab"),
                 node("192.0.2.3", cluster="lab")]
        cfg = dict(nodes=nodes, authorization="test",
                   clusters={"lab": dict(mode="coordinated", deadline=180,
                                         reserve=60, fallback="hold", outside=True)})
        for rebound in (500, None):
            with self.subTest(rebound=rebound):
                late = []
                def cutoff(*args):
                    if late:
                        return late.pop(0)
                    return rebound if ready_called[0] else 500
                ready_called = [False]
                def ready(*args, **kwargs):
                    ready_called[0] = True
                    late.append(106)
                    return True
                with patch.object(c, "runtime_monotonic", return_value=100), \
                        patch.object(c, "latest_battery_cutoff", side_effect=cutoff), \
                        patch.object(c, "parallel", side_effect=lambda items, fn: [fn(n) for n in items]), \
                        patch.object(c, "cluster_preflight", return_value=True), \
                        patch.object(c, "guarded_request", return_value=(0, "PVEUPS_GUEST_STOP_ACCEPTED_V1")), \
                        patch.object(c, "guests_stopped", return_value=True), \
                        patch.object(c, "receiver_ready", side_effect=ready) as check, \
                        patch.object(c, "guarded_power") as power:
                    result = c.coordinated_dispatch(cfg, "lab", nodes)
                check.assert_called_once()
                power.assert_not_called()
                self.assertEqual([c.delivery_status(r) for _, r in result], ["expired", "expired"])

    def test_native_manual_uses_bounded_window(self):
        nodes=[node("192.0.2.2",cluster="lab")]
        with patch.object(c.time,"monotonic",return_value=100),patch.object(c,"live_dispatch",return_value=[]) as native:
            c.manual_cluster(dict(nodes=nodes,clusters={"lab":"independent"}),"lab",native=True)
        self.assertEqual(native.call_args.args[0]["_poweroff_deadline"],136)

if __name__=="__main__":
    unittest.main(verbosity=2)
