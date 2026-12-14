"""Audit-only characterization of v1.0.1. Passing means observed behavior reproduced.
No live SSH, SNMP, host, systemd, or firewall commands are allowed.
Run from repository root: python3 tools/audit-cluster-91f5a0b.py
"""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

c = load("src/pveups.py", "audit_core")
w = load("src/pveups-web.py", "audit_web")
w.CORE = c
m = load("updates/pveups-upgrade.py", "audit_upgrade")
A, B, C = "192.0.2.10", "192.0.2.11", "192.0.2.12"
LOW = dict(source=5, seconds=60, battery_status=3, charge=20, runtime=10)
OK = dict(LOW, source=3, seconds=0, battery_status=2, charge=100, runtime=60)

def node(index, ups, **kw):
    return dict(dict(ip=f"192.0.2.{30+index}", name=f"PVE{index}",
                     hostkey="fixture", receiver="live", local=False,
                     ups_ips=[ups], enrollment_id=f"fixture-{index}"), **kw)

def cfg(nodes, coordinated=False, fallback="hold"):
    d = w.default_config()
    d.update(nodes=nodes, ups=[dict(ip=x) for x in (A,B,C)],
             protection=True, authorization="audit-fixture", generation="audit")
    if coordinated:
        d["clusters"] = {"lab":dict(mode="coordinated", outside=True,
                                   deadline=180, reserve=60, fallback=fallback)}
    return d

class Audit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for obj, name, value in [(c,"STATE",Path(tmp.name)),(c,"CFG",Path(tmp.name))]:
            p=patch.object(obj,name,value);p.start();self.addCleanup(p.stop)
        for name in ("ssh","read_ups","guarded_request","live_dispatch"):
            p=patch.object(c,name,side_effect=AssertionError("Physical transport forbidden: "+name))
            p.start();self.addCleanup(p.stop)
        p=patch.object(c.sp,"run",side_effect=AssertionError("Subprocess prohibited"))
        p.start();self.addCleanup(p.stop)

    def test_A01_preflight_failure_latches_outage_even_when_quorum_returns(self):
        d=cfg([node(1,A,cluster="lab"),node(2,B,cluster="lab")],True,"native")
        c.guarded_request.side_effect=None
        c.guarded_request.return_value=(0,"PVEUPS_GUEST_STOP_ACCEPTED_V1")
        c.live_dispatch.side_effect=None
        c.live_dispatch.return_value=[]
        with patch.object(c,"cluster_preflight",return_value=False) as preflight, patch.object(c,"guests_stopped",return_value=True):
            c.automatic_step(d,c.read_state(),[(A,LOW),(B,OK),(C,OK)],1)
            self.assertIn("NOT SENT",str(c.read_state()["sent"]["results"]))
            preflight.return_value=True
            c.automatic_step(d,c.read_state(),[(A,LOW),(B,OK),(C,OK)],2)
            self.assertEqual(preflight.call_count,1)
            c.guarded_request.assert_not_called()
            c.live_dispatch.assert_not_called()
        print("A01 REPRODUCED: rejected preflight consumes incident; native fallback not reached; quorum restoration does not recover while battery stays critical.")

    def test_A02_zero_budget_skips_already_stopped_guests(self):
        d=cfg([node(1,A,cluster="lab"),node(2,B,cluster="lab")],True)
        with patch.object(c,"cluster_preflight",return_value=True),patch.object(c,"guests_stopped",return_value=True) as guests:
            result=c.coordinated_dispatch(d,"lab",d["nodes"],[(A,dict(LOW,runtime=1)),(B,OK)])
            self.assertIn("HOST POWEROFF NOT SENT",str(result))
            guests.assert_not_called()
            c.guarded_request.assert_not_called()
            c.live_dispatch.assert_not_called()
        print("A02 REPRODUCED: one minute runtime with one minute reserve skips even read-only guest verification and holds host poweroff.")

    def test_A03_busy_target_blocks_unrelated_critical_target(self):
        a,b=node(1,A),node(2,B)
        d=cfg([a,b])
        locks=c.acquire_targets([a])
        self.assertIsNotNone(locks)
        try:
            c.automatic_step(d,c.read_state(),[(A,LOW),(B,LOW),(C,OK)],1)
            c.live_dispatch.assert_not_called()
            self.assertIsNone(c.read_state()["sent"])
        finally:
            c.release_targets(locks)
        print("A03 REPRODUCED: contention on one target blocks the batch, including an unrelated critical UPS target.")

    def test_A04_manual_attempt_then_automatic_can_dispatch_same_target(self):
        a=node(1,A,cluster="lab")
        d=cfg([a])
        d["clusters"]={"lab":"independent"}
        c.live_dispatch.side_effect=None
        c.live_dispatch.return_value=[(a["ip"],"DELIVERY UNCONFIRMED")]
        c.operation_dispatch(lambda:c.manual_cluster(d,"lab",native=True),[a])
        self.assertIsNone(c.read_state()["sent"])
        c.automatic_step(d,c.read_state(),[(A,LOW),(B,OK),(C,OK)],1)
        self.assertEqual(c.live_dispatch.call_count,2)
        print("A04 REPRODUCED: manual ambiguous delivery is not in automatic ledger; next critical poll dispatches again.")

    def test_A05_new_independent_node_inherits_unrelated_incident(self):
        a,b=node(1,A),node(2,B)
        d=cfg([a])
        c.live_dispatch.side_effect=None
        c.live_dispatch.return_value=[]
        c.automatic_step(d,c.read_state(),[(A,LOW),(B,LOW),(C,OK)],1)
        self.assertEqual(c.live_dispatch.call_count,1)
        d["nodes"].append(b)
        d["authorization"]="new-explicit-authorization"
        c.automatic_step(d,c.read_state(),[(A,LOW),(B,LOW),(C,OK)],2)
        self.assertEqual(c.live_dispatch.call_count,1)
        self.assertIsNotNone(c.read_state()["node_scopes"][b["ip"]]["sent"])
        print("A05 REPRODUCED: a newly added independently powered node inherits the unrelated previous incident and is suppressed during its own outage.")

    def test_A06_invalid_reading_can_count_as_recovery(self):
        s={"history":{},"sent":{"fixture":True}}
        d=cfg([node(1,A)])
        invalid=dict(OK,charge=999)
        c.incident_step(d,s,[(A,invalid)],1,"cluster")
        c.incident_step(d,s,[(A,invalid)],2,"cluster")
        self.assertIsNone(s["sent"])
        print("A06 REPRODUCED at policy-engine boundary: invalid utility-source readings clear the incident despite evaluate rejecting them. Normal SNMP reader validates first.")

    def test_A07_valid_critical_values_and_safety_controls(self):
        d=cfg([node(1,A)])
        history={}
        ordinary=dict(LOW,battery_status=2,charge=30,runtime=100)
        self.assertEqual([c.evaluate(d,history,A,ordinary,i)[0] for i in range(3)],[False,False,True])
        self.assertTrue(c.evaluate(d,{},A,LOW,4)[0])
        self.assertFalse(c.evaluate(d,{},A,dict(LOW,source=3,seconds=0),5)[0])
        self.assertFalse(c.evaluate(d,{},A,None,6)[0])
        print("A07 CONTROL PASS: thresholds, immediate low battery, utility-power gating and default loss policy behave as specified.")

    def test_A08_history_size_can_break_status_rpc_at_supported_capacity(self):
        ups_ips=[f"192.0.2.{100+i}" for i in range(16)]
        nodes=[node(i,A,ups_ips=[],cluster="independent") for i in range(1,33)]
        d=cfg(nodes)
        d.update(ups=[dict(ip=a) for a in ups_ips],clusters={"independent":"independent"})
        c.live_dispatch.side_effect=None
        c.live_dispatch.return_value=[(n["ip"],"SENT — ACCEPTED — physical poweroff unverified") for n in nodes]
        with patch.object(c,"LOG"):
            for tick in range(20):
                c.automatic_step(d,c.read_state(),[(a,OK) for a in ups_ips],tick*3)
                c.automatic_step(d,c.read_state(),[(a,OK) for a in ups_ips],tick*3+1)
                c.automatic_step(d,c.read_state(),[(a,LOW) for a in ups_ips],tick*3+2)
        s=c.read_state()
        self.assertEqual(len(s["incidents"]),20)
        self.assertEqual(len(s["incidents"][0]["reasons"]),512)
        # Exact serialization of the incident field and JSON broker envelope.
        # Other status fields only increase its size.
        incident=json.dumps({"current":s["sent"],"history":s["incidents"]},indent=2)
        payload=json.dumps({"ok":True,"result":{"incident":incident}}).encode()+b"\n"
        self.assertGreater(len(payload),262144)
        print(f"A08 REPRODUCED: incident-only status reply is {len(payload):,} bytes; rpc accepts 262,144 bytes. Supported 16 UPS/32 node inventory, 20 retained incidents.")

    def test_A09_upgrade_rollback_restores_old_armed_configuration(self):
        d=cfg([node(1,A)])
        config=c.CFG/"config.json"
        config.write_text(json.dumps(d))
        backup=c.CFG/"backup"
        backup.mkdir()
        candidate=dict(d,protection=False)
        candidate.pop("authorization")
        from unittest.mock import Mock
        recover=Mock()
        with patch.object(m,"checked",side_effect=lambda p:p.stat()),patch.object(c,"put",side_effect=lambda p,v,*a:p.write_text(v)):
            with self.assertRaisesRegex(RuntimeError,"activation failed"):
                m.transaction(c,{config:json.dumps(candidate)},backup,
                              lambda:(_ for _ in ()).throw(RuntimeError("activation failed")),recover)
        self.assertTrue(json.loads(config.read_text())["protection"])
        self.assertEqual(json.loads(config.read_text())["authorization"],"audit-fixture")
        recover.assert_called_once()
        print("A09 REPRODUCED: failed upgrade transaction restores previous armed authorization; production recovery callback restarts old monitor if previously running. Requires pre-update disarm as documented.")

if __name__=="__main__":
    unittest.main(verbosity=2)
