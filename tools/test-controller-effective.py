"""Fixture-only tests for read-only effective controller policy inspector."""
import importlib.util
import json
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("effective","tools/verify-controller-effective.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Effective(unittest.TestCase):
    def test_exact_property_inventory(self):
        self.assertEqual(m.properties("User=pveups-web\nNoNewPrivileges=yes\n",("User","NoNewPrivileges")),
                         {"User":"pveups-web","NoNewPrivileges":"yes"})
        for text in ("User=pveups-web\n","User=root\nUser=pveups-web\n","User=pveups-web\nExtra=1\n"):
            with self.assertRaises(m.Refused):
                m.properties(text,("User","NoNewPrivileges"))
        with self.assertRaises(m.Refused):
            m.check_values({"NoNewPrivileges":"no"},{"NoNewPrivileges":"yes"})

    def test_effective_process_credentials(self):
        raw="Uid:\t1000 1000 1000 1000\nGid:\t1001 1001 1001 1001\nGroups:\t1001\nNoNewPrivs:\t1\nSeccomp:\t2\n"
        raw+="".join(k+":\t0000000000000000\n" for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"))
        m.process_status(raw,1000,1001)
        for altered in (raw.replace("NoNewPrivs:\t1","NoNewPrivs:\t0"),raw.replace("Seccomp:\t2","Seccomp:\t0"),
                        raw.replace("CapEff:\t0000000000000000","CapEff:\t0000000000000001"),
                        raw.replace("Groups:\t1001","Groups:\t0 1001")):
            with self.assertRaises(m.Refused):
                m.process_status(altered,1000,1001)

    def test_firewall_normalization_preserves_rule_order(self):
        def raw(handle,policy="drop",extra=False):
            rows=[{"metainfo":{"version":"x"}},{"table":{"name":"pveups_guard","handle":handle}},
                  {"chain":{"name":"input","policy":policy,"handle":handle}},
                  {"set":{"name":"probe_ups","handle":handle}}]
            if extra:
                rows[-1]["set"]["elem"]=[{"elem":{"val":"temporary"}}]
            return json.dumps({"nftables":rows})
        self.assertEqual(m.normalize_nft(raw(1)),m.normalize_nft(raw(8)))
        self.assertNotEqual(m.normalize_nft(raw(1)),m.normalize_nft(raw(1,"accept")))
        with self.assertRaises(m.Refused):
            m.normalize_nft(raw(1,extra=True))

    def test_firewall_mismatch_does_not_write_live_rules(self):
        with patch.object(m,"command",side_effect=[
            '{"nftables":[{"chain":{"policy":"drop"}}]}',
            '{"nftables":[{"chain":{"policy":"accept"}}]}']) as run:
            with self.assertRaises(m.Refused):
                m.compare_firewall("reviewed policy")
        self.assertEqual(run.call_args_list[0].args[0][:3],["/usr/bin/unshare","--net","--"])
        self.assertEqual(run.call_args_list[1].args[0],[m.NFT,"-j","list","table","inet","pveups_guard"])


if __name__=="__main__":
    unittest.main(verbosity=2)
