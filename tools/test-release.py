"""Offline production contracts. No host, SNMP, firewall or system service access."""

from pathlib import Path
import contextlib
import copy
import importlib.util
import io
import json
import os
import tempfile
import threading
import unittest
from unittest.mock import patch, Mock


def module(path):
    spec = importlib.util.spec_from_file_location(path, path + ".py")
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


c = module("src/pveups")
w = module("src/pveups-web")
m = module("updates/pveups-upgrade")
w.CORE = c
settings = dict(interface="ens18", bind="192.0.2.1", clients="192.0.2.0/24", ssh_enabled=True)
ups = dict(
    ip="192.0.2.10",
    version="3",
    name="Eaton",
    auth="MD5",
    privacy="DES",
    user="test-user",
    authpass="test-password",
    privpass="test-private",
)
node = dict(ip="192.0.2.30", name="PVE", hostkey="pin", receiver="live", local=False)
battery = dict(source=5, seconds=60, battery_status=2, charge=20, runtime=60)
utility = dict(battery, source=3, seconds=0)


class Release(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.d = w.default_config()
        self.d.update(ups=[ups.copy()], nodes=[node.copy()], recovery_seconds=0)
        self.stub = lambda obj, name, **kwargs: stack.enter_context(patch.object(obj, name, **kwargs))
        self.stub(c, "STATE", new=self.tmp)
        self.stub(c, "CFG", new=self.tmp)
        self.stub(c, "keyline", return_value="pin")
        self.stub(c, "firewall_apply_config")
        self.stub(w, "settings", return_value=settings)
        self.stub(w, "draft", side_effect=lambda: copy.deepcopy(self.d))
        self.stub(w, "write_config", side_effect=lambda new: self.d.update(copy.deepcopy(new)))
        self.stub(w, "cmd")
        self.stub(w, "active", return_value=True)
        self.stub(w, "auth_record", return_value={})
        self.stub(w, "check_password", return_value=True)
        self.stub(w, "monitor_command")
        self.stub(w, "testing_save", side_effect=lambda x: x)
        self.stub(c, "ssh", side_effect=AssertionError("No SSH"))
        self.stub(c.sp, "run", side_effect=AssertionError("No subprocess"))

    def test_legacy_evidence_generation_reuses_only_negative_scans(self):
        # Linux inotify is an optimization; a lost watch must force a scan.
        gen = c.LegacyEvidenceGeneration()
        self.addCleanup(gen.close)
        self.stub(c, "_LEGACY_EVIDENCE_GENERATION", new=gen)
        if not gen.ensure(self.tmp):
            self.skipTest("inotify unavailable; uncached fallback remains supported")
        addresses = {node["ip"], "192.0.2.31"}
        original = c.scan_legacy_manual_candidates
        with patch.object(c, "scan_legacy_manual_candidates", wraps=original) as scan:
            for i in range(3):
                self.assertEqual(c.legacy_manual_candidates(addresses),
                                 {a: [] for a in addresses})
            self.assertEqual(scan.call_count, 1)
            # Unrelated telemetry writes must not invalidate negative evidence.
            c.save_state({"at": 123}, "telemetry.json")
            c.legacy_manual_candidates(addresses)
            self.assertEqual(scan.call_count, 1)
            identity = "1" * 32
            c.save_state({"id": identity, "nodes": {node["ip"]: {"state": "accepted"}}},
                         "manual-operation-" + identity + ".json")
            found = c.legacy_manual_candidates(addresses)
            self.assertEqual(found[node["ip"]][0][0], identity)
            self.assertEqual(scan.call_count, 2)
            self.assertEqual(c.legacy_manual_candidates(addresses)[node["ip"]][0][0], identity)
            self.assertEqual(scan.call_count, 3)  # positive results not cached
            gen.close()
            c.legacy_manual_candidates(addresses)
            self.assertEqual(scan.call_count, 4)

    def test_initial_password_broker_gate(self):
        w.auth_record.return_value = {"must_change_password": True}
        for action in ("status", "telemetry", "manual_shutdown", "save_ups", "save_node", "backup", "enable_protection"):
            with self.assertRaisesRegex(ValueError, "Change the initial password"):
                w.perform(action, {})
        w.monitor_command.assert_not_called()
        self.stub(w, "set_password")
        w.perform("password", {"current":"password","new":"new secure password","repeat":"new secure password"})
        w.set_password.assert_called_once_with("new secure password")

    def test_browser_update_requires_password_revision_fresh_utility_and_fixed_service(self):
        import time
        candidate = dict(state="ready", commit="a"*40, sequence=4, version="1.0.5", candidate="a"*40+":4")
        self.stub(w, "browser_update_info", return_value=candidate)
        self.d["generation"] = "current"
        w.monitor_command.return_value = json.dumps(dict(generation="current", at=time.time(), readings={ups["ip"]: utility}))
        fields = dict(revision=self.d["revision"], confirm="yes", current="password", candidate=candidate["candidate"])
        for changed in (dict(revision="stale"), dict(confirm="no"), dict(candidate="other")):
            with self.assertRaises(ValueError):
                w.perform("browser_update", dict(fields, **changed))
        w.check_password.return_value = False
        with self.assertRaises(ValueError):
            w.perform("browser_update", fields)
        w.check_password.return_value = True
        self.d["protection"] = True
        with self.assertRaises(ValueError):
            w.perform("browser_update", fields)
        self.d["protection"] = False
        w.monitor_command.return_value = json.dumps(dict(generation="current", at=time.time(), readings={ups["ip"]: battery}))
        with self.assertRaises(ValueError):
            w.perform("browser_update", fields)
        w.monitor_command.return_value = json.dumps(dict(generation="current", at=time.time(), readings={ups["ip"]: utility}))
        result = w.perform("browser_update", fields)
        self.assertIn("Verified update requested", result)
        self.assertEqual(w.cmd.call_args_list[-1].args[0], ["systemctl", "start", "--no-block", "pveups-browser-update.service"])
        self.assertEqual(w.cmd.call_args_list[-2].args[0][3], "authorize")
        self.assertNotEqual(self.d["revision"], fields["revision"])

    def test_prompts(self):
        w.cmd.return_value = json.dumps(
            [
                dict(
                    ifname="ens18",
                    addr_info=[dict(local=settings["bind"], prefixlen=24, scope="global")],
                )
            ]
        )
        for text, expected in [
            ("", "192.0.2.0/24"),
            ("192.0.2.7", "192.0.2.7/32"),
            ("\x1b[200~192.0.2.7/24\x1b[201~", "192.0.2.0/24"),
            ("192.0.2.0/24,198.51.100.5", "192.0.2.0/24,198.51.100.5/32"),
        ]:
            with patch(
                "builtins.input", side_effect=["x", "\x1b[200~1\x1b[201~", "0.0.0.0/0", "bad", text]
            ), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(w.select_management(), dict(settings, clients=expected))
        with self.assertRaises(ValueError):
            w.normalize_clients("0.0.0.0/1,128.0.0.0/1")

    def test_web_network_dialog(self):
        def dialog(client, answers):
            session = w.ssh_session(client)
            with patch("builtins.input", side_effect=answers) as ask, contextlib.redirect_stdout(io.StringIO()) as out:
                result = w.web_networks(session[0] if session else None)
            return result, " ".join(call.args[0] for call in ask.call_args_list), out.getvalue()

        for invalid in ("", "bad", "bad 123 192.0.2.1 22", "192.0.2.2 0 192.0.2.1 22"):
            self.assertIsNone(w.ssh_session(invalid))
            result, prompts, output = dialog(invalid, ["192.0.2.4", ""])
            self.assertEqual(result, "192.0.2.4/32")
            self.assertNotIn("WARNING", output)
            self.assertNotIn("[192.", prompts)
        for peer in ("192.0.2.7", "192.0.2.99"):
            conn = peer + " 12345 192.0.2.1 22"
            result, prompts, output = dialog(conn, ["198.51.100.0/24", "?", "Y", "", "n"])
            self.assertEqual(result, peer + "/32,198.51.100.0/24")
            self.assertIn("[" + peer + "]", prompts)
            self.assertNotIn("WARNING", output)
        result, prompts, output = dialog(conn, ["192.0.2.0/24", "y", "192.0.2.7", "203.0.113.1", "N"])
        self.assertIn("Already covered", output)
        self.assertNotIn("[192.", prompts)
        self.assertNotIn("WARNING", output)
        result, prompts, output = dialog(conn, ["bad", "2001:db8::1", "192.0.2.1/33", "0.0.0.0/0",
                                                "198.51.100.1", "y", "198.51.100.1/32", "203.0.113.5", "", "?", "Y"])
        self.assertEqual(result, "198.51.100.1/32,203.0.113.5/32")
        self.assertIn("WARNING", output)
        self.assertIn("SSH client IP: " + peer, output)
        for answer in ("", "n"):
            result, prompts, output = dialog(conn, ["198.51.100.1", "", answer, "", ""])
            self.assertEqual(result, peer + "/32,198.51.100.1/32")
            self.assertEqual(output.count("WARNING"), 1)

    def test_install_ssh_boundary(self):
        launcher = Path("pveups-install.sh").read_text()
        self.assertIn('sudo -- /usr/bin/python3 -I "$src/src/pveups.py" install "${SSH_CONNECTION:-}"', launcher)
        w.cmd.return_value = json.dumps([dict(ifname="ens18", addr_info=[
            dict(local=settings["bind"], prefixlen=24, scope="global")])])
        conn = "192.0.2.5 1234 192.0.2.1 22"
        with patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(io.StringIO()):
            with patch("builtins.input", side_effect=["", "", "198.51.100.0/24", "", "y"]):
                selected = w.select_management(conn, interactive=True)
            with patch("builtins.input", side_effect=["", ""]):
                self.assertEqual(w.select_management(conn, interactive=False), settings)
            with patch("builtins.input", side_effect=["", "198.51.100.1"]), self.assertRaises(ValueError):
                w.select_management(conn, interactive=True)
        rules = c.firewall_text(dict(ups=[], nodes=[]), selected)
        self.assertIn("ip saddr 192.0.2.0/24 ip daddr 192.0.2.1 tcp dport 22 ", rules)
        self.assertIn("ip saddr 198.51.100.0/24 ip daddr 192.0.2.1 tcp dport 8443 ", rules)

    def test_ssh_toggle(self):
        state = settings.copy()
        w.settings.return_value = state
        self.stub(w, "grp")
        self.stub(c, "put", side_effect=lambda path, text, *a: state.update(json.loads(text)))
        for value in ("no", "yes"):
            w.perform("save_ssh", {"enabled": value})
            self.assertEqual(
                "tcp dport 22" in c.firewall_text(dict(ups=[], nodes=[]), state), value == "yes"
            )
        w.cmd.assert_not_called()

    def test_enrollment_sudo_listing_escaped_equals(self):
        header = ("Matching Defaults entries for pveups on test03:\n"
                  "    env_reset, use_pty\n\n"
                  "User pveups may run the following commands on test03:\n    ")
        expected = c.SUDO_COMMANDS.copy()
        escaped = expected.copy()
        escaped[1] = escaped[1].replace("=", r"\=")
        # The Release fixture mocks keyline; the script generator inspects real functions.
        fresh = module("src/pveups")
        payload = fresh.enrollment_text("192.0.2.6", "192.0.2.2", "ssh-ed25519 TESTKEY")
        embedded = payload.split("<<'PVEUPS_HOST_PY'\n", 1)[1].split("\nPVEUPS_HOST_PY", 1)[0]
        namespace = {"__name__": "enrollment_test"}
        exec(compile(embedded, "enroll.py", "exec"), namespace)
        for matches in (c.sudo_listing_matches, namespace["sudo_listing_matches"]):
            for commands in (expected, escaped):
                self.assertTrue(matches(header + "(root) NOPASSWD: " + ", ".join(commands)))
                self.assertTrue(matches(header + "\n    ".join("(root) NOPASSWD: " + x for x in commands)))
                for altered in (
                    commands + ["/bin/sh"],
                    commands + ["ALL"],
                    commands[:-1],
                    ["/usr/bin/systemctl poweroff --force"] + commands[1:],
                    ["/usr/bin/systemctl reboot"] + commands[1:],
                    [commands[0], commands[1].replace("--force-stop 0", "--force-stop 1")] + commands[2:],
                ):
                    self.assertFalse(matches(header + "(root) NOPASSWD: " + ", ".join(altered)))
                self.assertFalse(matches(header + "(ALL) NOPASSWD: " + ", ".join(commands)))
                self.assertFalse(matches(header + "(root) PASSWD: " + ", ".join(commands)))
                self.assertFalse(matches(header + "(root) NOPASSWD: " + ", ".join(commands[:-1]) +
                                         "\n    (root) PASSWD: " + commands[-1]))
            self.assertFalse(matches("unexpected output"))

    def test_legacy_snmp_option_labels_keep_protocol_values(self):
        html = w.ups_form("TOKEN", ups)
        self.assertIn('<option value="MD5" selected>MD5 (Legacy)</option>', html)
        self.assertIn('<option value="DES" selected>DES (Legacy)</option>', html)
        saved = w.ups_from_form(self.d, ups)
        self.assertEqual((saved["auth"], saved["privacy"]), ("MD5", "DES"))

    def test_profiles(self):
        for level in ("authPriv", "authNoPriv", "noAuthNoPriv"):
            u = w.ups_from_form(self.d, dict(ups, level=level, port="1161"))
            lines = c.profile(u)
            self.assertEqual("defAuthPassphrase" in lines, level != "noAuthNoPriv")
            self.assertEqual("defPrivPassphrase" in lines, level == "authPriv")

            def fake(argv, **kw):
                self.assertEqual(argv[0], "/usr/bin/snmpget")
                self.assertIn("udp:192.0.2.10:1161", argv)
                self.assertIn(level, argv)
                for k in ("user", "authpass", "privpass"):
                    self.assertNotIn(ups[k], str(argv) + str(w.sanitized(self.d)))
                return Mock(returncode=0, stdout="42")

            c.sp.run.side_effect = fake
            self.assertEqual(c.snmp(u, [".1"]), [42])
        self.assertIn("defCommunity", c.profile(dict(version="2c", community="read-only")))
        for change in [dict(port=0), dict(level="bogus"), dict(privpass="short"), dict(auth="bad")]:
            with self.assertRaises(RuntimeError):
                c.profile(dict(ups, **change))

    def test_explicit_vendor_driver_units_and_no_fallback(self):
        for driver in ("apc-powernet","cyberpower"):
            selected=dict(ups,driver=driver)
            with patch.object(c,"snmp",return_value=[2,12000,360000,80,3]) as probe:
                result=c.read_ups(selected)
                self.assertEqual(result,dict(battery_status=2,seconds=120,runtime=60,charge=80,source=5))
                probe.assert_called_once_with(selected,c.vendor_oids(driver),raw_ticks=True)
            for raw in ([4,0,360000,80,2],[2,0,4294967295,80,2],
                        [2,1,360000,80,2],[2,0,360000,0,2],[2,0,360000,80,9]):
                with self.assertRaises(RuntimeError):
                    c.vendor_reading(driver,raw,c.validate_reading)
            with patch.object(c,"snmp",side_effect=RuntimeError("unavailable")) as probe:
                with self.assertRaises(RuntimeError):
                    c.read_ups(selected)
                self.assertEqual(probe.call_count,1)
        with patch.object(c,"snmp",return_value=[1195]):
            self.assertEqual(c.local_read_metrics(dict(ups,driver="cyberpower"))["input_voltage"],119)
        reader=Mock(side_effect=[utility,RuntimeError("unsupported"),battery])
        report=c.discover_ups_drivers(ups,reader)
        self.assertEqual(report["selected"],"rfc1628")
        self.assertFalse(report["configuration_changed"])
        self.assertEqual(report["profiles"]["apc-powernet"]["status"],"unavailable")
        self.assertEqual([call.args[0]["driver"] for call in reader.call_args_list],list(c.UPS_DRIVERS))
        saved=w.ups_from_form(self.d,dict(ups,driver="apc-powernet"))
        self.assertEqual(saved["driver"],"apc-powernet")
        self.d["ups"]=[saved]
        self.assertEqual(w.ups_from_form(self.d,ups)["driver"],"apc-powernet")
        with self.assertRaises(RuntimeError):
            c.profile(dict(ups,driver="invented"))

    def test_firewall(self):
        rules = c.firewall_text(dict(ups=[dict(ups, port=1161)], nodes=[node]), settings)
        self.assertEqual(rules.count("policy drop"), 3)
        self.assertIn('meta skuid "pveups-monitor" ip daddr 192.0.2.10 udp dport 1161', rules)
        self.assertIn("ip daddr . udp dport @probe_ups", rules)
        self.assertNotIn("udp dport 161 ", rules)
        with self.assertRaises(RuntimeError):
            c.firewall_text(self.d, dict(settings, interface='x" drop'))

    def test_first_save_edit_remove(self):
        self.d.update(ups=[], nodes=[])
        for address in ("192.0.2.10", "192.0.2.11", "192.0.2.11"):
            w.perform("save_ups", dict(ups, ip=address))
            w.cmd.assert_called_with(["systemctl", "enable", "--now", "pveups.service"])
        w.perform("remove_ups", dict(ip="192.0.2.11", confirm="yes"))
        w.cmd.assert_called_with(["systemctl", "enable", "--now", "pveups.service"])
        self.assertFalse(self.d["protection"])
        w.perform("remove_ups", dict(ip=ups["ip"], confirm="yes"))
        w.cmd.assert_called_with(["systemctl", "disable", "--now", "pveups.service"])
        self.assertTrue(self.d["monitor_enabled"])

    def test_preference(self):
        w.perform("stop", {})
        w.perform("save_ups", ups)
        w.perform("save_node", node)
        self.assertFalse(self.d["monitor_enabled"])
        w.cmd.assert_called_with(["systemctl", "disable", "--now", "pveups.service"])
        w.perform("start_ups", {})
        self.assertTrue(self.d["monitor_enabled"])

    def test_pin_preserves_monitor(self):
        (self.tmp / "keys").mkdir()
        c.keypath(node["ip"]).touch()
        w.monitor_command.return_value = "live"
        self.assertIn("Shutdown capability verified", w.perform("pin", node))
        self.assertNotIn("stop", str(w.cmd.call_args_list))

    def test_safe_verification(self):
        for cap, expected in [
            ((0, c.CAPABILITY), "live"),
            ((126, "PVEUPS_REJECTED"), "legacy"),
            ((255, ""), "unverified"),
        ]:
            c.ssh.side_effect = [
                (0, "PVEUPS_CHECK_SAFE"),
                cap,
                (126, "PVEUPS_REJECTED"),
                (126, "PVEUPS_REJECTED"),
            ]
            self.assertEqual(c.verify_node(node), expected)
        for call in c.ssh.call_args_list:
            self.assertIn(call.args[1], ("check", "capabilities-v1", "pveups-denial-check", ""))

    def test_manual(self):
        self.d.update(ups=[])
        f = dict(ip=node["ip"], revision=self.d["revision"], review="yes", confirm="yes")
        for change in [dict(revision="stale"), dict(confirm=""), dict(review="")]:
            with self.assertRaises(ValueError):
                w.perform("manual_shutdown", dict(f, **change))
        w.check_password.return_value = False
        w.monitor_command.assert_not_called()
        w.monitor_command.side_effect = TimeoutError()
        self.assertIn("UNCONFIRMED", str(w.perform("manual_shutdown", f)))
        with self.assertRaises(ValueError):
            w.perform("manual_shutdown", f)
        w.monitor_command.assert_called_once_with("manual-internal", node["ip"], timeout=45)
        w.check_password.assert_not_called()

    def test_manual_override_single_use_and_only_definite_failure(self):
        self.d["nodes"][0]["enrollment_id"] = "fixture"
        fields = dict(ip=node["ip"], revision=self.d["revision"], review="yes", confirm="yes")
        w.monitor_command.return_value = "NOT SENT — capability or SSH unavailable"
        w.perform("manual_shutdown", fields)
        self.assertEqual(w.override_offer(self.d)["ip"], node["ip"])
        followup = dict(fields, revision=self.d["revision"], override="yes")
        w.monitor_command.return_value = "SENT — ACCEPTED — physical poweroff unverified"
        w.perform("manual_shutdown", followup)
        w.monitor_command.assert_called_with("manual-override-internal", node["ip"], timeout=45)
        self.assertIsNone(w.override_offer(self.d))
        with self.assertRaises(ValueError):
            w.perform("manual_shutdown", followup)
        with self.assertRaises(ValueError):
            w.perform("manual_shutdown", dict(followup, revision=self.d["revision"]))

    def test_manual_override_never_offered_after_ambiguous_delivery(self):
        self.d["nodes"][0]["enrollment_id"] = "fixture"
        w.monitor_command.return_value = "SEND ATTEMPTED — DELIVERY UNCONFIRMED"
        w.perform("manual_shutdown", dict(ip=node["ip"], revision=self.d["revision"], review="yes", confirm="yes"))
        self.assertIsNone(w.override_offer(self.d))

    def test_operation_journal_durable_before_power_and_no_credential_leak(self):
        import copy
        writes = []
        journal = c.OperationJournal([node], "manual_node", lambda r: writes.append(copy.deepcopy(r)), clock=lambda: 100)
        self.stub(c, "receiver_ready", return_value=True)
        def power(n, auth):
            self.assertEqual(writes[-1]["nodes"][n["ip"]]["state"], "dispatching")
            return 0, "PVEUPS_ACCEPTED_V1"
        self.stub(c, "guarded_power", side_effect=power)
        result = c.journal_delivery(node, None, journal)
        journal.finish([(node["ip"], result)], c.delivery_status)
        self.assertEqual(writes[-1]["nodes"][node["ip"]]["state"], "accepted")
        self.assertNotIn("enrollment_id", str(c.operation_summary(writes[-1])))

    def test_automatic_operation_journal_immediate_result(self):
        n = dict(node, enrollment_id="enrolled")
        self.d.update(protection=True, authorization="test", nodes=[n])
        self.stub(c, "receiver_ready", return_value=True)
        def power(target, authorization, **kw):
            incident = c.read_state()["sent"]
            path = self.tmp / c.automatic_journal_name(incident["incident_id"])
            self.assertEqual(json.loads(path.read_text())["nodes"][n["ip"]]["state"], "dispatching")
            return 0, "PVEUPS_ACCEPTED_V1"
        self.stub(c, "guarded_power", side_effect=power)
        epoch = 1000000.0
        with patch.object(c.time, "monotonic", return_value=epoch):
            c.automatic_step(self.d, c.read_state(), [(ups["ip"], dict(battery, battery_status=3))], 1, clock=epoch)
        incident = c.read_state()["sent"]
        report = json.loads((self.tmp / c.automatic_journal_name(incident["incident_id"])).read_text())
        self.assertEqual(report["nodes"][n["ip"]]["state"], "accepted")
        self.assertEqual(report["status"], "finished")
        detail = c.recent_incident_detail(c.read_state(), incident["incident_id"])
        self.assertEqual(detail["observation"]["readings"][ups["ip"]]["battery_status"], 3)
        observed = c.incident_observation(dict(self.d, ups=[dict(ups, thresholds={"charge": 35})]),
                                          [(ups["ip"], battery)], [n], epoch, None, {}, {})
        self.assertEqual(observed["ups_thresholds"][ups["ip"]], {"charge": 35})
        self.assertEqual(detail["delivery"][n["ip"]]["state"], "accepted")
        self.assertNotIn("enrollment_id", json.dumps(detail))
        self.assertNotIn("authorization", json.dumps(detail))
        self.assertIn("Read-only evidence", w.incident_detail_page(detail))
        self.assertEqual(c.operation_summary(dict(report, status="running"), False)["status"], "interrupted_or_unknown")
        with self.assertRaises(RuntimeError):
            c.automatic_journal_name("../unsafe")

    def test_runtime_sample_requires_fresh_monotonic_interval(self):
        self.d["generation"] = "fixture"
        self.stub(c, "coordinator_boot", return_value="boot")
        for epoch in (1000.0, 1000000.0):
            for started, completed, valid in (
                (epoch-5, epoch-1, True),
                (epoch-600, epoch-1, False),
                (epoch+1, epoch+2, False),
                (epoch-5, epoch-6, False),
                (epoch-5, epoch+1, False),
            ):
                with self.subTest(epoch=epoch, started=started, completed=completed):
                    (self.tmp / "telemetry.json").write_text(json.dumps(dict(
                        generation="fixture", at=100.0, boot_id="boot",
                        sample_started=started, sample_completed=completed,
                        readings={ups["ip"]: battery})))
                    with patch.object(c.time, "monotonic", return_value=epoch), patch.object(c.time, "time", return_value=100.0):
                        self.assertEqual(c.latest_runtime_sample(self.d)[1], started if valid else None)

    def test_all_policy_first_feed_expires_before_second_feed_fails(self):
        n = dict(node, enrollment_id="enrolled", ups_policy="all",
                 ups_ips=[ups["ip"], "192.0.2.11"])
        self.d.update(protection=True, authorization="test", poll=5,
                      nodes=[n], ups=[ups, dict(ups, ip="192.0.2.11")])
        self.stub(c, "receiver_ready", return_value=True)
        self.stub(c, "guarded_power", return_value=(0, "PVEUPS_ACCEPTED_V1"))
        self.stub(c, "latest_runtime_sample", return_value=([], None))
        state = c.read_state()
        state["clock_boot_id"] = c.coordinator_boot()
        for clock in range(100, 171, 5):
            readings = [(ups["ip"], dict(battery, battery_status=3, runtime=1)),
                        ("192.0.2.11", utility if clock < 170 else
                         dict(battery, battery_status=3, runtime=10))]
            with patch.object(c.time, "monotonic", return_value=clock):
                c.automatic_step(self.d, state, readings, clock, clock=clock, sample_started=clock)
            if clock < 170:
                c.guarded_power.assert_not_called()
        c.guarded_power.assert_called_once()
        self.assertEqual(c.guarded_power.call_args.kwargs["deadline"], 206)

    def test_zero_runtime_depleted_native_emergency_policy(self):
        n = dict(node, enrollment_id="enrolled")
        self.d.update(protection=True, authorization="test", nodes=[n])
        self.stub(c, "receiver_ready", return_value=True)
        self.stub(c, "guarded_power", return_value=(0, "PVEUPS_ACCEPTED_V1"))
        self.stub(c, "latest_runtime_sample", return_value=([], None))
        state = c.read_state()
        state["clock_boot_id"] = c.coordinator_boot()
        readings = [(ups["ip"], dict(battery, battery_status=4, runtime=0))]
        for clock in (100, 105):
            with patch.object(c.time, "monotonic", return_value=clock):
                c.automatic_step(self.d, state, readings, clock, clock=clock, sample_started=clock)
        c.guarded_power.assert_called_once()
        self.assertEqual(c.guarded_power.call_args.kwargs["deadline"], 136)

    def test_native_deadline_tightens_during_readiness(self):
        now = [150]
        initial = [(ups["ip"], dict(battery, runtime=10))]
        # Later-stage dispatch while a newer, bounded collection completes.
        samples = [initial, 100]
        def ready(*args, **kwargs):
            now[0] = 155
            samples[:] = [[(ups["ip"], dict(battery, runtime=1))], 110]
            return True
        self.stub(c, "receiver_ready", side_effect=ready)
        self.stub(c, "guarded_power", return_value=(0, "PVEUPS_ACCEPTED_V1"))
        self.stub(c, "latest_runtime_sample", side_effect=lambda cfg: tuple(samples))
        cfg = dict(self.d, authorization="test", _native_battery_limit=True,
                   poll=15, _poweroff_deadline=186, _sample_started=100, _initial_readings=initial)
        with patch.object(c.time, "monotonic", side_effect=lambda: now[0]):
            c.live_dispatch(cfg)
        self.assertEqual(c.guarded_power.call_args.kwargs["deadline"], 170)

    def test_manual_numbered_cluster_authorization(self):
        self.d["clusters"] = {"7": dict(mode="independent")}
        self.d["nodes"][0]["cluster"] = "7"
        fields = dict(ip="cluster:7", revision=self.d["revision"], review="yes",
                      confirm="yes")
        w.check_password.return_value = False
        for changes in (dict(review=""), dict(confirm="")):
            with self.assertRaisesRegex(ValueError, "both shutdown confirmations"):
                w.perform("manual_shutdown", dict(fields, **changes))
        w.monitor_command.assert_not_called()
        w.monitor_command.return_value = '[["192.0.2.30", "ACCEPTED"]]'
        w.perform("manual_shutdown", fields)
        w.monitor_command.assert_called_once_with("manual-cluster-internal", "7", timeout=330)
        w.check_password.assert_not_called()
        with self.assertRaises(ValueError):
            w.perform("manual_shutdown", fields)

    def test_free_text_cluster_creation(self):
        fields = dict(create="yes", name="7", mode="independent")
        for name in ("7", "07", "0", "10000", "Home Lab", "Cluster-A"):
            w.perform("save_cluster", dict(fields, name=name))
            self.assertIn(name, self.d["clusters"])
        for name in ("7", "", "../bad", "a"*41):
            with self.assertRaises(ValueError):
                w.perform("save_cluster", dict(fields, name=name))
        w.perform("save_node", dict(node, cluster="New Lab"))
        self.assertEqual(self.d["nodes"][0]["cluster"], "New Lab")
        self.assertEqual(self.d["clusters"]["New Lab"]["mode"], "independent")
        w.perform("save_node", dict(node, cluster=""))
        self.assertEqual(self.d["nodes"][0]["cluster"], "")

    def test_bulk_assignments(self):
        other = dict(node, ip="192.0.2.31", name="PVE2")
        self.d["nodes"].append(other)
        self.d["ups"].append(dict(ups, ip="192.0.2.11"))
        w.disarm(self.d)
        before = copy.deepcopy(self.d)
        rows = [[node["ip"], "Home Lab", "selected", [ups["ip"]]], [other["ip"], "Home Lab", "all", []]]
        for invalid in (rows[:1], rows[:1]*2, [rows[0], [other["ip"], "Home Lab", "selected", []]], [rows[0], [other["ip"], "Home Lab", "selected", ["192.0.2.99"]]]):
            with self.assertRaises(ValueError):
                w.perform("save_assignments", dict(revision=before["revision"], assignments=json.dumps(invalid)))
            self.assertEqual(self.d, before)
        with self.assertRaises(ValueError):
            w.perform("save_assignments", dict(revision="stale", assignments=json.dumps(rows)))
        w.perform("save_assignments", dict(revision=before["revision"], assignments=json.dumps(rows)))
        self.assertEqual([n["cluster"] for n in self.d["nodes"]], ["Home Lab", "Home Lab"])
        self.assertEqual(self.d["nodes"][0]["ups_ips"], [ups["ip"]])
        self.assertEqual(self.d["nodes"][1]["ups_ips"], [])
        self.assertEqual(self.d["nodes"][0]["hostkey"], "pin")
        self.assertEqual(self.d["nodes"][0]["receiver"], "live")
        self.assertFalse(self.d["protection"])
        self.assertTrue(self.d["monitor_enabled"])
        w.write_config.assert_called_once()

    def test_node_ups_assignment_and_protection_reset(self):
        self.d["ups"].append(dict(ups, ip="192.0.2.11"))
        w.disarm(self.d)
        before = copy.deepcopy(self.d)
        for changes in (dict(ups_assignment="selected"), dict(ups_assignment="invalid"),
                        {"ups_assignment": "selected", "assigned_ups_192.0.2.99": "yes"}):
            with self.assertRaises(ValueError):
                w.perform("save_node", dict(node, **changes))
            self.assertEqual(self.d, before)
        w.perform("save_node", dict(node, ups_assignment="selected",
                                   **{"assigned_ups_192.0.2.10": "yes",
                                      "assigned_ups_192.0.2.11": "yes"}))
        self.assertEqual(self.d["nodes"][0]["ups_ips"], ["192.0.2.10", "192.0.2.11"])
        self.assertFalse(self.d["protection"])
        self.assertNotIn("authorization", w.write_config.call_args.args[0])
        self.assertNotEqual(self.d["revision"], before["revision"])
        self.assertTrue(self.d["monitor_enabled"])
        with self.assertRaisesRegex(ValueError, "Reassign this UPS"):
            w.perform("remove_ups", dict(ip="192.0.2.11", confirm="yes"))
        self.assertEqual(len(self.d["ups"]), 2)
        w.perform("save_node", dict(node, ups_assignment="all"))
        self.assertEqual(self.d["nodes"][0]["ups_ips"], [])

    def test_storage_health_and_arming_fail_closed(self):
        def disk(free, inodes, files=10000):
            return Mock(f_bavail=free, f_frsize=1, f_files=files, f_favail=inodes)
        minimum=4*1024*1024+256*1024
        for fake, status, allowed in (
                (disk(minimum-1,1000),"critical",False),
                (disk(minimum,71),"critical",False),
                (disk(minimum,72),"low",True),
                (disk(c.HISTORY_MIN_FREE_BYTES,512),"ready",True),
                (disk(c.HISTORY_MIN_FREE_BYTES,0,0),"ready",True)):
            with patch.object(c.os,"statvfs",return_value=fake):
                self.assertEqual(c.incident_storage_health([node])["status"],status)
                self.assertEqual(c.incident_capacity_available([node]),allowed)
        with patch.object(c.os,"statvfs",side_effect=OSError("unavailable")):
            self.assertEqual(c.incident_storage_health([node])["status"],"unknown")
            self.assertFalse(c.incident_capacity_available([node]))
            with self.assertRaisesRegex(ValueError,"Incident storage"):
                w.perform("enable_protection",dict(revision=self.d["revision"],confirm="yes"))
        self.assertFalse(self.d["protection"])
        w.monitor_command.assert_not_called()
        c.ssh.assert_not_called()

    def test_disk_usage_warning_thresholds_do_not_change_admission(self):
        # Root-only reserved blocks are excluded from monitor-usable capacity.
        for percent, level in ((0,"normal"),(74,"normal"),(75,"warning"),
                               (84,"warning"),(85,"high"),(94,"high"),
                               (95,"critical"),(100,"critical")):
            disk=Mock(f_blocks=1100, f_bfree=1100-percent*10,
                      f_bavail=1000-percent*10, f_frsize=1024*1024,
                      f_files=10000, f_favail=1000)
            with patch.object(c.os,"statvfs",return_value=disk):
                result=c.incident_disk_usage()
                self.assertEqual(result["status"],level)
                self.assertEqual(result["used_percent"],percent)
                self.assertEqual(result["usable_bytes"],1000*1024*1024)
                self.assertEqual(c.incident_capacity_available([node]),percent<100)
        for bad in (Mock(f_blocks=1,f_bfree=2,f_bavail=0,f_frsize=1),
                    Mock(f_blocks=0,f_bfree=0,f_bavail=0,f_frsize=1)):
            with patch.object(c.os,"statvfs",return_value=bad):
                self.assertEqual(c.incident_disk_usage()["status"],"unknown")
        with patch.object(c.os,"statvfs",side_effect=OSError("unavailable")):
            self.assertIsNone(c.incident_disk_usage()["used_percent"])

    def test_emergency_reserve_allocation_release_and_no_evidence_deletion(self):
        evidence = self.tmp / "incident-evidence-fixture.json"
        evidence.write_text("preserve")
        reserve = self.tmp / c.INCIDENT_RESERVE_NAME
        size = 1024 * 1024
        def disk(free):
            return Mock(f_bavail=free, f_frsize=1, f_files=10000, f_favail=1000)
        with patch.object(c, "INCIDENT_RESERVE_BYTES", size):
            with patch.object(c.os, "statvfs", return_value=disk(c.HISTORY_MIN_FREE_BYTES)):
                self.assertFalse(c.provision_incident_reserve([node]))
                self.assertFalse(reserve.exists())
            with patch.object(c.os, "statvfs", return_value=disk(c.HISTORY_MIN_FREE_BYTES + size)):
                self.assertTrue(c.provision_incident_reserve([node]))
                self.assertEqual(c.incident_reserve_status()["status"], "ready")
                self.assertFalse(c.release_incident_reserve([node]))
            with patch.object(c.os, "statvfs", side_effect=OSError("unavailable")):
                self.assertFalse(c.release_incident_reserve([node]))
                self.assertTrue(reserve.exists())
            with patch.object(c.os, "statvfs", return_value=disk(0)):
                self.assertTrue(c.release_incident_reserve([node]))
                self.assertFalse(reserve.exists())
                # Releasing capacity does not itself authorize a request.
                self.assertFalse(c.incident_capacity_available([node]))
                self.assertFalse(c.release_incident_reserve([node]))
            self.assertEqual(evidence.read_text(), "preserve")
            reserve.symlink_to(evidence)
            with patch.object(c.os, "statvfs", return_value=disk(0)):
                self.assertFalse(c.release_incident_reserve([node]))
                self.assertTrue(reserve.is_symlink())
            self.assertEqual(evidence.read_text(), "preserve")

    def test_emergency_reserve_failed_allocation_is_not_reported_ready(self):
        reserve = self.tmp / c.INCIDENT_RESERVE_NAME
        fake = Mock(f_bavail=2*c.HISTORY_MIN_FREE_BYTES, f_frsize=1,
                    f_files=10000, f_favail=1000)
        with patch.object(c, "INCIDENT_RESERVE_BYTES", 1024 * 1024), \
                patch.object(c.os, "statvfs", return_value=fake), \
                patch.object(c.os, "posix_fallocate", side_effect=OSError("allocation refused")):
            self.assertFalse(c.provision_incident_reserve([node]))
            self.assertFalse(reserve.exists())
            self.assertEqual(c.incident_reserve_status()["status"], "missing")

    def test_protection(self):
        self.assertFalse(self.d["protection"])
        f = dict(revision=self.d["revision"], confirm="yes")
        w.check_password.return_value = False
        with self.assertRaises(ValueError):
            w.perform("enable_protection", {})
        w.monitor_command.return_value = '["legacy"]'
        with self.assertRaises(ValueError):
            w.perform("enable_protection", f)
        w.monitor_command.return_value = '["live"]'
        w.perform("enable_protection", f)
        self.assertTrue(self.d["protection"])
        w.check_password.assert_not_called()
        disabled = dict(revision=self.d["revision"])
        with self.assertRaisesRegex(ValueError, "administrator password"):
            w.perform("disable_protection", disabled)
        with self.assertRaisesRegex(ValueError, "administrator password"):
            w.perform("disable_protection", dict(disabled, current="wrong"))
        with self.assertRaisesRegex(ValueError, "Disable automatic protection"):
            w.perform("stop", {})
        w.perform("start_ups", {})
        self.assertTrue(self.d["protection"])
        w.check_password.return_value = True
        with self.assertRaises(ValueError):
            w.perform("disable_protection", dict(disabled, revision="stale", current="test"))
        w.perform("disable_protection", dict(disabled, current="test"))
        self.assertFalse(self.d["protection"])
        self.assertTrue(self.d["monitor_enabled"])
        w.cmd.assert_called_with(["systemctl", "enable", "--now", "pveups.service"])

    def test_independent_ups_policy(self):
        other = dict(node, ip="192.0.2.31", policy_mode="custom", charge=10, runtime=5, ups_ips=["192.0.2.11"])
        self.d.update(protection=True, authorization="test", ups=[ups, dict(ups, ip="192.0.2.11")],
                      nodes=[dict(node, ups_ips=[ups["ip"]]), other])
        c.validate_scopes(self.d)
        send = self.stub(c, "live_dispatch", return_value=[])
        for tick in range(5):
            c.automatic_step(self.d, c.read_state(), [(ups["ip"], battery), ("192.0.2.11", battery)], tick)
        self.assertEqual(send.call_count, 1)
        self.assertEqual([n["ip"] for n in send.call_args.args[0]["nodes"]], [node["ip"]])
        for tick in range(5, 10):
            c.automatic_step(self.d, c.read_state(), [(ups["ip"], battery), ("192.0.2.11", dict(battery, charge=5))], tick)
        self.assertEqual(send.call_count, 2)
        self.assertEqual([n["ip"] for n in send.call_args.args[0]["nodes"]], [other["ip"]])
        self.assertEqual(len(c.read_state()["incidents"]), 2)

    def test_cluster_manual_scope(self):
        other = dict(node, ip="192.0.2.31", cluster="lab")
        self.d.update(clusters={"lab": "independent"}, nodes=[dict(node, cluster="lab"), other])
        self.stub(c, "verify_node", return_value="live")
        send = self.stub(c, "live_dispatch", return_value=[])
        c.manual_cluster(self.d, "lab")
        self.assertEqual(len(send.call_args.args[0]["nodes"]), 2)
        self.assertIsNone(send.call_args.args[0]["authorization"])
        c.verify_node.return_value = "legacy"
        c.manual_cluster(self.d, "lab")
        self.assertEqual(send.call_count, 1)

    def test_coordinated_minimum_deadline_configuration(self):
        nodes=[dict(node,cluster="lab"),dict(node,ip="192.0.2.31",cluster="lab",late_guests=True)]
        self.assertEqual(c.SSH_WINDOW,c.COORDINATED_SSH_WINDOW)
        spec=dict(mode="coordinated",deadline=c.COORDINATED_MIN_DEADLINE-1,
                  reserve=60,fallback="hold",outside=True)
        cfg=dict(self.d,nodes=nodes,clusters={"lab":spec})
        with self.assertRaises(RuntimeError):
            c.validate_scopes(cfg)
        spec["deadline"]=c.COORDINATED_MIN_DEADLINE
        c.validate_scopes(cfg)
        clock=[100.0]
        def preflight(*args,**kwargs):
            clock[0]+=10
            return True
        def request(*args,**kwargs):
            clock[0]+=3
            return (0,"PVEUPS_GUEST_STOP_ACCEPTED_V1")
        def verify(*args,**kwargs):
            clock[0]+=3
            return True
        with patch.object(c,"runtime_monotonic",side_effect=lambda:clock[0]), \
             patch.object(c,"cluster_preflight",side_effect=preflight), \
             patch.object(c,"guarded_request",side_effect=request) as send, \
             patch.object(c,"guests_stopped",side_effect=verify), \
             patch.object(c,"parallel",side_effect=lambda items,fn:[fn(x) for x in items]), \
             patch.object(c,"latest_battery_cutoff",return_value=None), \
             patch.object(c,"live_dispatch",return_value=[]) as final:
            c.coordinated_dispatch(cfg,"lab",nodes)
        self.assertEqual(send.call_count,2)
        final.assert_called_once()

    def test_coordinated_barrier(self):
        n2 = dict(node, ip="192.0.2.31", late_guests=True, cluster="lab")
        n1 = dict(node, cluster="lab")
        self.d.update(nodes=[n1,n2], clusters={"lab": dict(mode="coordinated", deadline=180, reserve=60, fallback="hold", outside=True)})
        self.stub(c, "cluster_preflight", return_value=True)
        events = []
        self.stub(c, "guarded_request", side_effect=lambda n,a,command,**kw: (events.append(("request",n["ip"],command)) or (0,"PVEUPS_GUEST_STOP_ACCEPTED_V1")))
        self.stub(c, "guests_stopped", side_effect=lambda n: (events.append(("verify",n["ip"])) or True))
        self.stub(c, "live_dispatch", side_effect=lambda cfg: (events.append(("power",)) or []))
        c.coordinated_dispatch(self.d, "lab", self.d["nodes"])
        self.assertLess(events.index(("verify",n1["ip"])),events.index(("request",n2["ip"],"guest-stop-v1")))
        self.assertEqual(events[-1],("power",))
        self.assertEqual(sum(e[0]=="request" for e in events),2)
        self.assertEqual(events.count(("verify",n1["ip"])),2)
        self.assertEqual(events.count(("verify",n2["ip"])),2)
        self.assertCountEqual(events[-3:-1],[("verify",n1["ip"]),("verify",n2["ip"])])
        c.cluster_preflight.return_value=False
        self.assertIn("NOT SENT",str(c.coordinated_dispatch(self.d,"lab",self.d["nodes"])))
        self.assertEqual(c.live_dispatch.call_count,1)

    def test_final_barrier_negative_responses_and_policy(self):
        # Exercise the actual coordinated dispatch path, including the
        # second all-node verification, without SSH or physical power.
        nodes = [dict(node, cluster="lab"),
                 dict(node, ip="192.0.2.31", cluster="lab", late_guests=True)]
        for case in ("restarted", "exception", "missing", "late", "tightened", "non_boolean"):
            for fallback in ("hold", "native"):
                with self.subTest(case=case, fallback=fallback):
                    cfg = dict(self.d, nodes=nodes, clusters={"lab": dict(
                        mode="coordinated", deadline=180, reserve=60,
                        fallback=fallback, outside=True)})
                    now = [100.0]
                    events = []
                    final = [False]
                    journal = Mock()
                    cfg["_journal"] = journal
                    def request(n, auth, command, **kw):
                        events.append(("request", n["ip"]))
                        return (0, "PVEUPS_GUEST_STOP_ACCEPTED_V1")
                    def status(n):
                        events.append(("verify", n["ip"]))
                        return True
                    def parallel(items, fn):
                        if fn is status and len(items) == len(nodes):
                            final[0] = True
                            events.append(("final",))
                            if case == "exception":
                                raise OSError("simulated transport failure")
                            if case == "missing":
                                return [True]
                            if case == "late":
                                now[0] = 281.0
                            if case == "restarted":
                                return [False, True]
                            if case == "non_boolean":
                                return [1, True]
                        return [fn(n) for n in items]
                    def cutoff(*args):
                        return 130.0 if case == "tightened" and final[0] else None
                    def power(config):
                        events.append(("power",))
                        return [(n["ip"], "SENT — ACCEPTED") for n in config["nodes"]]
                    with patch.object(c, "cluster_preflight", return_value=True), \
                         patch.object(c, "guarded_request", side_effect=request), \
                         patch.object(c, "guests_stopped", new=status), \
                         patch.object(c, "parallel", side_effect=parallel), \
                         patch.object(c, "latest_battery_cutoff", side_effect=cutoff), \
                         patch.object(c.time, "monotonic", side_effect=lambda: now[0]), \
                         patch.object(c, "live_dispatch", side_effect=power) as send:
                        result = c.coordinated_dispatch(cfg, "lab", nodes)
                    self.assertEqual(events[:4], [
                        ("request", nodes[0]["ip"]), ("verify", nodes[0]["ip"]),
                        ("request", nodes[1]["ip"]), ("verify", nodes[1]["ip"])])
                    self.assertEqual(events.count(("final",)), 1)
                    for n in nodes:
                        journal.update.assert_any_call(n["ip"], "final_barrier_check")
                        journal.update.assert_any_call(n["ip"], "final_barrier_failed")
                        self.assertNotIn(unittest.mock.call(n["ip"], "final_barrier_verified"),
                                         journal.update.call_args_list)
                    if fallback == "hold":
                        send.assert_not_called()
                        self.assertTrue(all("NOT SENT" in value for _, value in result))
                    else:
                        send.assert_called_once()
                        self.assertEqual(events[-1], ("power",))
                        self.assertTrue(all(value.startswith("NATIVE DEADLINE FALLBACK")
                                            for _, value in result))

    def test_cluster_membership_change_after_preflight(self):
        nodes = [dict(node, cluster="lab"), dict(node, ip="192.0.2.31", cluster="lab")]
        initial = ("cluster", ("pve1","pve2"), ((node["ip"],"pve1"),("192.0.2.31","pve2")))
        changed = ("other", ("pve1","pve2"), initial[2])
        for fallback in ("hold","native"):
            with self.subTest(fallback=fallback), patch.object(c.time,"monotonic",return_value=100), \
                 patch.object(c,"cluster_preflight",side_effect=[initial,changed]), \
                 patch.object(c,"guests_stopped",return_value=True), \
                 patch.object(c,"guarded_request",return_value=(0,"PVEUPS_GUEST_STOP_ACCEPTED_V1")), \
                 patch.object(c,"live_dispatch",return_value=[(node["ip"],"SENT — ACCEPTED")]) as send:
                cfg = dict(self.d, nodes=nodes, clusters={"lab":dict(mode="coordinated",deadline=180,
                                    reserve=60,fallback=fallback,outside=True)})
                result = c.coordinated_dispatch(cfg,"lab",nodes)
                if fallback == "hold":
                    send.assert_not_called()
                    self.assertIn("NOT SENT", str(result))
                else:
                    send.assert_called_once()
                    self.assertIn("NATIVE DEADLINE FALLBACK", str(result))

    def test_guarded_guest_request_expired_or_busy_key_never_sends(self):
        import fcntl
        target = self.d["nodes"][0]
        key = self.tmp / "key"
        key.write_text("test")
        self.stub(c, "keypath", return_value=key)
        (self.tmp / "config.json").write_text(json.dumps(self.d))
        with key.open("rb") as busy:
            fcntl.flock(busy, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertIsNone(c.guarded_request(target, None, "guest-stop-v1"))
        self.assertIsNone(c.guarded_request(target, None, "guest-stop-v1",
                                            deadline=c.time.monotonic() - 1))
        c.ssh.assert_not_called()
        c.ssh.side_effect = None
        c.ssh.return_value = (0, "PVEUPS_GUEST_STOP_ACCEPTED_V1")
        self.assertEqual(c.guarded_request(target, None, "guest-stop-v1",
                                           deadline=c.time.monotonic() + 30),
                         (0, "PVEUPS_GUEST_STOP_ACCEPTED_V1"))
        c.ssh.assert_called_once_with(target, "guest-stop-v1")

    def test_final_poweroff_window_is_bounded_and_expired_is_not_retryable(self):
        self.assertEqual(c.final_dispatch_deadline(100,130,120),156)
        self.assertEqual(c.final_dispatch_deadline(100,130,140),166)
        self.assertEqual(c.final_dispatch_deadline(100,80,105,emergency=True),136)
        self.assertEqual(c.final_dispatch_deadline(100,80,140,emergency=True),136)
        self.assertEqual(c.delivery_status("NOT SENT — shutdown request deadline expired"),"expired")
        self.stub(c,"receiver_ready",return_value=True)
        self.stub(c,"guarded_power",return_value=(0,"PVEUPS_ACCEPTED_V1"))
        self.assertIn("deadline expired",c.deliver(node,deadline=c.time.monotonic()-1))
        c.receiver_ready.assert_not_called()
        c.guarded_power.assert_not_called()
        deadline=c.time.monotonic()+36
        self.assertIn("SENT — ACCEPTED",c.deliver(node,deadline=deadline))
        c.receiver_ready.assert_called_once_with(node,deadline=deadline)
        c.guarded_power.assert_called_once_with(node,None,deadline=deadline)

    def test_deadline_checked_before_each_readiness_attempt(self):
        allow=Mock(side_effect=[True,True,False])
        transport=Mock(return_value=(255,""))
        pause=Mock()
        self.assertFalse(c.check_receiver(node,transport,c.CAPABILITY,pause,can_probe=allow))
        transport.assert_called_once_with(node,"capabilities-v1")
        pause.assert_called_once_with(2)

    def test_guest_deadline_reserves_poweroff_window_and_never_extends(self):
        self.assertEqual(c.guest_deadline(100, 180, 80, 70), 114)
        self.assertEqual(c.guest_deadline(100, 180, None), 280)
        self.assertEqual(c.tighten_guest_deadline(114, 105, 40), 109)
        self.assertEqual(c.tighten_guest_deadline(114, 105, 300), 114)
        self.assertTrue(c.time_for_request(114, 106))
        self.assertFalse(c.time_for_request(114, 107))

    def test_coordinated_deadline_hold_and_fallback(self):
        self.d.update(clusters={"lab": dict(mode="coordinated", deadline=30, reserve=60, fallback="hold", outside=True)})
        self.stub(c, "cluster_preflight", return_value=True)
        self.stub(c, "guarded_request")
        self.stub(c, "live_dispatch", return_value=[(node["ip"],"accepted")])
        low=[(ups["ip"],dict(battery,runtime=0))]
        result=c.coordinated_dispatch(self.d,"lab",self.d["nodes"],low)
        self.assertIn("NOT SENT",str(result))
        c.guarded_request.assert_not_called()
        c.live_dispatch.assert_not_called()
        self.d["clusters"]["lab"]["fallback"]="native"
        self.assertIn("NATIVE DEADLINE FALLBACK",str(c.coordinated_dispatch(self.d,"lab",self.d["nodes"],low)))
        c.live_dispatch.assert_called_once()

    def test_coordinated_trigger_and_dedup(self):
        n1=dict(node,cluster="lab",ups_ips=[ups["ip"]])
        n2=dict(node,ip="192.0.2.31",cluster="lab",policy_mode="disabled",ups_ips=["192.0.2.11"])
        self.d.update(protection=True,authorization="test",nodes=[n1,n2],ups=[ups,dict(ups,ip="192.0.2.11")],
                      clusters={"lab":dict(mode="coordinated",deadline=180,reserve=60,fallback="hold",outside=True)})
        send=self.stub(c,"coordinated_dispatch",return_value=[])
        for tick in range(5):
            c.automatic_step(self.d,c.read_state(),[(ups["ip"],battery),("192.0.2.11",utility)],tick)
        self.assertEqual(send.call_count,1)
        self.assertEqual(len(send.call_args.args[2]),2)
        for tick in range(5,9):
            c.automatic_step(self.d,c.read_state(),[(ups["ip"],battery),("192.0.2.11",utility)],tick)
        self.assertEqual(send.call_count,1)
        for tick in range(9,12):
            c.automatic_step(self.d,c.read_state(),[(ups["ip"],utility),("192.0.2.11",utility)],tick)
        for tick in range(12,16):
            c.automatic_step(self.d,c.read_state(),[(ups["ip"],battery),("192.0.2.11",utility)],tick)
        self.assertEqual(send.call_count,2)

    def test_coordinated_membership(self):
        n2=dict(node,ip="192.0.2.31")
        self.d.update(nodes=[node,n2],clusters={"lab":dict(mode="coordinated",outside=True)})
        self.stub(c,"cluster_identity",side_effect=lambda n: ("actual",("pve1","pve2"),"pve1" if n["ip"]==node["ip"] else "pve2"))
        self.assertTrue(c.cluster_preflight(self.d,"lab",self.d["nodes"]))
        self.assertFalse(c.cluster_preflight(self.d,"lab",[node]))
        self.d["clusters"]["lab"]["outside"]=False
        self.assertFalse(c.cluster_preflight(self.d,"lab",self.d["nodes"]))

    def test_overlapping_target_lock(self):
        other = dict(node, ip="192.0.2.31")
        locks = c.acquire_targets([node])
        self.assertIsNotNone(locks)
        try:
            self.assertIsNone(c.acquire_targets([node, other]))
            independent = c.acquire_targets([other])
            self.assertIsNotNone(independent)
            c.release_targets(independent)
            self.assertIsNone(c.acquire_targets([dict(other,local=True)]))
        finally:
            c.release_targets(locks)

    def test_native_emergency_independent_delivery(self):
        other=dict(node,ip="192.0.2.31",cluster="lab")
        self.d.update(clusters={"lab":"independent"},nodes=[dict(node,cluster="lab"),other])
        self.stub(c,"verify_node",return_value="unverified")
        self.stub(c,"live_dispatch",return_value=[(node["ip"],"NOT SENT"),(other["ip"],"accepted")])
        result=c.manual_cluster(self.d,"lab",native=True)
        self.assertIn("accepted",str(result))
        c.verify_node.assert_not_called()
        self.assertEqual(len(c.live_dispatch.call_args.args[0]["nodes"]),2)

    def test_automatic_worker_keeps_independent_targets_available(self):
        other=dict(node,ip="192.0.2.31",ups_ips=["192.0.2.11"])
        self.d.update(protection=True,authorization="test",nodes=[dict(node,ups_ips=[ups["ip"]]),other],
                      ups=[ups,dict(ups,ip="192.0.2.11")])
        entered, finish, independent = threading.Event(), threading.Event(), threading.Event()
        def fake_dispatch(cfg):
            if cfg["nodes"][0]["ip"] == node["ip"]:
                entered.set()
                self.assertTrue(finish.wait(5))
            else:
                independent.set()
            return []
        self.stub(c,"live_dispatch",side_effect=fake_dispatch)
        worker=c.AutomaticDispatchWorker()
        state=c.read_state()
        low=dict(battery,battery_status=3)
        try:
            c.automatic_step(self.d,state,[(ups["ip"],low),("192.0.2.11",utility)],1,worker)
            self.assertTrue(entered.wait(2))
            self.assertIsNotNone(c.read_state()["sent"])
            c.automatic_step(self.d,state,[(ups["ip"],low),("192.0.2.11",low)],2,worker)
            self.assertTrue(independent.wait(2))
        finally:
            finish.set()
            worker.executor.shutdown(wait=True)
        worker.collect(state)
        self.assertEqual(len(c.read_state()["incidents"]),2)
        self.assertEqual(c.live_dispatch.call_count,2)

    def test_protection_targets_monitor_only(self):
        disabled = dict(node, ip="192.0.2.31", policy_mode="disabled", cluster="lab")
        active = dict(node, cluster="lab")
        self.d.update(nodes=[active,disabled], clusters={"lab":"independent"})
        self.assertEqual(c.protection_targets(self.d),[active])
        self.d["clusters"]["lab"]=dict(mode="coordinated",outside=True)
        self.assertEqual(c.protection_targets(self.d),[active,disabled])
        active["policy_mode"]="disabled"
        self.assertEqual(c.protection_targets(self.d),[])

    def test_cluster_identity_real_shape(self):
        status=[dict(type="cluster",name="lab",quorate=1,nodes=2),
                dict(type="node",name="pve1",local=1,online=1),
                dict(type="node",name="pve2",online=1)]
        def answer(n, command):
            if command=="cluster-capabilities-v1":
                return 0,"PVEUPS_CAP_COORDINATED_V1"
            return 0,json.dumps(status)+"\nPVEUPS_SPLIT\n[]"
        c.ssh.side_effect=answer
        self.assertEqual(c.cluster_identity(node),("lab",("pve1","pve2"),"pve1"))
        status[0]["quorate"]=0
        self.assertIsNone(c.cluster_identity(node))
        status[0]["quorate"]=1
        status[2]["online"]=0
        self.assertIsNone(c.cluster_identity(node))
        c.ssh.side_effect=[(0,"PVEUPS_CAP_COORDINATED_V1"),(0,json.dumps(status)+"\nPVEUPS_SPLIT\n[{}]")]
        self.assertIsNone(c.cluster_identity(node))

    def test_invalid_scope(self):
        self.d["nodes"][0]["ups_ips"] = ["192.0.2.99"]
        with self.assertRaises(RuntimeError):
            c.validate_scopes(self.d)

    def test_incident_restart(self):
        self.stub(c, "guarded_power", side_effect=lambda n, a, **kw: c.ssh(n, c.POWER))
        self.d.update(protection=True, authorization="test", ups=[ups, dict(ups, ip="192.0.2.11")])

        def answer(n, command):
            if command == c.POWER:
                self.assertIsNotNone(c.read_state()["sent"])
                return 0, "PVEUPS_ACCEPTED_V1"
            return 0, c.CAPABILITY

        c.ssh.side_effect = answer
        for index, r in enumerate([battery] * 5 + [utility, battery, utility, utility] + [battery] * 3):
            clock = 1000000.0 + index
            with patch.object(c.time, "monotonic", return_value=clock):
                c.automatic_step(self.d, c.read_state(), [(ups["ip"], utility), ("192.0.2.11", r)], index, clock=clock)
        self.assertEqual(len(c.read_state()["incidents"]), 2)
        self.assertEqual(sum(x.args[1] == c.POWER for x in c.ssh.call_args_list), 2)

    def test_parallel_partial(self):
        self.stub(c, "guarded_power", side_effect=lambda n, a, **kw: c.ssh(n, c.POWER))
        self.d["nodes"] = [dict(node, ip="192.0.2." + str(i), local=i == 3) for i in (3, 4, 5)]
        barrier = threading.Barrier(2)
        done = []

        def send(n, command):
            if command == c.POWER:
                return 0, "PVEUPS_ACCEPTED_V1"
            if not n["local"]:
                barrier.wait(3)
            done.append(n["ip"])
            return (255, "") if n["ip"].endswith("4") else (0, c.CAPABILITY)

        c.ssh.side_effect = send
        results = c.live_dispatch(self.d)
        self.assertEqual(done[-1], "192.0.2.3")
        self.assertIn("NOT SENT", results[0][1])
        self.assertEqual(str(results).count("ACCEPTED"), 2)

    def test_virtual(self):
        for (
            scenario
        ) in "normal outage battery runtime emergency short recovery loss offline wrong_ack invalid duplicate ups_only custom".split():
            self.assertEqual(c.simulation_report(self.d, scenario)["status"], "PASS")
        c.ssh.assert_not_called()

    def test_expiry(self):
        sessions = w.Sessions()
        token, _ = sessions.create()
        with patch("time.monotonic", return_value=float("inf")):
            self.assertIsNone(sessions.get(token))

    def test_refresh_receiver_statuses_disarmed(self):
        self.d["nodes"][0].pop("receiver")
        original = copy.deepcopy(self.d)
        w.monitor_command.return_value = json.dumps({node["ip"]: "live"})
        self.assertEqual(w.refresh_receiver_statuses(copy.deepcopy(self.d)), {node["ip"]: "live"})
        self.assertEqual(self.d["nodes"][0]["receiver"], "live")
        self.assertFalse(self.d["protection"])
        self.assertEqual(self.d["nodes"][0]["hostkey"], original["nodes"][0]["hostkey"])
        self.assertNotEqual(self.d["revision"], original["revision"])
        self.assertEqual(self.d.get("generation"), original.get("generation"))
        c.firewall_apply_config.assert_not_called()
        w.cmd.assert_not_called()

    def test_recovered_receiver_requires_fresh_arming_verification(self):
        self.d["nodes"][0]["receiver"]="unverified"
        before=copy.deepcopy(self.d)
        s=dict(w.sanitized(self.d),firewall=True,monitor=True,telemetry={"health":{
            "at":w.time.time(),"revision":self.d["revision"],"nodes":{node["ip"]:"live"}}})
        self.assertEqual(w.missing(s),[])
        s["telemetry"]["health"]["revision"]="stale"
        self.assertTrue(w.missing(s))
        request=dict(revision=self.d["revision"],confirm="yes")
        w.monitor_command.return_value='["unverified"]'
        with self.assertRaisesRegex(ValueError,"Receiver verification failed"):
            w.perform("enable_protection",request)
        self.assertEqual(self.d,before)
        w.write_config.assert_not_called()
        w.monitor_command.return_value='["live"]'
        w.perform("enable_protection",request)
        self.assertTrue(self.d["protection"])
        self.assertEqual(self.d["nodes"][0]["receiver"],"live")
        self.assertEqual(self.d["nodes"][0]["hostkey"],before["nodes"][0]["hostkey"])

    def test_scheduled_persistence_requires_fresh_independent_probe(self):
        self.d.update(generation="epoch", health_interval=900)
        self.d["nodes"][0].update(receiver="unverified", enrollment_id="b"*32, ups_ips=[ups["ip"]])
        health=dict(at=w.time.time(), revision=self.d["revision"], nodes={node["ip"]:"live"})
        data=dict(generation="epoch", at=w.time.time(), readings={ups["ip"]:utility}, health=health)
        results={node["ip"]:"live"}
        def probe(command, **kwargs):
            return json.dumps(data if command=="web-telemetry" else results)
        w.monitor_command.side_effect=probe
        self.stub(c,"group",return_value=123)
        put=self.stub(c,"put")
        for changes in (dict(at=0),dict(at=w.time.time()+500),dict(revision="old"),dict(nodes={})):
            data["health"]=dict(health,**changes)
            self.assertFalse(w.perform("recover_receivers",{}))
        data["health"]=health
        for bad in ("unverified","legacy",True):
            results[node["ip"]]=bad
            self.assertFalse(w.persist_recovered(w.draft()))
        results[node["ip"]]="live"
        with self.assertRaises(ValueError):
            w.perform("recover_receivers",{"receiver":"live"})
        before=w.draft()
        for change in (dict(nodes=[]),dict(revision="other"),dict(protection=True),
                       dict(nodes=[dict(before["nodes"][0],hostkey="replacement")])):
            with patch.object(w,"draft",return_value=dict(before,**change)):
                self.assertFalse(w.persist_recovered(before))
        with patch.object(c,"receiver_maintenance_active",side_effect=[False,True]):
            self.assertFalse(w.persist_recovered(before))
        put.assert_not_called()
        self.assertTrue(w.persist_recovered(before))
        path,raw,mode,gid=put.call_args.args
        self.assertEqual((path,mode,gid),(self.tmp/"config.json",0o640,123))
        saved=json.loads(raw)
        self.assertNotEqual(saved["revision"],before["revision"])
        self.assertEqual(saved,dict(before,revision=saved["revision"],nodes=[dict(before["nodes"][0],receiver="live")]))
        w.cmd.assert_not_called()

    def test_adaptive_period_mixed_power_and_loss(self):
        rows=[(str(i),utility) for i in range(20)]
        self.assertEqual(c.polling_period(30,rows,False),(30,False))
        rows[15]=("15",battery)
        period,fast=c.polling_period(5,rows,False)
        self.assertTrue(fast)
        self.assertLess(period,5)
        self.assertLess(20*(14*86400/period+1),c.HISTORY_MAX_ROWS)
        rows[15]=("15",None)
        self.assertEqual(c.polling_period(30,rows,fast),(period,True))
        rows[15]=("15",utility)
        self.assertEqual(c.polling_period(30,rows,True),(30,False))

    def test_update_incident_barriers(self):
        self.assertTrue(c.update_incidents_clear(self.d))
        for value in (dict(sent={"at":1}),dict(battery_cutoffs={"a":{}}),
                      dict(node_scopes={"a":{"sent":True}}),dict(cluster_scopes={"group":{"sent":True}}),
                      dict(history={"a":{"last_battery":0}})):
            with patch.object(c,"read_state",return_value=dict(dict(sent=None),**value)):
                self.assertFalse(c.update_incidents_clear(self.d))
        with patch.object(c,"coordinator_blocked",return_value=True):
            self.assertFalse(c.update_incidents_clear(self.d))
        with patch.object(c,"pending_ids",return_value=["queued"]):
            self.assertFalse(c.update_incidents_clear(self.d))

    def test_rearm_final_gate_and_fresh_authorization(self):
        self.d.update(generation="epoch")
        expected=w.draft()
        self.stub(w,"read_manual_job",return_value=None)
        self.stub(c,"incident_capacity_available",return_value=True)
        for result in ("incident","power","invalid","ready"):
            def probe(command, **kwargs):
                return {"web-test-all-nodes":json.dumps({node["ip"]:"live"}),"verify-all":'["live"]',
                        "web-test-all-ups":"PASS","web-update-safety":result,
                        "web-telemetry":json.dumps(dict(generation="epoch",at=w.time.time(),
                                                        readings={ups["ip"]:utility}))}[command]
            w.monitor_command.side_effect=probe
            outcome=m.finish_protection(c,w,expected,{})
            if result=="ready":
                self.assertIn("restored",outcome)
                self.assertTrue(self.d["protection"])
                self.assertTrue(self.d["authorization"])
            else:
                self.assertIn("blocked",outcome)
                self.assertEqual(self.d,expected)
        self.assertIn("blocked",m.finish_protection(c,w,expected,{}))

    def test_scheduled_receiver_retries_only_pinned_unverified(self):
        with patch.object(c,"verify_node",side_effect=["unverified","live"]) as verify, patch.object(c,"runtime_sleep") as sleep:
            self.assertEqual(c.verify_scheduled_receiver(node),"live")
            self.assertEqual(verify.call_count,2)
            sleep.assert_called_once_with(2)
        with patch.object(c,"verify_node",return_value="unverified") as verify, patch.object(c,"runtime_sleep") as sleep:
            self.assertEqual(c.verify_scheduled_receiver(dict(node,hostkey=None)),"unverified")
            verify.assert_called_once()
            sleep.assert_not_called()

    def test_refresh_receiver_statuses_armed_read_only(self):
        self.d.update(protection=True, authorization="a"*32)
        original = copy.deepcopy(self.d)
        w.monitor_command.return_value = json.dumps({node["ip"]: "unverified"})
        self.assertEqual(w.refresh_receiver_statuses(copy.deepcopy(self.d)), {node["ip"]: "unverified"})
        self.assertEqual(self.d, original)
        w.write_config.assert_not_called()

    def test_refresh_receiver_statuses_rejects_unbound_results(self):
        d = copy.deepcopy(self.d)
        for result in ({}, {"192.0.2.99":"live"}, {node["ip"]:"unknown"}):
            w.monitor_command.return_value = json.dumps(result)
            with self.assertRaises(ValueError):
                w.refresh_receiver_statuses(d)
        w.monitor_command.return_value = json.dumps({node["ip"]:"live"})
        self.d["revision"] = "changed"
        with self.assertRaisesRegex(ValueError, "Configuration changed"):
            w.refresh_receiver_statuses(d)
        w.write_config.assert_not_called()

    def test_version_independent_migration_contract(self):
        for source, target in (("0.5.4-local-lab-web", "1.0.8"), ("1.0.6", "1.0.19"),
                               ("1.0.7", "1.0.8"), ("1.0.19", "1.0.19"), ("1.0.1", "1.0.79")):
            self.assertTrue(m.supported_migration(source, target))
        for source, target in (("1.0.9", "1.0.8"), ("1.0.08", "1.0.9"), ("2.0.0", "2.0.1"),
                               ("0.5.3", "1.0.8"), ("1.0.7", "1.0.80")):
            self.assertFalse(m.supported_migration(source, target))

    def test_migration(self):
        for active in (True, False):
            data = m.migrate(dict(ups=[ups.copy()], nodes=[node.copy()], monitor_mode="cluster"), active)
            self.assertFalse(data["protection"])
            self.assertEqual(data["monitor_enabled"], active)
            self.assertEqual(data["ups"][0], dict(ups, level="authPriv", port=161))
            self.assertNotIn("receiver", data["nodes"][0])
            self.assertEqual(data["nodes"][0]["hostkey"], "pin")

    def test_installed_lineages(self):
        # Exercise the actual updater against complete on-disk fixtures with
        # different prior source, replacing only privileged system calls.
        for name, value in [
            ("APP", self.tmp / "pveups.py"),
            ("UNIT", self.tmp / "pveups.service"),
            ("FWUNIT", self.tmp / "pveups-firewall.service"),
        ]:
            self.stub(c, name, new=value)
        self.stub(w, "LIB", new=self.tmp)
        self.stub(w, "WCFG", new=self.tmp)
        self.stub(m, "SYSTEM", new=self.tmp)
        self.stub(m, "module", side_effect=lambda name: c if name == "pveups" else w)
        self.stub(c, "root")
        self.stub(c, "vm_only")
        self.stub(c, "administrator")
        self.stub(c, "capture", return_value="old rules")
        self.stub(c, "put", side_effect=lambda path, value, *args: path.write_text(value))
        self.stub(m, "checked", side_effect=lambda path: path.stat())
        self.stub(m.time, "sleep")
        self.stub(m.tempfile, "mkdtemp", return_value=str(self.tmp / "backup"))
        (self.tmp / "backup").mkdir()
        c.sp.run.side_effect = None
        c.sp.run.return_value.returncode = 0
        w.cmd.return_value = "192.0.2.1:8443"
        old = dict(w.POLICY, ups=[ups], nodes=[], monitor_mode="ups")
        w.monitor_command.side_effect = lambda *args, **kwargs: json.dumps(dict(at=c.time.time(), readings={ups["ip"]: utility}))
        files = [
            "auth.json",
            "tls.crt",
            "tls.key",
            "settings.json",
            "incident.json",
            "pveups-web.service",
            "pveups-web-broker.socket",
            "pveups-web-broker@.service",
            "pveups.service",
            "pveups-firewall.service",
        ]
        for name in files:
            (self.tmp / name).write_text("original")
        patch_version = int(c.VERSION.rsplit(".", 1)[1])
        predecessors = tuple("1.0.%d" % i for i in range(patch_version))
        for lineage in ("local-patched", "fresh", *predecessors, "github", "same-version"):
            previous = (c.VERSION if lineage == "same-version" else
                        predecessors[-1] if lineage == "github" else
                        lineage if lineage in predecessors else m.PREVIOUS)
            (self.tmp / ".managed").write_text(previous)
            (self.tmp / "config.json").write_text(json.dumps(old))
            (self.tmp / "known_hosts").write_text("")
            c.APP.write_text(lineage)
            (self.tmp / "pveups-web.py").write_text(lineage)
            if lineage == "github":
                approved = Mock()
                (self.tmp / ".revision").write_text("a"*40)
                with patch.dict(os.environ, INVOCATION_ID="test"), patch.object(w, "read_manual_job", return_value=None):
                    m.upgrade(previous, c.VERSION, github=("b"*40, approved))
                self.assertEqual(approved.call_count, 2)
                self.assertEqual((self.tmp / ".revision").read_text().strip(), "b"*40)
                self.assertEqual((self.tmp / "backup/.revision").read_text(), "a"*40)
            else:
                m.upgrade(previous, c.VERSION)
            self.assertEqual((self.tmp / "backup/pveups.py").read_text(), lineage)
            self.assertEqual(c.APP.read_text(), Path("src/pveups.py").read_text())
            self.assertEqual((self.tmp / ".managed").read_text().strip(), c.VERSION)
            for name in files[:5]:
                self.assertEqual((self.tmp / name).read_text(), "original")
            self.assertEqual(
                json.loads((self.tmp / "config.json").read_text())["ups"][0]["authpass"], ups["authpass"]
            )

        # Reuse the complete managed inventory to exercise armed installation
        # and rollback. Transport, keys, services and firewall are inert.
        (self.tmp/"shutdown-controller-host.lock").touch()
        self.stub(c,"keypath",return_value=self.tmp/"private")
        (self.tmp/"private").write_text("fixture")
        self.stub(m.pwd,"getpwnam",return_value=Mock(pw_uid=os.getuid()))
        self.stub(w,"read_manual_job",return_value=None)
        self.stub(m,"update_safety")
        self.stub(m,"finish_protection",return_value="restored")
        key_stat=(self.tmp/"private").stat()
        self.stub(c,"group",return_value=key_stat.st_gid)
        (self.tmp/"private").chmod(0o400)
        for failure in (True,False):
            old=dict(self.d,protection=True,authorization="a"*32,generation="before")
            (self.tmp/"config.json").write_text(json.dumps(old))
            (self.tmp/".managed").write_text(predecessors[-1])
            (self.tmp/"known_hosts").write_text(node["ip"]+" pin\n")
            w.monitor_command.return_value=json.dumps(dict(generation="before",at=w.time.time(),readings={ups["ip"]:utility}))
            w.monitor_command.side_effect=None
            w.cmd.return_value="" if failure else "192.0.2.1:8443"
            with self.assertRaises(m.MaintenanceBlocked):
                m.upgrade(predecessors[-1],c.VERSION)
            if failure:
                with self.assertRaisesRegex(RuntimeError,"health checks"):
                    m.upgrade(predecessors[-1],c.VERSION,console_commit="c"*40,config_digest=m.digest(json.dumps(old)))
            else:
                resume=m.upgrade(predecessors[-1],c.VERSION,console_commit="c"*40,config_digest=m.digest(json.dumps(old)))
            for path in (self.tmp/"config.json",self.tmp/"backup/config.json"):
                saved=json.loads(path.read_text())
                self.assertFalse(saved["protection"])
                self.assertNotIn("authorization",saved)
            m.finish_protection.assert_not_called()
        self.assertEqual(resume(),"restored")
        m.finish_protection.assert_called_once()
        with self.assertRaises(m.MaintenanceBlocked):
            resume()

    def test_allowlist_edit_uses_session_without_password(self):
        state = settings.copy()
        w.settings.return_value = state
        self.stub(w, "grp")
        self.stub(c, "put", side_effect=lambda path, text, *a: state.update(json.loads(text)))
        w.check_password.return_value = False
        fields = dict(client="192.0.2.8", confirm="yes",
                      management="ens18|192.0.2.1",
                      clients="192.0.2.0/24,198.51.100.5")
        w.perform("save_management", fields)
        self.assertEqual(state["clients"], "192.0.2.0/24,198.51.100.5/32")
        w.check_password.assert_not_called()
        c.firewall_apply_config.assert_called_once()
        with self.assertRaisesRegex(ValueError, "Current password"):
            w.perform("save_ssh", {"enabled": "no"})
        for changes in (dict(confirm=""), dict(clients="0.0.0.0/0"),
                        dict(management="ens19|192.0.2.1")):
            with self.assertRaises(ValueError):
                w.perform("save_management", dict(fields, **changes))
        c.firewall_apply_config.assert_called_once()

    def test_allowlist_removal_requires_both_confirmations(self):
        state = dict(settings, clients="192.0.2.0/24,198.51.100.5/32")
        w.settings.return_value = state
        self.stub(w, "grp")
        self.stub(c, "put", side_effect=lambda path, text, *a: state.update(json.loads(text)))
        w.check_password.return_value = False
        fields = dict(client="192.0.2.8", confirm="yes",
                      management="ens18|192.0.2.1", clients="192.0.2.0/24",
                      previous_clients=state["clients"], remove_review="yes", remove_confirm="yes")
        for changes in (dict(remove_review=""), dict(remove_confirm=""), dict(previous_clients="stale")):
            with self.assertRaises(ValueError):
                w.perform("save_management", dict(fields, **changes))
        c.firewall_apply_config.assert_not_called()
        w.perform("save_management", fields)
        self.assertEqual(state["clients"], "192.0.2.0/24")
        c.firewall_apply_config.assert_called_once()
        w.check_password.assert_not_called()

    def test_allowlist_lockout(self):
        with self.assertRaisesRegex(ValueError, "current browser"):
            w.perform(
                "save_management",
                dict(
                    client="192.0.2.8",
                    confirm="yes",
                    management="ens18|192.0.2.1",
                    clients="198.51.100.1",
                ),
            )
        c.firewall_apply_config.assert_not_called()

    def test_crash_after_intent(self):
        self.d.update(protection=True, authorization="test")
        self.stub(c, "live_dispatch", side_effect=RuntimeError("power interrupted"))
        low = [(ups["ip"], dict(battery, battery_status=3))]
        with self.assertRaises(RuntimeError):
            c.automatic_step(self.d, c.read_state(), low, 1)
        c.automatic_step(self.d, c.read_state(), low, 2)
        c.live_dispatch.assert_called_once()
        self.assertIn("unconfirmed", c.read_state()["sent"]["results"])

    def test_notification_summary_redacts_queue(self):
        data = dict(schema=1, jobs=[{"secret":"never expose"}], dropped=3,
                    history=[dict(status="accepted", token="secret"), dict(status="uncertain")])
        self.assertEqual(w.summarize_notification_queue(data),
                         dict(queued=1, dropped=3, accepted=1, failed=0, uncertain=1))
        with self.assertRaises(ValueError):
            w.summarize_notification_queue(dict(data, dropped="secret"))

    def test_notification_test_requires_password_and_revision(self):
        self.stub(w, "notification_info", return_value=dict(state="ready"))
        self.stub(w, "WCFG", new=self.tmp)
        self.stub(c, "put")
        fields = dict(revision=self.d["revision"], confirm="yes", current="password")
        sock = Mock()
        ctx = Mock()
        ctx.__enter__ = Mock(return_value=sock)
        ctx.__exit__ = Mock(return_value=False)
        factory = Mock(return_value=ctx)
        for change in (dict(revision="old"), dict(confirm="no")):
            with self.assertRaises(ValueError):
                w.request_notification_test(self.d, dict(fields, **change), factory)
        w.check_password.return_value = False
        with self.assertRaises(ValueError):
            w.request_notification_test(self.d, fields, factory)
        factory.assert_not_called()
        w.check_password.return_value = True
        self.assertIn("not confirmed", w.request_notification_test(self.d, fields, factory))
        event = json.loads(sock.sendto.call_args.args[0])
        self.assertEqual(event["kind"], "test_notification")
        self.assertEqual(sock.sendto.call_args.args[1], c.NOTIFICATION_SOCKET)

    def test_notification_egress_is_narrow_and_excludes_inventory(self):
        entries = [dict(address="192.0.2.50", port=443),
                   dict(address=node["ip"], port=443), dict(address=ups["ip"], port=587),
                   dict(address=settings["bind"], port=465)]
        rules = c.firewall_text(self.d, settings, entries)
        self.assertIn('meta skuid "pveups-notify" ip daddr 192.0.2.50 tcp dport 443 accept', rules)
        for address in (node["ip"], ups["ip"], settings["bind"]):
            self.assertNotIn('meta skuid "pveups-notify" ip daddr ' + address, rules)
        self.assertNotIn("pveups-notify", c.firewall_text(self.d, settings))
        path = self.tmp / "egress.json"
        path.write_text(json.dumps(entries))
        path.chmod(0o600)
        self.assertEqual(c.read_notification_policy(path, owner=os.getuid()), entries)
        path.chmod(0o666)
        self.assertEqual(c.read_notification_policy(path, owner=os.getuid()), [])
        path.chmod(0o600)
        path.write_text('[{"address":"192.0.2.50","port":22}]')
        self.assertEqual(c.read_notification_policy(path, owner=os.getuid()), [])
        path.unlink()
        self.assertEqual(c.read_notification_policy(path, owner=os.getuid()), [])

    def test_notification_socket_is_nonblocking_and_optional(self):
        sock = Mock()
        context = Mock()
        context.__enter__ = Mock(return_value=sock)
        context.__exit__ = Mock(return_value=False)
        factory = Mock(return_value=context)
        event = c.make_event("utility_lost", ups["ip"], "fixture", 100)
        c.emit_notifications([event], factory)
        sock.sendto.assert_called_once()
        self.assertEqual(sock.sendto.call_args.args[1], "/run/pveups-notify.sock")
        self.assertEqual(json.loads(sock.sendto.call_args.args[0]), event)
        sock.sendto.side_effect = BlockingIOError()
        c.emit_notifications([event], factory)
        self.assertEqual(c.notification_power_states([(ups["ip"], None)], c.validate_reading),
                         {ups["ip"]: "unknown"})

    def test_incident_detail_read_only(self):
        identity = "a" * 32
        reply = dict(incident_id=identity, at=1, reasons=[], observation=None, delivery={})
        w.monitor_command.return_value = json.dumps(reply)
        self.assertEqual(w.perform("incident_detail", dict(id=identity)), reply)
        w.monitor_command.assert_called_once_with("web-incident-detail", identity, timeout=5)
        with self.assertRaises(ValueError):
            w.perform("incident_detail", dict(id="../bad"))
        self.assertIn("No decision-time observation", w.incident_detail_page(reply))
        self.assertIn(identity, w.incident_detail_links({"incident": json.dumps({"history": [reply]})}))

    def test_incident_cards_conservative_delivery_and_escaping(self):
        record=dict(incident_id="b"*32,at=1700000000,reasons=["<script>"],
                    delivery={"192.0.2.20":dict(state="accepted",attempt=1),
                              "192.0.2.21":dict(state="uncertain",attempt=1),
                              "192.0.2.22":dict(state="preflight_failed")})
        page=w.incident_cards(dict(incident=json.dumps(dict(history=[record])),nodes=[]))
        for phrase in ("Physical poweroff unverified","Request accepted","Delivery uncertain","Not sent — preflight failed","&lt;script&gt;","Raw incident JSON"):
            self.assertIn(phrase,page)
        self.assertNotIn("<script>",page)
        self.assertNotIn("Poweroff confirmed",page)
        self.assertIn("Recorded incident history unavailable",w.incident_cards(dict(incident="Unavailable")))

    def test_no_implicit_disarm(self):
        self.d.update(protection=True, authorization="a"*32)
        for action in ("save_ups","remove_ups","save_assignments","save_cluster","remove_cluster",
                       "save_node","pin","remove_node","policy"):
            with self.assertRaisesRegex(ValueError, "administrator password"):
                w.perform(action, {})
        w.write_config.assert_not_called()

    def test_history_broker_read_only_and_sanitized(self):
        self.d["history_days"] = 30
        reply = dict(address=ups["ip"], start=1, end=100, bucket_seconds=1, rows=[[10,"battery",20,5,11,119]])
        w.monitor_command.return_value = json.dumps(reply)
        self.assertEqual(w.perform("history", dict(ip=ups["ip"], hours="24")), reply)
        w.monitor_command.assert_called_once_with("web-history", ups["ip"], "24", timeout=5)
        with patch.object(w.time, "time", return_value=400):
            w.perform("history", dict(ip=ups["ip"], hours="24", end="100"))
            w.monitor_command.assert_called_with("web-history", ups["ip"], "24", "100", timeout=5)
            for invalid in ("99","401","-1","1.5",""):
                with self.assertRaises(ValueError):
                    w.perform("history", dict(ip=ups["ip"], hours="24", end=invalid))
        with self.assertRaises(ValueError):
            w.perform("history", dict(ip=node["ip"], hours="24"))
        with self.assertRaises(ValueError):
            w.checked_history(dict(reply, rows=[[10,"=formula",20,5,11,119]]), ups["ip"])
        self.assertIn("battery,20,5,11,119", w.history_csv(reply))

    def test_history_graph_does_not_bridge_unknown_or_missing_readings(self):
        data = dict(address=ups["ip"],start=0,end=600,bucket_seconds=60,rows=[
            [1,"utility",100,60,10,119],[60,"battery",80,40,10,119],
            [120,"unknown",None,None,None,None],[180,"battery",50,20,10,119],
            [500,"utility",100,60,10,119]])
        self.assertEqual(w.history_segments(data,2),[[(1,100),(60,80)],[(180,50)],[(500,100)]])
        self.assertEqual(w.history_svg(data,2,100,"Charge").count("<polyline"),1)
        self.assertIn("Export CSV",w.history_page(data,24))
        self.assertIn('class="history-chart-grid"',w.history_page(data,24))
        self.assertIn('src="/history.js"',w.history_page(data,24))
        self.assertIn('id="history-scale"',w.history_page(data,24))
        self.assertIn('data-start="0" data-end="600"',w.history_page(data,24))
        self.assertIn('clip-path="url(#history-clip-2)"',w.history_svg(data,2,100,"Charge"))
        self.assertNotIn('id="history-scale"',w.history_page(dict(data,rows=[]),24))
        self.assertIn('aria-current="page">24 hours',w.history_range_links(ups["ip"],24))
        self.assertIn("/pveups-history-events?",w.history_range_links(ups["ip"],336,timeline=True))
        self.assertIn("No samples",w.history_page(dict(data,rows=[]),24))

    def test_topology_simulator_respects_redundant_feeds_and_rearm(self):
        second=dict(ups,ip="192.0.2.11")
        a=dict(node,ups_policy="all",ups_ips=[ups["ip"],second["ip"]])
        self.d.update(ups=[ups,second],nodes=[a],recovery_seconds=0)
        def phase(left,right,duration=20):
            return dict(duration=duration,charge=10,runtime=5,feeds={ups["ip"]:left,second["ip"]:right})
        out=c.simulate_topology(self.d,[phase("battery","utility")])
        self.assertIn("Total simulated shutdown batches: 0",out["events"][-1])
        out=c.simulate_topology(self.d,[phase("battery","battery"),phase("utility","utility"),phase("battery","battery")])
        self.assertIn("Total simulated shutdown batches: 2",out["events"][-1])
        self.assertTrue(any("rearmed:" in e for e in out["events"]))
        self.assertFalse((self.tmp/"incident.json").exists())
        c.ssh.assert_not_called()
        c.sp.run.assert_not_called()

    def test_full_scale_simulation_form(self):
        import urllib.parse
        fields = dict(action='topology_simulation', csrf='token', _ui_page='testing')
        self.d['ups'] = [dict(ups, ip='192.0.2.'+str(i)) for i in range(10,30)]
        for i in range(3):
            for key, value in (('duration','20'),('charge','40'),('runtime','10'),('fault','accepted')):
                fields[key+str(i)] = value
            for u in self.d['ups']:
                fields['feed'+str(i)+'_'+u['ip']] = 'utility'
        encode = lambda f: urllib.parse.urlencode(f).encode()
        self.assertEqual(len(fields),75)
        self.assertEqual(w.parse_action_form(encode(fields),'/action'),fields)
        with self.assertRaises(ValueError):
            w.parse_action_form(encode(dict(fields,action='save_node')),'/action')
        with self.assertRaises(ValueError):
            w.parse_action_form(encode(fields),'/probe')
        with self.assertRaises(ValueError):
            w.parse_action_form(encode(fields)+b'&action=logout','/action')
        with self.assertRaises(ValueError):
            w.parse_action_form(encode(dict(fields,**{'extra'+str(i):'1' for i in range(6)})),'/action')
        payload = {k:v for k,v in fields.items() if k not in ('action','csrf','_ui_page')}
        with self.assertRaises(ValueError):
            w.perform('topology_simulation',dict(payload,unknown='1'))
        c.ssh.assert_not_called()

    def test_simulation_injected_outcomes_and_recovery(self):
        self.d.update(recovery_seconds=0)
        def phase(source,outcome):
            return dict(duration=20,charge=10,runtime=5,feeds={ups["ip"]:source},
                        outcomes={node["ip"]:outcome})
        report=c.simulate_topology(self.d,[phase("battery","uncertain"),phase("battery","accepted"),
                                          phase("utility","accepted"),phase("battery","readiness_failed")])
        self.assertIn("Total simulated shutdown batches: 2",report["events"][-1])
        self.assertTrue(any("Synthetic delivery" in e and "uncertain" in e for e in report["events"]))
        self.assertTrue(any("Synthetic delivery" in e and "readiness failed" in e for e in report["events"]))
        with self.assertRaises(ValueError):
            c.simulate_topology(self.d,[phase("battery","invented")])
        self.assertFalse((self.tmp/"incident.json").exists())
        c.ssh.assert_not_called()
        c.sp.run.assert_not_called()

    def test_topology_simulation_cluster_members_share_stage(self):
        b=dict(node,ip="192.0.2.31",cluster="lab",policy_mode="disabled")
        a=dict(node,cluster="lab")
        self.d.update(nodes=[a,b],clusters={"lab":dict(mode="coordinated",stage=3)})
        report=c.simulate_topology(self.d,[dict(duration=20,charge=10,runtime=5,feeds={ups["ip"]:"battery"})])
        self.assertTrue(any(e.startswith("Stage 3:") and a["ip"] in e and b["ip"] in e for e in report["events"]))
        c.ssh.assert_not_called()

    def test_per_ups_thresholds_and_node_precedence(self):
        a = dict(ups, thresholds=dict(charge=50,runtime=20,max_battery_seconds=0))
        b = dict(ups, ip="192.0.2.11")
        self.d.update(ups=[a,b],charge=30,runtime=10,confirm=2,max_battery_seconds=60)
        reading = dict(battery,charge=40,runtime=40)
        state = dict(history={},sent=None)
        self.assertEqual(c.incident_step(self.d,state,[(a["ip"],reading),(b["ip"],reading)],0,"cluster"),[])
        reasons = c.incident_step(self.d,state,[(a["ip"],reading),(b["ip"],reading)],5,"cluster")
        self.assertEqual(len(reasons),1)
        self.assertTrue(reasons[0].startswith(a["ip"]))
        policy,_ = c.node_policy(self.d,dict(node,policy_mode="custom",charge=20,runtime=5))
        state = dict(history={},sent=None)
        for now in (0,5,10):
            self.assertEqual(c.incident_step(policy,state,[(a["ip"],reading)],now,"cluster"),[])
        c.validate_scopes(self.d)
        for bad in (dict(charge=True),dict(runtime=0),dict(max_battery_seconds=-1),dict(unknown=1)):
            with self.assertRaises(RuntimeError):
                c.validate_ups_thresholds(dict(a,thresholds=bad))

    def test_per_ups_form_inherits_clears_and_preserves_thresholds(self):
        self.d["ups"][0]["thresholds"] = dict(charge=50,runtime=20)
        form = dict(ups,authpass="test-password",privpass="test-private",ups_threshold_charge="",ups_threshold_max_battery_seconds="0")
        saved = w.ups_from_form(self.d,form)
        self.assertEqual(saved["thresholds"],dict(runtime=20,max_battery_seconds=0))
        self.d["ups"]=[saved]
        self.assertEqual(w.sanitized(self.d)["ups"][0]["thresholds"],saved["thresholds"])
        self.assertIn('ups_threshold_charge',w.ups_form("csrf",saved))
        self.assertNotIn("test-private",w.ups_form("csrf",saved))

    def test_recorded_timeline_validates_unknown_and_missing_evidence(self):
        data=dict(address=ups["ip"],start=0,end=600,truncated=False,events=[
            [1,"utility",100,60,None,None],[60,"unknown",None,None,1,"utility"],
            [90,"utility",100,60,60,"unknown"],[500,"utility",100,60,90,"utility"]])
        self.assertEqual(w.checked_history_events(data,ups["ip"]),data)
        self.assertIn("intervening power state unknown",w.history_event_label(data["events"][2]))
        self.assertIn("data gap",w.history_event_label(data["events"][3]))
        self.assertIn("Recorded power timeline",w.history_events_page(data,24))
        with self.assertRaises(ValueError):
            w.checked_history_events(dict(data,events=[[60,"unknown",100,60,1,"utility"]]),ups["ip"])

    def test_async_manual_job_single_use_and_revision_bound(self):
        self.stub(w,"firewall_ok",return_value=True)
        state={}
        def persist(job):
            state.clear()
            state.update(copy.deepcopy(job))
        self.stub(w,"read_manual_job",side_effect=lambda:copy.deepcopy(state) if state else None)
        self.stub(w,"persist_manual_job",side_effect=persist)
        execute=self.stub(w,"manual_shutdown")
        fields=dict(ip=node["ip"],revision=self.d["revision"],review="yes",confirm="yes")
        self.assertIn("queued",w.queue_manual_job(self.d,fields))
        self.assertEqual(state["state"],"queued")
        execute.assert_not_called()
        w.cmd.assert_called_once_with(["systemctl","start","--no-block",w.MANUAL_WORKER_SERVICE])
        with self.assertRaises(ValueError):
            w.queue_manual_job(self.d,fields)
        execute.side_effect=lambda *args:self.assertEqual(state["state"],"running")
        w.consume_manual_job(clock=lambda:state["at"]+1)
        self.assertEqual(state["state"],"completed")
        w.consume_manual_job(clock=lambda:state["at"]+2)
        execute.assert_called_once()
        w.queue_manual_job(self.d,fields)
        self.d["revision"]="changed"
        w.consume_manual_job(clock=lambda:state["at"]+1)
        self.assertEqual(state["state"],"expired")
        execute.assert_called_once()

    def test_async_manual_job_crash_and_expiry(self):
        self.stub(w,"firewall_ok",return_value=True)
        fields=dict(ip=node["ip"],revision=self.d["revision"],review="yes",confirm="yes")
        state=dict(schema=1,id="a"*32,state="queued",at=100,fields=fields,finished=None)
        self.stub(w,"read_manual_job",side_effect=lambda:copy.deepcopy(state))
        self.stub(w,"persist_manual_job",side_effect=lambda job:state.update(copy.deepcopy(job)))
        execute=self.stub(w,"manual_shutdown",side_effect=KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt):
            w.consume_manual_job(clock=lambda:101)
        self.assertEqual(state["state"],"uncertain")
        w.consume_manual_job(clock=lambda:102)
        execute.assert_called_once()
        with self.assertRaises(ValueError):
            w.queue_manual_job(self.d,fields)
        state.update(state="queued",finished=None)
        w.consume_manual_job(clock=lambda:300)
        self.assertEqual(state["state"],"expired")
        execute.assert_called_once()

    def test_v2_controller_request_never_falls_back_to_v1(self):
        target=dict(node,receiver_protocol=2)
        self.d["nodes"]=[target]
        key=self.tmp/"key"
        key.write_text("test")
        self.stub(c,"keypath",return_value=key)
        (self.tmp/"config.json").write_text(json.dumps(self.d))
        c.ssh.side_effect=None
        c.ssh.return_value=(0,"PVEUPS_V2_ACCEPTED")
        self.assertEqual(c.guarded_power(target,None),(0,"PVEUPS_V2_ACCEPTED"))
        wire=c.ssh.call_args.args[1]
        self.assertRegex(wire,r"^pveups-v2 poweroff [0-9a-f]{32} [0-9]+ [0-9]+$")
        c.ssh.reset_mock()
        self.assertIsNone(c.guarded_request(target,None,"guest-stop-v1",deadline=c.time.monotonic()-1))
        c.ssh.assert_not_called()
        self.assertFalse(c.accepted_power(target,(0,"PVEUPS_ACCEPTED_V1")))
        self.assertTrue(c.accepted_power(target,(0,"PVEUPS_V2_ACCEPTED")))
        self.assertFalse(c.accepted_power(target,(0,"PVEUPS_V2_UNCERTAIN")))

    def test_module_bundle_matches_authoring_sources(self):
        import runpy
        builder = runpy.run_path("tools/build-modules.py")
        source = Path("src/pveups.py").read_text()
        self.assertEqual(builder["bundled"](source), source)
        web_source = Path("src/pveups-web.py").read_text()
        self.assertEqual(builder["bundled"](web_source, builder["WEB_NAMES"]), web_source)
        for name in ("configuration", "decision", "delivery", "health", "state", "cluster", "topology", "operations", "stages", "deadlines", "notifications", "notification_events", "notification_policy", "notification_admin", "history", "history_view", "scoped_planner", "simulator", "manual_jobs", "receiver_client"):
            module("src/pveups_modules/" + name)

    def test_configurable_stages_keep_cluster_together_and_controller_last(self):
        a = dict(node, ip="192.0.2.31", stage=3, cluster="lab")
        b = dict(node, ip="192.0.2.32", stage=1, cluster="lab")
        first = dict(node, ip="192.0.2.33", stage=1)
        last = dict(node, ip="192.0.2.34", stage=1, local=True)
        self.d.update(nodes=[a, b, last, first], clusters={"lab": dict(mode="coordinated", stage=2)})
        batches = c.stage_batches(self.d, self.d["nodes"])
        self.assertEqual(batches, [(1, [first]), (2, [a, b]), (9, [last])])
        self.assertEqual(w.stage_batches(self.d, self.d["nodes"]), batches)
        execute = self.stub(c, "dispatch_stage", side_effect=lambda cfg, members, readings: [(n["ip"], "ACCEPTED") for n in members])
        results = c.dispatch_scopes(self.d, self.d["nodes"], [])
        self.assertEqual([a for a, _ in results], [first["ip"], a["ip"], b["ip"], last["ip"]])
        self.assertEqual(execute.call_count, 3)
        self.d["clusters"]["lab"]["stage"] = 9
        with self.assertRaises(RuntimeError):
            c.validate_scopes(self.d)

    def test_topology_uses_configured_feeds_and_cluster_groups(self):
        a = dict(node, cluster="lab", ups_ips=[ups["ip"]], ups_policy="all")
        b = dict(node, ip="192.0.2.31", cluster="", local=True)
        s = dict(ups=[ups, dict(ups, ip="192.0.2.11")], nodes=[a, b],
                 clusters={"lab": dict(mode="coordinated")})
        self.assertEqual([u["ip"] for u in w.topology_feeds(s, a)], [ups["ip"]])
        plan = w.shutdown_preview(s)
        self.assertEqual([g["name"] for g in plan["coordinated"]], ["lab"])
        self.assertEqual(plan["controller"], [b])
        topology = w.power_topology(s)
        self.assertIn("Single UPS threshold", topology)
        self.assertIn("Any assigned UPS threshold", topology)
        all_topology = w.power_topology(dict(s, nodes=[dict(a, ups_ips=[], ups_policy="all"), b]))
        self.assertIn("All assigned UPS thresholds", all_topology)
        self.assertEqual(topology.count('data-topology-feed="'+ups["ip"]+'"'),2)
        self.assertEqual(topology.count('data-topology-feed="192.0.2.11"'),1)
        self.assertIn("Standalone", topology)
        self.assertIn("Controller", topology)
        self.assertIn('class="stage-preview"',w.render_shutdown_preview(s))
        self.assertIn("verified barrier", w.render_shutdown_preview(s))

    def test_delivery_classification_is_conservative(self):
        record = dict(delivery={"a": {}, "b": {}, "c": {}, "d": {}})
        c.record_delivery_results(record, [("a", "NOT SENT — capability or SSH unavailable"),
            ("b", "SENT — ACCEPTED — physical poweroff unverified"),
            ("c", "SENT — ACCEPTED"), ("c", "NOT SENT — inventory changed")])
        self.assertEqual([record["delivery"][a]["state"] for a in "abcd"],
                         ["readiness_failed", "accepted", "uncertain", "uncertain"])

    def test_scheduled_health_checks_no_power(self):
        verify = Mock(return_value="live")
        cluster = Mock(return_value=True)
        report = c.health_snapshot(self.d, verify, cluster, self.d["nodes"], c.parallel, lambda: 1)
        self.assertTrue(report["ok"])
        self.assertEqual(report["nodes"], {node["ip"]: "live"})
        self.assertNotIn("hostkey", str(report))
        c.ssh.assert_not_called()
        verify.return_value = "unverified"
        self.assertFalse(c.health_snapshot(self.d, verify, cluster, self.d["nodes"], c.parallel, lambda: 2)["ok"])
        self.assertFalse(c.health_snapshot(self.d, verify, cluster, [], c.parallel, lambda: 3)["ok"])

    def test_same_outage_retry_only_definitely_unsent_native_node(self):
        a = dict(node, enrollment_id="one")
        b = dict(node, ip="192.0.2.31", enrollment_id="two")
        self.d.update(protection=True, authorization="test", nodes=[a, b])
        replies = [[(a["ip"], "NOT SENT — capability or SSH unavailable"),
                    (b["ip"], "SEND ATTEMPTED — DELIVERY UNCONFIRMED")],
                   [(a["ip"], "SENT — ACCEPTED — physical poweroff unverified")]]
        send = self.stub(c, "live_dispatch", side_effect=replies)
        low = [(ups["ip"], dict(battery, battery_status=3))]
        for tick in (1, 20, 46, 100):
            c.automatic_step(self.d, c.read_state(), low, tick)
        self.assertEqual(send.call_count, 2)
        self.assertEqual([n["ip"] for n in send.call_args.args[0]["nodes"]], [a["ip"]])
        self.assertEqual(c.read_state()["sent"]["delivery"][a["ip"]]["attempt"], 2)

    def test_readiness_retry_identity_and_deadline(self):
        n = dict(node, enrollment_id="one")
        r = dict(clock_boot_id="boot", decision_at=10, delivery={
            n["ip"]: dict(state="readiness_failed", enrollment_id="one", attempt=1)})
        self.assertTrue(c.retryable_readiness(r, n, 55, "boot"))
        self.assertFalse(c.retryable_readiness(r, n, 54, "boot"))
        self.assertFalse(c.retryable_readiness(r, n, 191, "boot"))
        self.assertFalse(c.retryable_readiness(r, n, 55, "other"))
        self.assertFalse(c.retryable_readiness(r, dict(n, enrollment_id="new"), 55, "boot"))
        r["delivery"][n["ip"]]["state"] = "uncertain"
        self.assertFalse(c.retryable_readiness(r, n, 55, "boot"))

    def test_dependency_all_requires_every_feed(self):
        cfg = dict(self.d, ups_policy="all")
        state = dict(history={}, sent=None)
        low = dict(battery, battery_status=3)
        self.assertFalse(c.incident_step(cfg, state, [("a", low), ("b", None)], 1, "cluster"))
        self.assertFalse(c.incident_step(cfg, state, [("a", low), ("b", utility)], 2, "cluster"))
        self.assertEqual(len(c.incident_step(cfg, state, [("a", low), ("b", low)], 3, "cluster")), 2)

    def test_disarmed_shared_recovery_requires_fresh_samples(self):
        n = dict(node, enrollment_id="enrolled")
        cfg = dict(self.d, protection=False, nodes=[n], poll=5,
                   recovery_seconds=0)
        record = dict(state="accepted", recovered=False, enrollment_id="enrolled",
                      boot_id="boot", completed_mono=10, feeds=[ups["ip"]],
                      recovery_seconds=0, recovery=0)
        self.stub(c, "coordinator_read", return_value=record)
        self.stub(c, "coordinator_boot", return_value="boot")
        self.stub(c, "evidence_receipt", return_value=None)
        self.stub(c, "acquire_targets", return_value=[])
        self.stub(c, "release_targets")
        self.stub(c, "persist_json")
        readings = [(ups["ip"], utility)]
        # A slow collection (30 seconds) may return after the outage but
        # cannot count as the first fresh sample for a recovered latch.
        c.coordinator_recover(cfg, readings, 100, "epoch", 70)
        self.assertEqual(record["recovery"], 0)
        self.assertFalse(record["recovered"])
        c.coordinator_recover(cfg, readings, 105, "epoch", 104)
        self.assertEqual(record["recovery"], 1)
        self.assertFalse(record["recovered"])
        # An invalid collection breaks the existing recovery streak.
        c.coordinator_recover(cfg, readings, 110, "epoch", 111)
        self.assertEqual(record["recovery"], 0)
        self.assertFalse(record["recovered"])
        c.coordinator_recover(cfg, readings, 115, "epoch", 114)
        self.assertFalse(record["recovered"])
        c.coordinator_recover(cfg, readings, 120, "epoch", 119)
        self.assertTrue(record["recovered"])

    def test_stable_recovery_resets_on_unknown_and_gap(self):
        cfg = dict(self.d, recovery_seconds=10)
        state = dict(history={}, sent={"at": 1})
        for tick, reading in [(1, utility), (6, utility), (11, None), (16, utility), (21, utility)]:
            c.incident_step(cfg, state, [("a", reading)], tick, "cluster")
            self.assertIsNotNone(state["sent"])
        c.incident_step(cfg, state, [("a", utility)], 26, "cluster")
        self.assertIsNone(state["sent"])
        state["sent"] = True
        c.incident_step(cfg, state, [("a", utility)], 100, "cluster")
        self.assertTrue(state["sent"])

    def test_elapsed_battery_requires_fresh_continuous_samples(self):
        cfg = dict(self.d, max_battery_seconds=10)
        high = dict(battery, charge=90, runtime=60)
        history = {}
        for tick, reading in [(0, high), (5, high), (6, None), (10, high)]:
            self.assertFalse(c.evaluate(cfg, history, "a", reading, tick)[0])
        # The original confirmed start survives the bounded interruption.
        # The first fresh sample is insufficient; the second requalifies.
        self.assertEqual(history["a"]["battery_since"], 0)
        self.assertTrue(c.evaluate(cfg, history, "a", high, 15)[0])
        self.assertTrue(c.evaluate(cfg, history, "a", high, 20)[0])
        self.assertFalse(c.evaluate(cfg, history, "a", high, 100)[0])
        self.assertEqual(history["a"]["battery_since"], 100)

    def test_readiness_retries_then_only_one_power_request(self):
        self.stub(c, "guarded_power", return_value=(0, "PVEUPS_ACCEPTED_V1"))
        sleep = self.stub(c.time, "sleep")
        c.ssh.side_effect = [(255, ""), (255, ""), (0, c.CAPABILITY)]
        self.assertIn("ACCEPTED", c.deliver(node))
        self.assertEqual(c.ssh.call_count, 3)
        self.assertEqual(sleep.call_count, 2)
        c.guarded_power.assert_called_once()

    def test_readiness_failure_sends_no_power(self):
        power = self.stub(c, "guarded_power")
        self.stub(c.time, "sleep")
        c.ssh.side_effect = [(255, "")] * 3
        self.assertIn("NOT SENT", c.deliver(node))
        self.assertEqual(c.ssh.call_count, 3)
        power.assert_not_called()

    def test_clock_migration_keeps_delivery_latches(self):
        state = dict(sent=True, history={"a": {"last_battery": 123}}, node_scopes={"n": dict(sent=True, history={})})
        c.initialize_decision_clock(state, "boot")
        self.assertTrue(state["sent"])
        self.assertTrue(state["node_scopes"]["n"]["sent"])
        self.assertEqual(state["history"], {})

    def test_no_ambiguous_replay(self):
        self.stub(c, "guarded_power", side_effect=lambda n, a, **kw: c.ssh(n, c.POWER))
        c.ssh.side_effect = [(0, c.CAPABILITY), TimeoutError()]
        self.assertIn("UNCONFIRMED", c.deliver(node))
        self.assertEqual([call.args[1] for call in c.ssh.call_args_list], ["capabilities-v1", c.POWER])

    def test_manual_denial(self):
        fields = dict(review="yes", confirm="yes", ip=node["ip"], revision=self.d["revision"])
        self.d["nodes"][0]["hostkey"] = ""
        with self.assertRaises(ValueError):
            w.perform("manual_shutdown", fields)
        w.monitor_command.assert_not_called()
        self.d["nodes"][0]["hostkey"] = "pin"
        self.d["nodes"][0]["receiver"] = "legacy"
        w.monitor_command.return_value = "legacy"
        with self.assertRaisesRegex(ValueError, "No shutdown sent"):
            w.perform("manual_shutdown", fields)
        w.monitor_command.assert_called_once_with("web-test-node", node["ip"], timeout=40)

    def test_monitor_ups_only(self):
        (self.tmp / "config.json").write_text(json.dumps(self.d))
        self.stub(c, "read_ups", side_effect=TimeoutError())
        self.stub(c, "local_metrics_loop")
        self.stub(c.time, "sleep", side_effect=InterruptedError())
        with self.assertRaises(InterruptedError):
            c.monitor()
        self.assertIsNone(json.loads((self.tmp / "telemetry.json").read_text())["readings"][ups["ip"]])
        c.ssh.assert_not_called()

    def test_migration_history_default_and_explicit_preference(self):
        base = dict(ups=[ups.copy()], nodes=[node.copy()])
        self.assertEqual(m.migrate(base, True)["history_days"], 14)
        for days in (0, 7, 14, 90):
            self.assertEqual(m.migrate(dict(base, history_days=days), True)["history_days"], days)

    def test_update_preflight_requires_disarmed_fresh_utility(self):
        config = dict(self.d, generation="fixture", protection=False)
        now = c.time.time()
        def telemetry(reading=utility, at=now, generation="fixture"):
            w.monitor_command.return_value = json.dumps(dict(at=at, generation=generation, readings={ups["ip"]: reading}))
        telemetry()
        m.maintenance_preflight(c, w, config, True)
        for unsafe in (dict(config, protection=True), dict(config, authorization="old"), dict(config, monitor_mode="cluster")):
            with self.assertRaises(m.MaintenanceBlocked):
                m.maintenance_preflight(c, w, unsafe, True)
        for reading, at, generation in ((battery, now, "fixture"), (None, now, "fixture"),
                                         (utility, now - 1000, "fixture"), (utility, now, "old")):
            telemetry(reading, at, generation)
            with self.assertRaises(m.MaintenanceBlocked):
                m.maintenance_preflight(c, w, config, True)
        telemetry()
        with self.assertRaises(m.MaintenanceBlocked):
            m.maintenance_preflight(c, w, config, False)
        locks = c.acquire_targets([node])
        try:
            with self.assertRaises(m.MaintenanceBlocked):
                m.maintenance_preflight(c, w, config, True)
        finally:
            c.release_targets(locks)

    def test_update_rollback(self):
        file = self.tmp / "app"
        file.write_text("previous")
        self.stub(m, "checked", return_value=file.stat())
        self.stub(c, "put", side_effect=lambda p, v, *a: p.write_text(v))
        backup = self.tmp / "private"
        backup.mkdir()
        recover = Mock()
        with self.assertRaises(RuntimeError):
            m.transaction(c, {file: "next"}, backup, Mock(side_effect=RuntimeError()), recover)
        self.assertEqual(file.read_text(), "previous")
        self.assertEqual((backup / "app").read_text(), "previous")
        recover.assert_called_once()

    def test_repair_missing_managed_file(self):
        file = self.tmp / "app"
        backup = self.tmp / "private"
        backup.mkdir()
        self.stub(c, "put", side_effect=lambda p, v, *a: p.write_text(v))
        recover = Mock()
        with self.assertRaises(FileNotFoundError):
            m.transaction(c, {file: "next"}, backup, Mock(), recover)
        with self.assertRaises(RuntimeError):
            m.transaction(c, {file: "next"}, backup, Mock(side_effect=RuntimeError()), recover,
                          {file: (0o755, 0)})
        self.assertFalse(file.exists())
        recover.assert_called_once()
        m.transaction(c, {file: "next"}, backup, Mock(), recover, {file: (0o755, 0)})
        self.assertEqual(file.read_text(), "next")

    def test_install_rollback(self):
        file = self.tmp / "new"
        file.touch()
        directory = self.tmp / "config"
        directory.mkdir()
        c.sp.run.side_effect = None
        c.rollback_install([file], [file], [directory], {})
        self.assertFalse(file.exists() or directory.exists())
        self.assertIn("daemon-reload", str(c.sp.run.call_args_list))


if __name__ == "__main__":
    unittest.main(verbosity=2)
