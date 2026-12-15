"""Offline provisioning policy checks. Never modifies the host."""
import importlib.util
import hashlib
from unittest.mock import patch, Mock
import json
import os
from pathlib import Path
import tempfile
import unittest


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


p = load("tools/provision-optional.py", "provision")
a = load("src/pveups-notify.py", "agent")


class ProvisionTests(unittest.TestCase):
    def test_egress_derived_only_from_enabled_valid_destinations(self):
        config = dict(id="hook", enabled=True, type="webhook", address="192.0.2.50",
                      hostname="hook.example.test", port=443, path="/event")
        dests = a.validate_destinations([config, dict(config, id="off", enabled=False, address="192.0.2.51")])
        self.assertEqual(p.egress_entries(a, dests, set()), [dict(address="192.0.2.50", port=443)])
        with self.assertRaises(ValueError):
            p.egress_entries(a, dests, {"192.0.2.50"})

    def test_trust_baseline_rejects_invalid_state(self):
        self.assertEqual(p.trust_state("development", "1.0.2", "a"*40, 3)["sequence"], 3)
        for args in (("bad", "1.0.2", "a"*40, 3), ("development", "0.5.4", "a"*40, 3),
                     ("development", "1.0.2", "bad", 3), ("development", "1.0.2", "a"*40, -1),
                     ("development", "1.0.2", "a"*40, True)):
            with self.subTest(args=args), self.assertRaises(RuntimeError):
                p.trust_state(*args)

    def test_bootstrap_transition_is_exact_and_idempotent(self):
        old=b"reviewed predecessor"
        new=b"reviewed successor"
        with patch.object(p,"LEGACY_BOOTSTRAP_SHA",hashlib.sha256(old).hexdigest()):
            self.assertTrue(p.bootstrap_transition(old,new))
            self.assertFalse(p.bootstrap_transition(new,new))
            with self.assertRaises(RuntimeError):
                p.bootstrap_transition(b"modified predecessor",new)

    def test_initial_provision_resume_preserves_identity(self):
        # Real temporary files, inert service operations; no privileged writes.
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            cfg=root/"cfg"; cfg.mkdir()
            units=root/"units"; units.mkdir()
            state=root/"maintenance"
            marker=cfg/".signed-provision.json"
            unit=units/"pveups-browser-update.service"
            files={cfg/".signed-release.json":(b"baseline",0o600),
                   cfg/"update-signing-public.pem":(b"public",0o600),
                   unit:(b"unit",0o644)}
            baseline=p.trust_state("development","1.0.3","a"*40,3)
            core=Mock()
            def put(path,value,mode):
                path.write_text(value)
                path.chmod(mode)
            core.put.side_effect=put
            def exact(path,raw,mode):
                if path.read_bytes()!=raw or path.stat().st_mode&0o777!=mode:
                    raise RuntimeError("drift")
            def private(path):
                path.mkdir(mode=0o700,exist_ok=True)
            service=Mock(stdout="FragmentPath="+str(unit)+"\nDropInPaths=\nNeedDaemonReload=no\n")
            with patch.multiple(p,CFG=cfg,MSTATE=state,UNITS=units), \
                 patch.object(p,"exact_provision_file",side_effect=exact), \
                 patch.object(p,"private_directory",side_effect=private), \
                 patch.object(p,"run",side_effect=RuntimeError("interrupted")):
                with self.assertRaises(RuntimeError):
                    p.resume_browser_provision(core,baseline,files)
            self.assertTrue(marker.exists())
            self.assertEqual((cfg/".signed-release.json").read_bytes(),b"baseline")
            with patch.multiple(p,CFG=cfg,MSTATE=state,UNITS=units), \
                 patch.object(p,"exact_provision_file",side_effect=exact), \
                 patch.object(p,"private_directory",side_effect=private), \
                 patch.object(p,"run",return_value=service):
                with self.assertRaises(RuntimeError):
                    p.resume_browser_provision(core,dict(baseline,sequence=4),files,resume=True)
                with self.assertRaises(RuntimeError):
                    p.resume_browser_provision(core,baseline,files)
                (cfg/"update-signing-public.pem").unlink()
                p.resume_browser_provision(core,baseline,files,resume=True)
                self.assertFalse(marker.exists())
                self.assertEqual((cfg/"update-signing-public.pem").read_bytes(),b"public")
                with self.assertRaises(RuntimeError):
                    p.resume_browser_provision(core,baseline,files,resume=True)

    def test_manual_worker_remove_preserves_evidence_and_resumes_reload(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            unit = root / "pveups-manual-worker.service"
            unit.write_text("reviewed unit")
            web = Mock(MANUAL_WORKER_SERVICE=unit.name, MANUAL_WORKER_UNIT="reviewed unit")
            evidence = root / "job.json"
            evidence.write_text("retained")
            with patch.multiple(p, UNITS=root), \
                 patch.object(p, "worker_review", return_value=(web, unit)), \
                 patch.object(p, "exact_provision_file"), \
                 patch.object(p, "worker_unit_state", return_value="loaded"), \
                 patch.object(p, "run", side_effect=RuntimeError("reload interrupted")):
                with self.assertRaises(RuntimeError):
                    p.manual_worker_remove(Mock())
            self.assertFalse(unit.exists())
            self.assertEqual(evidence.read_text(), "retained")
            with patch.multiple(p, UNITS=root), \
                 patch.object(p, "worker_review", return_value=(web, unit)), \
                 patch.object(p, "worker_unit_state", side_effect=["stale","absent"]), \
                 patch.object(p, "run"):
                p.manual_worker_remove(Mock())
            self.assertEqual(evidence.read_text(), "retained")

    def test_worker_unit_state_refuses_busy_and_overridden(self):
        unit = Path("/etc/systemd/system/pveups-manual-worker.service")
        web = Mock(MANUAL_WORKER_SERVICE=unit.name)
        fields = dict(LoadState="loaded", ActiveState="inactive", SubState="dead",
                      Job="", FragmentPath=str(unit), DropInPaths="", NeedDaemonReload="no")
        def result(values):
            return Mock(returncode=0, stdout="\n".join(k+"="+v for k,v in values.items()))
        with patch.object(p, "run", return_value=result(fields)):
            self.assertEqual(p.worker_unit_state(web, unit), "loaded")
        for change in (dict(Job="42"), dict(ActiveState="activating"), dict(DropInPaths="/bad"),
                       dict(FragmentPath="/other"), dict(SubState="running")):
            with patch.object(p, "run", return_value=result(dict(fields, **change))), self.assertRaises(RuntimeError):
                p.worker_unit_state(web, unit)

    def test_worker_review_refuses_pending_authorization(self):
        for state in ("queued","running","uncertain"):
            web=Mock()
            web.read_manual_job.return_value={"state":state}
            with patch.object(p,"current_config",return_value={"protection":False}), \
                 patch.object(p,"read_regular",return_value=b"matching"), \
                 patch.object(p,"load",return_value=web), self.assertRaises(RuntimeError):
                p.worker_review()

    def test_notification_remove_revokes_before_unlink_and_keeps_queue(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            config=root/"cfg"; config.mkdir()
            units=root/"units"; units.mkdir()
            unit=units/"pveups-notify.socket"; unit.write_bytes(b"unit")
            script=root/"sender.py"; script.write_bytes(b"sender")
            queue=root/"queue.json"; queue.write_bytes(b"evidence")
            mark=config/".managed"; mark.write_bytes(b"pveups-notify-v1\n")
            core=Mock()
            def put(path,value,mode):
                path.write_text(value)
            core.put.side_effect=put
            def firewall(_):
                self.assertEqual((config/"egress.json").read_text(),"[]\n")
                self.assertTrue(unit.exists() and script.exists())
            core.firewall_apply_config.side_effect=firewall
            with patch.multiple(p,NCFG=config,MARK=mark,UNITS=units), \
                 patch.object(p,"current_config",return_value={"protection":False}), \
                 patch.object(p,"read_regular",return_value=b"pveups-notify-v1\n"), \
                 patch.object(p.pwd,"getpwnam",return_value=Mock(pw_uid=100,pw_shell="/usr/sbin/nologin")), \
                 patch.object(p,"private_directory"), \
                 patch.object(p,"notification_artifacts",return_value={unit:b"unit",script:b"sender"}), \
                 patch.object(p,"exact_provision_file"), \
                 patch.object(p,"notification_unit_state",side_effect=["busy","busy","idle","absent"]), \
                 patch.object(p,"run"):
                p.notification_remove(core)
            self.assertFalse(unit.exists() or script.exists())
            self.assertEqual(queue.read_bytes(),b"evidence")
            self.assertTrue(mark.exists())

    def test_source_symlink_and_oversize_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            target = root / "source"
            target.write_bytes(b"data")
            self.assertEqual(p.read_regular(target), b"data")
            (root / "link").symlink_to(target)
            with self.assertRaises(OSError):
                p.read_regular(root / "link")
            with self.assertRaises(RuntimeError):
                p.read_regular(target, limit=1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
