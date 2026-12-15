"""Candidate host shell/client contracts; no real sudo or shutdown."""
import importlib.util
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

def load(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

client=load("src/pveups_modules/receiver_client.py","client")
host=load("tools/build-receiver-v2.py","host")
protocol=load("src/pveups_modules/receiver_protocol.py","protocol")

class IntegrationTests(unittest.TestCase):
    def test_wire_expiry_clock_and_ack(self):
        n=dict(receiver_protocol=2)
        wire=client.power_wire(n,"guest-stop-v1",deadline=120,clock=lambda:100,monotonic=lambda:110,token=lambda size:"a"*32)
        self.assertEqual(protocol.parse_request(wire,100)["expires"],105)
        self.assertIsNone(client.power_wire(n,"guest-stop-v1",deadline=115,clock=lambda:100,monotonic=lambda:110))
        self.assertTrue(client.v2_capability(n,lambda n,c:(0,"PVEUPS_CAP_GRACEFUL_V2 100"),clock=lambda:100))
        self.assertFalse(client.v2_capability(n,lambda n,c:(0,"PVEUPS_CAP_GRACEFUL_V2 80"),clock=lambda:100))
        self.assertFalse(client.v2_capability(n,lambda n,c:(0,"PVEUPS_CAP_GRACEFUL_V1"),clock=lambda:100))
        self.assertFalse(client.accepted_power(n,(0,"PVEUPS_ACCEPTED_V1")))

    def test_generated_host_is_closed_and_no_old_power_command(self):
        files=host.artifacts()
        shell=files["pveups-receiver"]
        sudo=files["pveups-v2.sudoers"]
        self.assertIn(host.HELPER+' ""',sudo)
        self.assertNotIn("/usr/bin/systemctl poweroff",sudo)
        self.assertNotIn("/usr/bin/systemd-run",sudo)
        self.assertNotIn("pveups-poweroff-v1",shell)
        self.assertNotIn("guest-stop-v1",shell)
        subprocess.run(["/bin/sh","-n"],input=shell,text=True,check=True)
        # Substitute fake local executables in a disposable test directory.
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            fake=root/"sudo"
            fake.write_text("#!/bin/sh\ncase \"$1 $2\" in '-n -l') exit 0;; esac\ncat\n")
            fake.chmod(0o700)
            script=root/"shell"
            script.write_text(shell.replace("/usr/bin/sudo",str(fake)).replace("/usr/bin/logger","/bin/true"))
            def call(command):
                return subprocess.run(["/bin/sh",str(script),"-c","pveups-receiver"],
                    env=dict(os.environ,SSH_ORIGINAL_COMMAND=command),text=True,capture_output=True,timeout=5)
            for command in ("pveups-poweroff-v1","guest-stop-v1","capabilities-v1","reboot",""):
                result=call(command)
                self.assertEqual((result.returncode,result.stdout.strip()),(126,"PVEUPS_REJECTED"))
            result=call("capabilities-v2")
            self.assertRegex(result.stdout,r"^PVEUPS_CAP_GRACEFUL_V2 [0-9]+\n$")
            wire="pveups-v2 poweroff "+"a"*32+" 100 115"
            self.assertEqual(call(wire).stdout,wire)

    def test_actual_controller_transport_protocol_gating(self):
        from unittest.mock import patch, Mock
        core=load("src/pveups.py","transport_core")
        v1=dict(ip="192.0.2.2", receiver_protocol=1)
        v2=dict(v1, receiver_protocol=2)
        wire=client.power_wire(v2,"pveups-poweroff-v1",clock=lambda:100,token=lambda size:"a"*32)
        guest=client.power_wire(v2,"guest-stop-v1",clock=lambda:100,token=lambda size:"b"*32)
        with patch.object(core.sp,"run",return_value=Mock(returncode=0,stdout="PVEUPS_V2_ACCEPTED\n")) as runner:
            for command in ("capabilities-v2",wire,guest,"capabilities-v1"):
                self.assertEqual(core.ssh(v2,command),(0,"PVEUPS_V2_ACCEPTED"))
                args=runner.call_args.args[0]
                self.assertEqual(args[-1],command)
                self.assertIn("StrictHostKeyChecking=yes",args)
                self.assertEqual(runner.call_args.kwargs["timeout"],8)
            for node, command in ((v1,wire),(v1,"capabilities-v2"),(v2,"pveups-poweroff-v1"),
                                  (v2,"guest-stop-v1"),(v2,wire+"; reboot"),
                                  (v2,wire.replace("100 115","100 140"))):
                runner.reset_mock()
                with self.assertRaises(RuntimeError):
                    core.ssh(node,command)
                runner.assert_not_called()
            self.assertEqual(core.ssh(v1,"pveups-poweroff-v1"),(0,"PVEUPS_V2_ACCEPTED"))

    def test_power_attempt_diagnostics_never_authorize_retry(self):
        core=load("src/pveups.py","delivery_core")
        n=dict(ip="192.0.2.2",receiver_protocol=2)
        for result,expected in (
            ((0,"PVEUPS_V2_BUSY"),"request lock busy"),
            ((0,"PVEUPS_V2_UNCERTAIN"),"uncertain outcome"),
            ((1,"PVEUPS_V2_REFUSED"),"receiver rejected request"),
            ((255,""),"transport failed"),
            ((0,"arbitrary private remote output"),"verify independently"),
        ):
            with self.subTest(result=result):
                calls=[]
                def send(node,auth):
                    calls.append(node)
                    return result
                message=core.deliver_once(n,None,lambda node:True,send)
                self.assertIn(expected,message)
                self.assertIn("no automatic retry",message)
                self.assertNotIn("arbitrary private remote output",message)
                self.assertEqual(core.delivery_status(message),"uncertain")
                self.assertEqual(len(calls),1)
        self.assertEqual(core.delivery_status(core.deliver_once(
            n,None,lambda node:True,lambda node,auth:"deadline")),"expired")
        self.assertEqual(core.delivery_status(core.deliver_once(
            n,None,lambda node:True,lambda node,auth:(0,"PVEUPS_V2_ACCEPTED"))),"accepted")

    def test_v2_transport_exception_is_not_readiness(self):
        def broken(*args):
            raise OSError("mock")
        self.assertFalse(client.v2_capability(dict(receiver_protocol=2),broken,clock=lambda:100))

if __name__=="__main__":
    unittest.main(verbosity=2)
