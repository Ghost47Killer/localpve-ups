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

if __name__=="__main__":
    unittest.main(verbosity=2)
