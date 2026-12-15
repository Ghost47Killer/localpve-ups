"""Offline key rotation tests; temporary files only."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import Mock

r=runpy.run_path("tools/rotate-signing-key.py")
p=runpy.run_path("tools/provision-optional.py")
v=runpy.run_path("updates/verify-release.py")

class Rotation(unittest.TestCase):
    def test_dual_signature_sequence_and_interrupted_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            keys=[]
            for name in ("old","new"):
                private=root/(name+".key")
                subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(private)],check=True,capture_output=True)
                public=subprocess.check_output(["openssl","pkey","-in",str(private),"-pubout"])
                keys.append((private,public))
            old,new=keys[0][1],keys[1][1]
            previous=p["trust_state"]("development","1.0.3","a"*40,7)
            data=dict(schema=1,kind="pveups-ed25519-rotation",channel="development",version="1.0.3",commit="a"*40,
                      previous_sequence=7,sequence=8,old_key_sha256=r["digest"](old),new_key_sha256=r["digest"](new))
            raw=r["encode"](data)
            manifest=root/"manifest";manifest.write_bytes(raw)
            sigs=[subprocess.check_output(["openssl","pkeyutl","-sign","-rawin","-inkey",str(private),"-in",str(manifest)]) for private,_ in keys]
            plan=r["rotation_plan"](p,v,raw,old,new,*sigs)
            with self.assertRaises(RuntimeError):
                r["rotation_plan"](p,v,raw,old,new,sigs[0],sigs[0])
            cfg=root/"cfg";cfg.mkdir()
            def put(path,value,mode):
                path.write_text(value);path.chmod(mode)
            for name,value in ((".managed","1.0.3"),(".revision","a"*40),(".signed-release.json",r["encode"](previous).decode()),("update-signing-public.pem",old.decode())):
                put(cfg/name,value,0o600)
            def exact(path,value,mode):
                if path.read_bytes()!=value or path.stat().st_mode&0o777!=mode:
                    raise ValueError("drift")
            core=Mock()
            def interrupted(path,value,mode):
                if path.name==".signed-release.json":
                    raise RuntimeError("interrupted")
                put(path,value,mode)
            core.put.side_effect=interrupted
            policy=dict(p,CFG=cfg,read_regular=lambda path,**_:path.read_bytes(),exact_provision_file=exact)
            with self.assertRaises(RuntimeError):
                r["apply"](policy,core,plan,old,new)
            self.assertTrue((cfg/".signed-provision.json").exists())
            self.assertEqual((cfg/"update-signing-public.pem").read_bytes(),new)
            core.put.side_effect=put
            with self.assertRaises(ValueError):
                r["apply"](policy,core,plan,old,new)
            r["apply"](policy,core,plan,old,new,resume=True)
            self.assertFalse((cfg/".signed-provision.json").exists())
            self.assertEqual(json.loads((cfg/".signed-release.json").read_bytes())["sequence"],8)
            with self.assertRaises(ValueError):
                r["apply"](policy,core,plan,old,new)

if __name__=="__main__":
    unittest.main(verbosity=2)
