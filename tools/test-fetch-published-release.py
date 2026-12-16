"""Published signed release discovery with actual ephemeral Ed25519 signatures."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

f = runpy.run_path("updates/fetch-published-release.py")
v = runpy.run_path("updates/verify-release.py")
COMMIT, OLD, PUB, MAIN = "a"*40, "b"*40, "c"*40, "d"*40
RUN = 42
CURRENT = dict(schema=1, channel="production", version="1.0.4", commit=OLD, sequence=5)


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.private = root / "private.pem"
        public = root / "public.pem"
        subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(cls.private)],check=True,capture_output=True)
        subprocess.run(["openssl","pkey","-in",str(cls.private),"-pubout","-out",str(public)],check=True,capture_output=True)
        cls.key = public.read_bytes()
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
    def sign(self):
        root = Path(self.tmp.name)
        raw = json.dumps(self.meta,sort_keys=True).encode()
        path, sig = root/"manifest",root/"sig"
        path.write_bytes(raw)
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(self.private),"-rawin","-in",str(path),"-out",str(sig)],
                       check=True,capture_output=True)
        self.urls[f["endpoint"]("manifest",PUB,"production","release-manifest.json")]=raw
        self.urls[f["endpoint"]("manifest",PUB,"production","release-manifest.sig")]=sig.read_bytes()
    def put_json(self,kind,parts,data):
        self.urls[f["endpoint"](kind,*parts)]=json.dumps(data).encode()
    def setUp(self):
        self.urls={}
        self.calls=[]
        self.files={name: ("fixture "+name).encode() for name in v["PAYLOADS"]}
        self.meta=dict(schema=1,channel="production",version="1.0.5",commit=COMMIT,run_id=RUN,sequence=6,
                       payloads={name:hashlib.sha256(raw).hexdigest() for name,raw in self.files.items()})
        for name,raw in self.files.items():
            self.urls[f["endpoint"]("payload",COMMIT,name)]=raw
        self.put_json("head",("signed-releases",),dict(ref="refs/heads/signed-releases",object={"sha":PUB}))
        self.put_json("head",("main",),dict(ref="refs/heads/main",object={"sha":COMMIT}))
        self.put_json("pin",(COMMIT,),dict(version="1.0.5",commit=COMMIT,run_id=RUN))
        for old,new in ((COMMIT,MAIN),(OLD,COMMIT)):
            self.put_json("compare",(old,new),dict(status="ahead",base_commit={"sha":old},merge_base_commit={"sha":old}))
        self.ci=dict(id=RUN,head_sha=COMMIT,status="completed",conclusion="success",event="push",
                     head_branch="main",path=".github/workflows/lab-regression.yml",name="PVEUPS regression checks",
                     repository={"full_name":"Ghost47Killer/localpve-ups"})
        self.put_json("ci",(str(RUN),),self.ci)
        self.put_json("runs",(COMMIT,),dict(workflow_runs=[self.ci]))
        self.sign()
    def fetch(self,url,limit):
        self.calls.append(url)
        raw=self.urls[url]
        self.assertLessEqual(len(raw),limit)
        return raw
    def discover(self):
        return f["discover_candidate"](v,CURRENT,self.key,self.fetch)
    def test_complete_signed_candidate(self):
        self.put_json("head",("main",),dict(ref="refs/heads/main",object={"sha":MAIN}))
        self.put_json("pin",(MAIN,),dict(version="1.0.5",commit=COMMIT,run_id=RUN))
        meta,ci,files=self.discover()
        self.assertEqual(meta,self.meta)
        self.assertEqual(ci,self.ci)
        with tempfile.TemporaryDirectory() as td:
            output=Path(td)/"candidate"
            f["write_candidate"](v,output,files,ci)
            key=Path(td)/"public.pem";key.write_bytes(self.key)
            self.assertEqual(v["verify_bundle"](output,key,"production",5,COMMIT,RUN,owner=output.stat().st_uid),meta)
            self.assertEqual(json.loads((output/"trusted-ci.json").read_text()),ci)
            with self.assertRaises(FileExistsError):
                f["write_candidate"](v,output,files,ci)
    def test_untrusted_manifest_stops_before_ci_and_payload(self):
        url=f["endpoint"]("manifest",PUB,"production","release-manifest.sig")
        self.urls[url]=b"x"*64
        with self.assertRaises(RuntimeError): self.discover()
        self.assertEqual(len(self.calls),3)
    def test_stale_sequence_and_version(self):
        self.meta["sequence"]=5;self.sign()
        with self.assertRaises(RuntimeError): self.discover()
        self.meta["sequence"]=6;self.meta["version"]="1.0.2";self.sign()
        with self.assertRaises(ValueError): self.discover()
    def test_divergence_and_latest_failed(self):
        self.put_json("compare",(OLD,COMMIT),dict(status="diverged",base_commit={"sha":OLD},merge_base_commit={"sha":OLD}))
        with self.assertRaises(ValueError): self.discover()
        self.put_json("compare",(OLD,COMMIT),dict(status="ahead",base_commit={"sha":OLD},merge_base_commit={"sha":OLD}))
        self.put_json("runs",(COMMIT,),dict(workflow_runs=[self.ci,dict(self.ci,id=RUN+1,conclusion="failure")]))
        with self.assertRaises(RuntimeError): self.discover()
    def test_only_approved_payload_is_eligible(self):
        self.put_json("pin",(MAIN,),dict(version="1.0.5",commit=MAIN,run_id=RUN))
        self.put_json("head",("main",),dict(ref="refs/heads/main",object={"sha":MAIN}))
        with self.assertRaisesRegex(ValueError, "Current main"):
            self.discover()
        self.assertFalse(any("/"+COMMIT+"/src/" in url for url in self.calls))

    def test_main_moves_during_download(self):
        original = self.fetch
        count = 0
        def moving_fetch(url, limit):
            nonlocal count
            if url == f["endpoint"]("head","main"):
                count += 1
                if count == 2:
                    self.put_json("head",("main",),dict(ref="refs/heads/main",object={"sha":MAIN}))
            return original(url,limit)
        with self.assertRaisesRegex(ValueError, "Main changed"):
            f["discover_candidate"](v,CURRENT,self.key,moving_fetch)

    def test_payload_tampering_and_fixed_urls(self):
        self.urls[f["endpoint"]("payload",COMMIT,"src/pveups.py")]=b"tampered"
        with self.assertRaises(ValueError): self.discover()
        for args in (("payload",COMMIT,"../evil"),("head","other"),("manifest",PUB,"other","release-manifest.sig")):
            with self.assertRaises(ValueError): f["endpoint"](*args)


if __name__=="__main__":
    unittest.main()
