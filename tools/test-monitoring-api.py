"""Local API contract checks with no actual controller or power operation."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

w=runpy.run_path("src/pveups-web.py")
token="a"*64

class API(unittest.TestCase):
    def test_projection_removes_sensitive_and_stale_data(self):
        now=1000
        data=dict(ups=[dict(ip="192.0.2.1",name="UPS",authpass="never")],monitor=True,poll=5,protection=True,firewall=True,
                  telemetry=dict(at=999,readings={"192.0.2.1":dict(source=5,battery_status=2,seconds=3,runtime=30,charge=80,extra="secret")},
                                 manual_operation={"result":"secret"}),manual_job={"fields":"secret"})
        out=w["monitoring_api_view"](data,now)
        self.assertEqual(out["devices"][0]["reading"]["runtime"],30)
        self.assertNotIn("secret",json.dumps(out))
        self.assertNotIn("never",json.dumps(out))
        self.assertIsNone(w["monitoring_api_view"](data,now+30)["devices"][0]["reading"])
        data["telemetry"]["readings"]["192.0.2.1"]["source"]=1
        self.assertIsNone(w["monitoring_api_view"](data,now)["devices"][0]["reading"])

    def test_token_file_and_https_scope(self):
        g=w["monitoring_authorized"].__globals__
        auth=w["password_record"]("test-only-password")
        record=dict(schema=1,digest=hashlib.sha256(token.encode()).hexdigest(),admin_epoch=w["monitoring_admin_epoch"](auth))
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            f=root/"token";f.write_text(json.dumps(record));f.chmod(0o640)
            self.assertEqual(w["read_monitoring_token"](f,os.geteuid(),os.getegid()),record)
            f.chmod(0o644)
            with self.assertRaises(ValueError):
                w["read_monitoring_token"](f,os.geteuid(),os.getegid())
            key=root/"key";cert=root/"cert"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost","-keyout",str(key),"-out",str(cert)],check=True,capture_output=True)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
            calls=[]
            def rpc(action,fields=None,timeout=380):
                calls.append(action)
                self.assertEqual(action,"telemetry")
                self.assertEqual(timeout,15)
                return dict(ups=[],monitor=True,poll=5,firewall=True,protection=False,telemetry={"at":time.time()})
            with patch.dict(g,auth_record=lambda:auth,monitoring_token_record=lambda:record,rpc=rpc):
                with w["Server"](("127.0.0.1",0),w["Handler"],ctx,dict(bind="127.0.0.1",clients="127.0.0.1/32")) as server:
                    port=server.server_address[1]
                    with patch.dict(g,PORT=port):
                        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
                        def request(path,headers=None):
                            c=http.client.HTTPSConnection("127.0.0.1",port,context=ssl._create_unverified_context(),timeout=5)
                            try:
                                c.request("GET",path,headers=headers or {})
                                r=c.getresponse()
                                return r.status,dict(r.getheaders()),r.read()
                            finally:
                                c.close()
                        try:
                            self.assertEqual(request("/api/v1/status")[0],401)
                            self.assertEqual(request("/api/v1/status",{"Authorization":"Bearer "+"b"*64})[0],401)
                            headers={"Authorization":"Bearer "+token}
                            status,h,raw=request("/api/v1/status",headers)
                            self.assertEqual(status,200)
                            self.assertEqual(h["Content-Type"],"application/json; charset=utf-8")
                            self.assertNotIn("Set-Cookie",h)
                            self.assertEqual(json.loads(raw)["schema"],1)
                            self.assertEqual(request("/api/v1/status",headers)[0],429)
                            self.assertEqual(request("/pveups-local-telemetry",headers)[0],401)
                            self.assertEqual(calls,["telemetry"])
                        finally:
                            server.shutdown();thread.join()
            with patch.dict(g,auth_record=lambda:w["password_record"]("different-password"),monitoring_token_record=lambda:record):
                self.assertFalse(w["monitoring_authorized"](["Bearer "+token]))

if __name__=="__main__":
    unittest.main(verbosity=2)
