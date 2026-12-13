#!/bin/bash
set -euo pipefail
clear 2>/dev/null || true
sudo /usr/bin/python3 -I - <<'PY'
import hashlib
import json
import subprocess as sp
from pathlib import Path

cfg=Path('/etc/pveups/config.json')
before=cfg.read_bytes()
d=json.loads(before)
u=next((x for x in d['ups'] if x['ip']=='192.168.205.18'),None)
if u is None: raise SystemExit('Eaton not in saved configuration.')
if u['version']!='3': raise SystemExit('Expected saved SNMPv3 profile.')
print('===== INSTALLED VERSION =====',flush=True)
print(Path('/etc/pveups/.managed').read_text().strip(),flush=True)
print('Saved algorithms:',u.get('auth'),u.get('privacy','AES'),flush=True)
profile=dict(u,auth='MD5',privacy='DES')
secrets=[u.get(k,'') for k in ('authpass','privpass','community')]
def safe(s):
    for v in secrets:
        if v: s=s.replace(v,'[redacted]')
    return s
def test(title,user,command,data,timeout=100):
    print('\n===== '+title+' =====',flush=True)
    try:
        p=sp.run(['runuser','-u',user,'--','/usr/bin/python3','-I',*command],input=json.dumps(data),text=True,capture_output=True,timeout=timeout)
        print('Exit:',p.returncode,flush=True)
        print(safe((p.stdout+'\n'+p.stderr).strip())[:4000],flush=True)
        return p.returncode==0
    except sp.TimeoutExpired:
        print('TIMEOUT',flush=True); return False
test('INSTALLED CORE PROBE','pveups-monitor',['/usr/local/libexec/pveups.py','web-probe-ups'],profile)
fields={'ip':u['ip'],'name':u.get('name') or 'Eaton','version':'3','auth':'MD5','privacy':'DES','user':'','authpass':'','privpass':'','probe':'yes'}
code="""import importlib.util,json,sys
spec=importlib.util.spec_from_file_location('web','/usr/local/libexec/pveups-web.py')
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
try:
    print(w.rpc('save_ups',json.load(sys.stdin)))
except Exception as e:
    print(type(e).__name__+': '+str(e))
    sys.exit(1)
"""
# Never call save_ups on a build that does not recognize the probe field.
# The root-owned source is inspected before the read-only broker request.
source=Path('/usr/local/libexec/pveups-web.py').read_text()
if "if f.get('probe')=='yes': return local_probe(d,u)" in source:
    test('ACTUAL WEB BROKER PROBE','pveups-web',['-c',code],fields)
else:
    print('Broker probe skipped: installed source does not match known read-only probe dispatch.')
print('\n===== CONFIGURATION INTEGRITY =====')
print('Unchanged:',cfg.read_bytes()==before)
print('No shutdown or save requested.')
PY
