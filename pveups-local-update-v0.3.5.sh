#!/bin/bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
clear 2>/dev/null || true
if [[ $EUID == 0 ]]; then
    echo 'Run from your normal Debian administrator account, without sudo before bash.' >&2
    exit 1
fi
if [[ -e /usr/bin/pveversion ]] || ! /usr/bin/systemd-detect-virt --vm --quiet; then
    echo 'This updater is for the dedicated Debian VM, never a Proxmox host.' >&2
    exit 1
fi
sudo -v
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cat > "$work/update.py" <<'PVEUPS_LOCAL_UPDATE_PY'
#!/usr/bin/env python3
"""Dedicated browser SNMP test for PVEUPS 0.3.4."""
import ast
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess as sp
import sys
import tempfile
import time
from unittest import mock

VERSION = '0.3.5-local-lab-web'
BASE = '0.3.4-local-lab-web'
CORE = Path('/usr/local/libexec/pveups.py')
WEB = Path('/usr/local/libexec/pveups-web.py')
CFG = Path('/etc/pveups/config.json')
MARK = Path('/etc/pveups/.managed')
SETTINGS = Path('/etc/pveups-web/settings.json')


def require(cond, message):
    if not cond: raise RuntimeError(message)

def once(s, old, new):
    require(s.count(old)==1, 'Unexpected local code anchor: '+old[:100])
    return s.replace(old,new,1)

def find_func(s,name,cls=None):
    t=ast.parse(s)
    if cls:
        classes=[x for x in t.body if isinstance(x,ast.ClassDef) and x.name==cls]
        require(len(classes)==1,'Expected class '+cls)
        t=classes[0]
    nodes=[x for x in t.body if isinstance(x,ast.FunctionDef) and x.name==name]
    require(len(nodes)==1,'Expected function '+name)
    n=nodes[0]
    return n, ''.join(s.splitlines(keepends=True)[n.lineno-1:n.end_lineno])

def change_func(s,name,change,cls=None):
    n,old=find_func(s,name,cls)
    lines=s.splitlines(keepends=True)
    new=change(old)
    require(new!=old,'No change to '+name)
    return ''.join(lines[:n.lineno-1])+new.rstrip('\n')+'\n'+''.join(lines[n.end_lineno:])

def patch_core(s):
    return once(s,"VERSION='"+BASE+"'","VERSION='"+VERSION+"'")

def patch_web(s):
    def post(t):
        t=once(t,"if self.path!='/action': return self.send('Not found',404)","if self.path not in ('/action','/probe'): return self.send('Not found',404)")
        return once(t,"        action=f.pop('action','')",'''        action=f.pop('action','')
        # A probe endpoint is read-only; never dispatch an arbitrary form action.
        if self.path=='/probe' or (action=='save_ups' and f.get('probe')=='yes'):
            if action!='save_ups': return self.send('Invalid UPS test action.',400)
            f['probe']='yes'
            try:
                result=local_probe_rpc(f)
                return self.send(str(result),plain=True)
            except (ValueError,OSError,KeyError) as e:
                # Only broker-defined validation/diagnostic messages are returned.
                message=str(e) if isinstance(e,ValueError) else 'Local maintenance service unavailable.'
                return self.send(message,422,plain=True)''')
    s=change_func(s,'do_POST',post,'Handler')
    def send(t):
        t=once(t,'def send(self,body,status=200,cookie=None,attachment=None):','def send(self,body,status=200,cookie=None,attachment=None,plain=False):')
        return once(t,"'text/plain; charset=utf-8' if attachment else 'text/html; charset=utf-8'","'text/plain; charset=utf-8' if attachment or plain else 'text/html; charset=utf-8'")
    s=change_func(s,'send',send,'Handler')
    s=once(s,'def rpc(action,fields=None):', '''def local_probe_rpc(fields):
    # A telemetry poll from another tab may briefly own the broker lock.
    # Retry only the explicit pre-dispatch busy response, never an ambiguous failure.
    for i in range(5):
        try: return rpc('save_ups',dict(fields,probe='yes'))
        except ValueError as e:
            if str(e)!='Another operation is running; retry when it finishes.' or i==4: raise
            time.sleep(0.4)

def rpc(action,fields=None):''')
    s=change_func(s,'ups_form',lambda t:once(t,'name="probe" value="yes" data-local-probe="1"','name="probe" value="yes" formaction="/probe" data-local-probe="1"'))
    s=change_func(s,'dashboard',lambda t:once(t,'Version 0.3.4-local ·','Version 0.3.5-local ·'))
    # Preserve the original JS except the browser probe path and scheduling.
    tree=ast.parse(s)
    nodes=[n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id=='LOCAL_DASHBOARD_JS' for x in n.targets)]
    require(len(nodes)==1,'Expected local dashboard JavaScript.')
    node=nodes[0]; js=ast.literal_eval(node.value)
    js=once(js,'let probeBusy=false;','let probeBusy=false, refreshPending=null;')
    js=once(js,"  const response=await fetch('/pveups-local-telemetry',{cache:'no-store',credentials:'same-origin'});","  refreshPending=fetch('/pveups-local-telemetry',{cache:'no-store',credentials:'same-origin'});\n  const response=await refreshPending;")
    js=once(js,' finally{if(live)setTimeout(refresh,5000);}',' finally{refreshPending=null;if(live)setTimeout(refresh,5000);}')
    js=once(js,"   const response=await fetch('/action',{method:'POST',body,credentials:'same-origin'});\n   const page=new DOMParser().parseFromString(await response.text(),'text/html');\n   const result=page.getElementById('local-action-result');\n   output.textContent=result?result.textContent:'Test did not return a result. Check session and service status.';","   if(refreshPending){try{await refreshPending;}catch{}}\n   const response=await fetch('/probe',{method:'POST',body,credentials:'same-origin',cache:'no-store'});\n   const message=await response.text();\n   output.textContent=(response.ok?'':'HTTP '+response.status+' — ')+message;")
    lines=s.splitlines(keepends=True)
    return ''.join(lines[:node.lineno-1])+'LOCAL_DASHBOARD_JS='+repr(js)+'\n'+''.join(lines[node.end_lineno:])

def unit_checks(core,web):
    import hmac, urllib.parse, io
    tree=ast.parse(web)
    handler=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Handler')
    post=next(n for n in handler.body if isinstance(n,ast.FunctionDef) and n.name=='do_POST')
    rpcfn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='local_probe_rpc')
    ns={'hmac':hmac,'urllib':urllib,'LIMIT':65536,'PORT':8443,'rpc':mock.Mock(return_value='PASS'),'time':mock.Mock()}
    exec(compile(ast.Module(body=[post,rpcfn],type_ignores=[]),'<probe test>','exec'),ns)
    def request(fields,origin='https://192.0.2.1:8443',path='/probe'):
        raw=urllib.parse.urlencode(fields).encode()
        h=mock.Mock(); h.path=path; h.valid_host.return_value=True
        h.headers={'Content-Length':str(len(raw)),'Origin':origin,'Content-Type':'application/x-www-form-urlencoded'}
        class Headers(dict):
            def get_all(self,k,default): return [self[k]] if k in self else default
        h.headers=Headers(h.headers); h.rfile=io.BytesIO(raw)
        h.server.config={'bind':'192.0.2.1'}; h.server.sessions.get.return_value='token'
        ns['do_POST'](h); return h
    fields={'action':'save_ups','csrf':'token','auth':'MD5','privacy':'DES'}
    h=request(fields); h.send.assert_called_once_with('PASS',plain=True)
    ns['rpc'].assert_called_once_with('save_ups',{'auth':'MD5','privacy':'DES','probe':'yes'})
    h.render_dashboard.assert_not_called()
    ns['rpc'].reset_mock()
    request(dict(fields,action='start')).send.assert_called_once_with('Invalid UPS test action.',400)
    request(dict(fields,csrf='bad')).send.assert_called_once_with('Invalid or expired session / CSRF token',403)
    request(fields,origin='https://evil.invalid').send.assert_called_once_with('Invalid origin',403)
    ns['rpc'].assert_not_called()
    ns['rpc'].side_effect=[ValueError('Another operation is running; retry when it finishes.'),'PASS']
    request(fields).send.assert_called_once_with('PASS',plain=True)
    assert ns['rpc'].call_count==2
    ns['rpc'].reset_mock(); ns['rpc'].side_effect=ValueError('SNMP test failed.')
    request(fields).send.assert_called_once_with('SNMP test failed.',422,plain=True)
    assert ns['rpc'].call_count==1
    print('PASS: dedicated read-only browser endpoint, origin/CSRF rejection, busy-only retry and direct error reporting.',flush=True)

def run(args,**kw):
    return sp.run([str(a) for a in args],check=True,**kw)

def atomic(path,data,mode,uid,gid):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.'+path.name+'.')
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); os.fchown(f.fileno(),uid,gid); f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def check_file(path):
    st=path.lstat(); require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,'Unsafe managed file: '+str(path))
    return st

def prepare(core,web):
    c,w=patch_core(core),patch_web(web)
    compile(c,str(CORE),'exec'); compile(w,str(WEB),'exec')
    unit_checks(c,w)
    return c,w

def main():
    require(os.geteuid()==0 and os.environ.get('SUDO_UID','0')!='0','Run from a normal administrator with sudo.')
    require(not Path('/usr/bin/pveversion').exists() and sp.run(['/usr/bin/systemd-detect-virt','--vm','--quiet']).returncode==0,'Dedicated Debian VM only, never a Proxmox host.')
    for path in [CORE,WEB,CFG,MARK,SETTINGS]: check_file(path)
    require(MARK.read_text().strip()==BASE,'Installed marker is not '+BASE+'; no changes made.')
    hashes={p:hashlib.sha256(p.read_bytes()).hexdigest() for p in (CORE,WEB)}
    require("VERSION='"+BASE+"'" in CORE.read_text(),'Installed source version mismatch.')
    require(not Path('/run/pveups-live').exists(),'Unexpected live marker. Inspect before proceeding.')
    run(['systemctl','is-active','--quiet','pveups-firewall.service'])
    run(['nft','list','table','inet','pveups_guard'],stdout=sp.DEVNULL)
    print('===== VERIFYING LOCAL SOURCE AND BUILDING PATCH =====',flush=True)
    c,w=prepare(CORE.read_text(),WEB.read_text())
    admin=pwd.getpwuid(int(os.environ['SUDO_UID']))
    require(admin.pw_uid!=0 and admin.pw_name not in ('pveups-web','pveups-monitor'),'Use the normal Debian administrator.')
    print('===== RUNNING EXISTING APPLICATION TESTS AS ADMINISTRATOR =====',flush=True)
    with tempfile.TemporaryDirectory(prefix='pveups-local-tests-') as testdir:
        directory=Path(testdir); directory.chmod(0o755)
        for name,src in (('pveups.py',c),('pveups-web.py',w)):
            path=directory/name; path.write_text(src); path.chmod(0o644)
            run(['runuser','-u',admin.pw_name,'--','/usr/bin/python3','-I',path,'self-test'],timeout=90)
    # Validate real nft syntax with current local configuration, without applying it.
    config=json.loads(CFG.read_text()); settings=json.loads(SETTINGS.read_text())
    import ipaddress,re
    tree=ast.parse(c); fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='firewall_text')
    ns={'ip':lambda v:str(ipaddress.IPv4Address(v)),'ipaddress':ipaddress,'re':re,'fail':lambda msg: (_ for _ in ()).throw(ValueError(msg))}
    exec(compile(ast.Module(body=[fn],type_ignores=[]),'<firewall preflight>','exec'),ns)
    rules='delete table inet pveups_guard\n'+ns['firewall_text'](config,settings)
    run(['nft','-c','-f','-'],input=rules,text=True,capture_output=True)
    print('PASS: current management and SSH firewall settings pass nft syntax validation.',flush=True)
    # Do not allow a concurrent web operation during the update.
    lock_path=Path('/run/lock/pveups-web-broker.lock')
    require(not lock_path.is_symlink(),'Unexpected broker lock link.')
    with open(lock_path,'a') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise RuntimeError('Another management action is in progress; close dashboard tabs and retry.')
        for p,digest in hashes.items(): require(hashlib.sha256(p.read_bytes()).hexdigest()==digest,'Local source changed during preparation.')
        # Re-read config after acquiring lock, to avoid overwriting concurrent edits.
        config=json.loads(CFG.read_text()); settings=json.loads(SETTINGS.read_text())
        rules='delete table inet pveups_guard\n'+ns['firewall_text'](config,settings)
        run(['nft','-c','-f','-'],input=rules,text=True,capture_output=True)
        backup_dir=Path(tempfile.mkdtemp(prefix='pveups-local-0.3.4-',dir='/var/backups'))
        originals={p:(p.read_bytes(),check_file(p)) for p in (CORE,WEB,CFG,MARK)}
        for p,(data,st) in originals.items(): atomic(backup_dir/p.name,data,0o600,0,0)
        print('Private rollback backup: '+str(backup_dir),flush=True)
        print('===== APPLYING LOCAL UPDATE =====',flush=True)
        run(['systemctl','disable','--now','pveups.service'])
        try:
            run(['systemctl','stop','pveups-web.service','pveups-web-broker.socket'])
            config['monitor_mode']='ups'
            updates={CORE:c.encode(),WEB:w.encode(),CFG:(json.dumps(config,indent=2)+'\n').encode(),MARK:(VERSION+'\n').encode()}
            for p,data in updates.items():
                st=originals[p][1]; atomic(p,data,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
            run(['/usr/bin/python3','-I',CORE,'firewall-apply'])
            run(['systemctl','reset-failed','pveups-web.service'])
            run(['systemctl','start','pveups-web-broker.socket','pveups-web.service'])
            time.sleep(2); run(['systemctl','is-active','--quiet','pveups-web.service'])
            # Check TLS actually answers at configured IP, if the app permits the local IP.
            # The selected management network can intentionally exclude the VM itself,
            # so a listening socket and service health are the non-invasive checks.
            ports=sp.check_output(['ss','-H','-lnt'],text=True)
            require(settings['bind']+':8443' in ports,'Web service not listening on configured address.')
        except BaseException:
            print('Update failed; restoring previous files and firewall. Monitoring remains stopped.',file=sys.stderr,flush=True)
            sp.run(['systemctl','stop','pveups-web.service','pveups-web-broker.socket'])
            for p,(data,st) in originals.items(): atomic(p,data,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
            run(['/usr/bin/python3','-I',CORE,'firewall-apply'])
            sp.run(['systemctl','reset-failed','pveups-web.service'])
            run(['systemctl','start','pveups-web-broker.socket','pveups-web.service'])
            raise
    print('===== LOCAL UPDATE COMPLETE =====',flush=True)
    print('Version: '+VERSION+'\nURL: https://'+settings['bind']+':8443\nMonitoring stopped; sign in, refresh browser with Ctrl+F5, test your existing UPS and start UPS monitoring.\nExisting UPS, node, network, password, certificate and SSH settings retained.',flush=True)

if __name__=='__main__':
    try: main()
    except sp.CalledProcessError as e:
        # Do not dump command output that could include configuration or secrets.
        print('ERROR: '+str(e),file=sys.stderr); sys.exit(1)
    except (RuntimeError,ValueError,OSError,KeyError) as e:
        print('ERROR: '+str(e),file=sys.stderr); sys.exit(1)
PVEUPS_LOCAL_UPDATE_PY
sudo -- /usr/bin/python3 -I "$work/update.py"
