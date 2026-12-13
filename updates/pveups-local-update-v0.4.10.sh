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
"""Redirect unauthenticated page requests to login."""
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

VERSION = '0.4.10-local-lab-web'
BASE = '0.4.9-local-lab-web'
SUPPORTED = (BASE,)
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

def replace_assignment(s,name,change):
    tree=ast.parse(s)
    nodes=[n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id==name for x in n.targets)]
    require(len(nodes)==1,'Expected assignment '+name)
    n=nodes[0]; lines=s.splitlines(keepends=True); v=ast.literal_eval(n.value)
    return ''.join(lines[:n.lineno-1])+name+'='+repr(change(v))+'\n'+''.join(lines[n.end_lineno:])






def patch_core(s):
    return once(s,"VERSION='"+BASE+"'","VERSION='"+VERSION+"'")

def patch_web(s):
    def send(t):
        t=once(t,'attachment=None,plain=False):','attachment=None,plain=False,location=None):')
        return once(t,'        self.send_response(status)\n','        self.send_response(status)\n        if location: self.send_header("Location",location)\n')
    s=change_func(s,'send',send,'Handler')
    def get(t):
        return once(t,"        if self.path!='/': return self.send('Not found',404)\n        csrf=self.server.sessions.get(self.token())\n        if csrf: self.render_dashboard(csrf)\n        else: self.send(login_page())",'''        csrf=self.server.sessions.get(self.token())
        path=urllib.parse.urlsplit(self.path).path
        if path=='/login':
            if csrf: return self.send('',303,location='/')
            return self.send(login_page())
        if not csrf:
            if path=='/': return self.send(login_page())
            return self.send('',303,cookie=self.cookie(''),location='/login')
        if path=='/action': return self.send('',303,location='/')
        if path!='/': return self.send('Not found',404)
        self.render_dashboard(csrf)''')
    s=change_func(s,'do_GET',get,'Handler')
    def post(t):
        return once(t,"        if self.path not in ('/action','/probe','/logs'): return self.send('Not found',404)\n        token=self.token(); csrf=self.server.sessions.get(token)\n        if not csrf or not hmac.compare_digest(csrf,f.pop('csrf','')): return self.send('Invalid or expired session / CSRF token',403)",'''        token=self.token(); csrf=self.server.sessions.get(token)
        if not csrf:
            if self.path in ('/probe','/logs'): return self.send('Session expired',401,plain=True)
            return self.send('',303,cookie=self.cookie(''),location='/login')
        if self.path not in ('/action','/probe','/logs'): return self.send('Not found',404)
        if not hmac.compare_digest(csrf,f.pop('csrf','')): return self.send('Invalid or expired session / CSRF token',403)''')
    s=change_func(s,'do_POST',post,'Handler')
    s=replace_assignment(s,'LOCAL_DASHBOARD_JS',lambda js:once(once(js,"if(!response.ok)throw Error('HTTP '+response.status);","if(response.status===401){window.location.replace('/login');throw Error('Session expired')}if(!response.ok)throw Error('HTTP '+response.status);"),"   output.textContent=(response.ok?'':'HTTP '+response.status+' — ')+await response.text();","   if(response.status===401){window.location.replace('/login');return;}\n   output.textContent=(response.ok?'':'HTTP '+response.status+' — ')+await response.text();"))
    s=replace_assignment(s,'UI_LOG_JS',lambda js:once(js,"  const text=await res.text();","  if(res.status===401){window.location.replace('/login');return;}\n  const text=await res.text();"))
    s=change_func(s,'dashboard',lambda t:once(t,'0.4.9-local</strong>','0.4.10-local</strong>'))
    s=change_func(s,'wrap',lambda t:once(t,'<small>0.4.9</small>','<small>0.4.10</small>'))
    # Replace only the named HTTPS test using AST source bounds, not its old
    # formatting or assertions. Keep all other appliance-specific tests.
    def tests(t):
        tree=ast.parse(t)
        nodes=[n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='test_https_login_and_csrf']
        require(len(nodes)==1,'Expected one existing HTTPS login regression test.')
        n=nodes[0]
        lines=t.splitlines(keepends=True)
        replacement="        def test_https_login_and_csrf(self):\n            import http.client\n            from unittest.mock import patch\n            with tempfile.TemporaryDirectory() as d:\n                cert=Path(d)/'cert.pem'; key=Path(d)/'key.pem'\n                cmd(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-keyout',str(key),'-out',str(cert)])\n                ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert,key)\n                s={'bind':'127.0.0.1','clients':'127.0.0.1/32','interface':'lo'}\n                record=password_record('test password 12345')\n                status=sanitized(default_config()); status.update(monitor=False,firewall=True,settings=s)\n                calls=[]\n                def fake_rpc(action,fields=None):\n                    calls.append(action)\n                    return status if action=='status' else 'test action accepted'\n                with Server(('127.0.0.1',0),Handler,ctx,s) as server:\n                    port=server.server_address[1]; origin='https://127.0.0.1:'+str(port)\n                    t=threading.Thread(target=server.serve_forever,daemon=True); t.start()\n                    def request(method,path,body=None,cookie=None,source=origin):\n                        conn=http.client.HTTPSConnection('127.0.0.1',port,context=ssl._create_unverified_context(),timeout=8)\n                        headers={'Host':'127.0.0.1:'+str(port)}\n                        if body is not None: headers.update({'Content-Type':'application/x-www-form-urlencoded','Origin':source})\n                        if cookie: headers['Cookie']=cookie\n                        conn.request(method,path,urllib.parse.urlencode(body) if body is not None else None,headers)\n                        response=conn.getresponse();\n                        if response.status==303: self.assertIn(response.getheader('Location'),('/login','/'))\n                        ans=(response.status,response.read().decode(),response.getheader('Set-Cookie')); self.assertEqual(response.getheader('Referrer-Policy'),'same-origin') if path!='/appearance.js' else self.assertEqual(response.status,200); conn.close()\n                        return ans\n                    try:\n                        with patch('__main__.PORT',port),patch('__main__.auth_record',return_value=record),patch('__main__.rpc',side_effect=fake_rpc):\n                            self.assertIn('Sign in',request('GET','/')[1])\n                            self.assertIn('Sign in',request('GET','/login')[1])\n                            for path in ('/action','/missing','/action?old=1'):\n                                self.assertEqual(request('GET',path)[0],303)\n                            self.assertEqual(request('GET','/pveups-local-telemetry')[0],401)\n                            self.assertEqual(request('GET','/layout.js')[0],401)\n                            self.assertEqual(request('GET','/appearance.js')[0],200)\n                            self.assertEqual(request('POST','/action',{'action':'start','csrf':'bad'})[0],303)\n                            self.assertEqual(request('POST','/probe',{'action':'save_ups','csrf':'bad'})[0],401)\n                            self.assertEqual(request('POST','/logs',{'action':'logs','csrf':'bad'})[0],401)\n                            self.assertEqual(request('POST','/login',{'username':'admin','password':'test password 12345'},source='null')[0],403)\n                            self.assertEqual(request('POST','/login',{'username':'admin','password':'wrong'})[0],401)\n                            code,body,cookie=request('POST','/login',{'username':'admin','password':'test password 12345'})\n                            self.assertEqual(code,200); self.assertIn('Dashboard',body)\n                            self.assertIn('Secure; HttpOnly; SameSite=Strict',cookie)\n                            cookie=cookie.split(';')[0]\n                            token=cookie.split('=',1)[1]; csrf=server.sessions.get(token)\n                            self.assertEqual(request('GET','/login',cookie=cookie)[0],303)\n                            self.assertEqual(request('GET','/action',cookie=cookie)[0],303)\n                            self.assertEqual(request('GET','/missing',cookie=cookie)[0],404)\n                            self.assertEqual(request('POST','/action',{'action':'start','csrf':'bad'},cookie)[0],403)\n                            self.assertEqual(request('POST','/action',{'action':'start','csrf':csrf},cookie,'https://wrong.example')[0],403)\n                            self.assertNotIn('start',calls)\n                            self.assertIn('test action accepted',request('POST','/action',{'action':'start','csrf':csrf},cookie)[1])\n                            self.assertIn('start',calls)\n                            self.assertEqual(request('POST','/action',{'action':'logout','csrf':csrf},cookie)[0],200)\n                            self.assertEqual(request('POST','/action',{'action':'start','csrf':csrf},cookie)[0],303)\n                            self.assertEqual(request('GET','/action',cookie=cookie)[0],303)\n                            self.assertEqual(request('GET','/pveups-local-telemetry',cookie=cookie)[0],401)\n                    finally: server.shutdown(); t.join(5)\n"
        return ''.join(lines[:n.lineno-1])+replacement+''.join(lines[n.end_lineno:])
    s=change_func(s,'selftest',tests)
    return s

def unit_checks(core,web):
    _,get=find_func(web,'do_GET','Handler')
    _,post=find_func(web,'do_POST','Handler')
    assert get.index('if not csrf:')<get.rindex("return self.send('Not found',404)")
    assert post.index('Invalid origin')<post.index('if not csrf:')
    assert post.index('compare_digest')<post.index("action=f.pop('action','')")
    assert "location='/login'" in get and "location='/login'" in post
    print('PASS: login redirect routing, API session rejection and CSRF gate ordering.',flush=True)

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
    require(MARK.read_text().strip() in SUPPORTED,'Requires local 0.4.9; no changes made.')
    hashes={p:hashlib.sha256(p.read_bytes()).hexdigest() for p in (CORE,WEB)}
    require("VERSION='"+MARK.read_text().strip()+"'" in CORE.read_text(),'Installed source version mismatch.')
    require(not Path('/run/pveups-live').exists(),'Unexpected live marker. Inspect before proceeding.')
    run(['systemctl','is-active','--quiet','pveups-firewall.service'])
    run(['nft','list','table','inet','pveups_guard'],stdout=sp.DEVNULL)
    print('===== VERIFYING LOCAL SOURCE AND BUILDING PATCH =====',flush=True)
    require('save_management' in WEB.read_text() and 'save_ssh' in WEB.read_text(),'Expected local network and SSH settings; refusing to replace unknown UI.')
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
        backup_dir=Path(tempfile.mkdtemp(prefix='pveups-local-pre-0.4.10-',dir='/var/backups'))
        originals={p:(p.read_bytes(),check_file(p)) for p in (CORE,WEB,CFG,MARK)}
        for p,(data,st) in originals.items(): atomic(backup_dir/p.name,data,0o600,0,0)
        print('Private rollback backup: '+str(backup_dir),flush=True)
        print('===== APPLYING LOCAL UPDATE =====',flush=True)
        resume_ups=(config.get('monitor_mode','ups')=='ups' and sp.run(['systemctl','is-active','--quiet','pveups.service']).returncode==0)
        run(['systemctl','disable','--now','pveups.service'])
        try:
            run(['systemctl','stop','pveups-web.service','pveups-web-broker.socket'])
            config['monitor_mode']='ups'
            updates={CORE:c.encode(),WEB:w.encode(),CFG:(json.dumps(config,indent=2)+'\n').encode(),MARK:(VERSION+'\n').encode()}
            for p,data in updates.items():
                st=originals[p][1]; atomic(p,data,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
            run(['systemctl','reset-failed','pveups-web.service'])
            run(['systemctl','start','pveups-web-broker.socket','pveups-web.service'])
            time.sleep(2); run(['systemctl','is-active','--quiet','pveups-web.service'])
            # Check TLS actually answers at configured IP, if the app permits the local IP.
            # The selected management network can intentionally exclude the VM itself,
            # so a listening socket and service health are the non-invasive checks.
            ports=sp.check_output(['ss','-H','-lnt'],text=True)
            require(settings['bind']+':8443' in ports,'Web service not listening on configured address.')
            if resume_ups:
                run(['systemctl','enable','--now','pveups.service']); time.sleep(1)
                run(['systemctl','is-active','--quiet','pveups.service'])
        except BaseException:
            print('Update failed; restoring previous files. Monitoring remains stopped.',file=sys.stderr,flush=True)
            sp.run(['systemctl','disable','--now','pveups.service'])
            sp.run(['systemctl','stop','pveups-web.service','pveups-web-broker.socket'])
            for p,(data,st) in originals.items(): atomic(p,data,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
            sp.run(['systemctl','reset-failed','pveups-web.service'])
            run(['systemctl','start','pveups-web-broker.socket','pveups-web.service'])
            raise
    print('===== LOCAL UPDATE COMPLETE =====',flush=True)
    print('Version: '+VERSION+'\nURL: https://'+settings['bind']+':8443\nSign in again and refresh with Ctrl+F5. Previously active UPS-only monitoring is resumed; cluster mode is not automatically restarted.\nExisting UPS, node, network, password, certificate and SSH settings retained.',flush=True)

if __name__=='__main__':
    try: main()
    except sp.CalledProcessError as e:
        # Do not dump command output that could include configuration or secrets.
        print('ERROR: '+str(e),file=sys.stderr); sys.exit(1)
    except (RuntimeError,ValueError,OSError,KeyError) as e:
        print('ERROR: '+str(e),file=sys.stderr); sys.exit(1)
PVEUPS_LOCAL_UPDATE_PY
sudo -- /usr/bin/python3 -I "$work/update.py"
