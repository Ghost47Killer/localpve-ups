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
"""Target-bound rollback for Proxmox enrollment."""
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

VERSION = '0.4.7-local-lab-web'
BASE = '0.4.6-local-lab-web'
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



REMOVE = '''def host_remove():
    root(); host_only()
    import shutil
    if MATCH.exists() or MATCH.is_symlink() or (HB/'authorized_keys').exists(): fail('Old host installation detected; use its original installer to remove it.')
    expected={HB,KEYDIR,AUTHKEY,SHELL,RULE,HB/'.managed'}
    for p in expected:
        if p.is_symlink() or not p.exists() or p.lstat().st_uid!=0 or p.lstat().st_mode & 0o022:
            fail('Enrollment file missing or unsafe; refusing automatic removal: '+str(p))
    if not HB.is_dir() or not KEYDIR.is_dir() or set(HB.iterdir())!={KEYDIR,HB/'.managed'} or set(KEYDIR.iterdir())!={AUTHKEY}:
        fail('Unexpected contents in the managed enrollment directory; inspect before removal.')
    if not SHELL.is_file() or SHELL.read_text()!=RECEIVER or not RULE.is_file() or RULE.read_text()!='pveups ALL=(root) NOPASSWD: /usr/bin/systemctl poweroff\\n':
        fail('Receiver or sudo rule differs from this managed version; refusing to overwrite or delete it.')
    account=pwd.getpwnam(HOST)
    if account.pw_dir!=str(HB) or account.pw_shell!=str(SHELL) or len(os.getgrouplist(HOST,account.pw_gid))!=1:
        fail('Unexpected account properties; inspect before removal.')
    for name in ('visudo','userdel'):
        if not shutil.which(name): fail('Missing removal prerequisite: '+name)
    run(['visudo','-c'])
    say('===== PVEUPS ENROLLMENT ROLLBACK =====')
    say('Remove the dedicated account, public key, receiver and exact sudo rule. Keep shared packages and existing SSH configuration.')
    if not yes('Remove dedicated PVEUPS account and rules?',False):
        say('Cancelled; no changes made.'); return
    AUTHKEY.unlink()
    RULE.unlink()
    run(['visudo','-c'])
    run(['userdel',HOST])
    ARM.unlink(missing_ok=True)
    SHELL.unlink(); (HB/'.managed').unlink(); KEYDIR.rmdir(); HB.rmdir()
    say('[OK] PVEUPS enrollment removed. No SSH daemon restart or cluster changes.')
    say('Remove the node from the controller after confirming this result.')
'''

def patch_core(s):
    s=once(s,"VERSION='"+BASE+"'","VERSION='"+VERSION+"'")
    s=change_func(s,'host_remove',lambda t:REMOVE)
    def enrollment(t):
        # Authenticate the intended destination for removal as well as installation.
        a=t.index("        elif not sys.argv[1:]:")
        b=t.index("            say('PVEUPS lab enrollment:",a)
        target=t[a:b].split('\n',1)[1]
        t=t[:a]+"        elif not sys.argv[1:]:\n"+t[b:]
        t=once(t,"        root(); host_only()\n        if sys.argv[1:]==['--remove']:", "        root(); host_only()\n"+'\n'.join(line[4:] for line in target.splitlines())+"\n        if sys.argv[1:]==['--remove']:")
        t=once(t,"            if not (HB/'.managed').is_file()",'''            paths=(HB,SHELL,RULE,MATCH)
            if not any(p.exists() or p.is_symlink() for p in paths):
                try: pwd.getpwnam(HOST)
                except KeyError:
                    say('[OK] No PVEUPS enrollment found; nothing to remove.'); sys.exit(0)
                fail('Unexpected existing account; refusing removal.')
            if not (HB/'.managed').is_file()''')
        return t
    return change_func(s,'enrollment_text',enrollment)

def patch_web(s):
    def panel(t):
        t=once(t,'Keep the downloaded script for removal.','Keep the downloaded script or use Copy rollback script to undo enrollment.')
        t=once(t,'<p id="enroll-copy-status" role="status" class="muted small"></p>', '<p id="enroll-copy-status" role="status" class="muted small"></p><details class="enrollment-rollback"><summary>Rollback / disconnect this host</summary><p>Stop controller protection first. Copy and execute the rollback script in the same physical Proxmox root console. It checks the target and matching enrollment, asks for confirmation, and removes the restricted account and permissions. Shared packages such as sudo remain installed.</p><div class="actions"><button type="button" class="secondary" data-copy-rollback>Copy rollback script</button></div><pre id="rollback-command" class="enrollment-code" hidden tabindex="0"></pre><p id="rollback-copy-status" role="status" class="muted small"></p><p class="muted small">After successful host removal, remove the node from PVEUPS. Do not remove the node first.</p></details>')
        return t
    s=change_func(s,'ui_enrollment_panel',panel)
    def dash(t):
        t=once(t,'0.4.6-local</strong>','0.4.7-local</strong>')
        return once(t,"edit=node_form(csrf,n)+form(csrf,'enroll',hidden('ip',a),'Generate connecting script','secondary',True)","edit=node_form(csrf,n)+form(csrf,'enroll',hidden('ip',a),'Generate install / rollback scripts','secondary',True)")
    s=change_func(s,'dashboard',dash)
    s=change_func(s,'wrap',lambda t:once(t,'<small>0.4.6</small>','<small>0.4.7</small>'))
    def layout(js):
        return once(js," const raw=code.textContent;",""" const raw=code.textContent;
 const rb=document.querySelector('[data-copy-rollback]'),rbCode=document.getElementById('rollback-command'),rbStatus=document.getElementById('rollback-copy-status');
 const prefix="bash <<'PVEUPS_HOST_SCRIPT'\\n";
 if(rb&&rbCode&&rbStatus&&raw.startsWith(prefix)){
  const rollback="bash -s -- --remove <<'PVEUPS_HOST_SCRIPT'\\n"+raw.slice(prefix.length);
  rbCode.textContent=rollback;
  rb.addEventListener('click',async()=>{
   try{await navigator.clipboard.writeText(rollback);rbStatus.textContent='Rollback script copied. Run only on the intended Proxmox root console.'}
   catch{rbCode.hidden=false;const range=document.createRange();range.selectNodeContents(rbCode);const sel=window.getSelection();sel.removeAllRanges();sel.addRange(range);rbStatus.textContent='Rollback script selected. Press Ctrl+C.'}
  });
 }else if(rb)rb.disabled=true;""")
    s=replace_assignment(s,'UI_LAYOUT_JS',layout)
    return s

def unit_checks(core,web):
    import inspect,html
    ns={'__name__':'rollback_core'}
    exec(compile(core,'<rollback-core>','exec'),ns)
    # inspect.getsource needs a real file; inspect the generated host program
    # in CI and application self-test, where source files exist.
    _,fn=find_func(core,'host_remove')
    assert fn.index('Unexpected contents')<fn.index('AUTHKEY.unlink()')
    assert fn.index("if not yes(")<fn.index('AUTHKEY.unlink()')
    assert 'apt-get' not in fn and 'sshd' not in fn
    _,fn=find_func(core,'enrollment_text')
    assert fn.index('if TARGET not in addresses')<fn.index("if sys.argv[1:]==['--remove']")
    assert 'nothing to remove' in fn
    tree=ast.parse(web)
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='ui_enrollment_panel']
    env={'esc':html.escape,'form':lambda *a:'<form></form>','hidden':lambda *a:''}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),'<rollback-panel>','exec'),env)
    page=env['ui_enrollment_panel']('TOKEN',{'name':'Test','ip':'192.0.2.3'},{'script':'#!/bin/bash\n# example\n'})
    assert 'data-copy-rollback' in page and 'rollback-command' in page and 'Shared packages' in page
    assert 'bash &lt;&lt;' in page
    print('PASS: rollback target check, managed file preflight, explicit confirmation and copy control.',flush=True)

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
    require(MARK.read_text().strip() in SUPPORTED,'Requires local 0.4.6; no changes made.')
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
        backup_dir=Path(tempfile.mkdtemp(prefix='pveups-local-pre-0.4.7-',dir='/var/backups'))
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
