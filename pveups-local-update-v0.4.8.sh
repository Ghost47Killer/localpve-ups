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
"""Separate web installation and rollback actions."""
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

VERSION = '0.4.8-local-lab-web'
BASE = '0.4.7-local-lab-web'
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
    def perform(t):
        return once(t,"    if action=='enroll':",'''    if action=='rollback_script':
        n=find(d['nodes'],addr(f['ip']))
        if not c.keypath(n['ip']).is_file():
            fail('No controller enrollment key exists. Use the original saved script if this node was enrolled previously.')
        if active('pveups.service'):
            fail('Stop monitoring/protection before generating a rollback script.')
        return {'script':enroll(n),'ip':n['ip'],'rollback_only':True}
    if action=='enroll':''')
    s=change_func(s,'perform',perform)
    s=change_func(s,'ui_action_route',lambda t:once(t,"'enroll':'nodes',","'enroll':'nodes','rollback_script':'nodes','download_rollback':'nodes',"))
    def panel(t):
        return once(t,"    a=n['ip']\n",'''    a=n['ip']
    if result.get('rollback_only'):
        script="bash <<'PVEUPS_HOST_SCRIPT'\\n"+result['script']+"PVEUPS_HOST_SCRIPT"
        rollback="bash -s -- --remove <<'PVEUPS_HOST_SCRIPT'\\n"+result['script']+"PVEUPS_HOST_SCRIPT"
        return '<div class="enrollment-step"><h3>Rollback / disconnect '+esc(n['name'])+'</h3><p class="warn">Run only on the physical Proxmox console at '+esc(a)+'. Confirmation is required. This removes the restricted account and managed permissions, not shared packages or other SSH settings.</p><pre id="enroll-command" hidden>'+esc(script)+'</pre><pre id="rollback-command" class="enrollment-code" tabindex="0">'+esc(rollback)+'</pre><div class="actions"><button type="button" class="danger" data-copy-rollback>Copy rollback script</button>'+form(csrf,'download_rollback',hidden('ip',a),'Download rollback .sh','secondary',True)+'</div><p id="rollback-copy-status" role="status" class="muted small"></p><p>After successful removal on the host, return to Manage and remove the node from PVEUPS.</p></div>'
''')
    s=change_func(s,'ui_enrollment_panel',panel)
    def dash(t):
        t=once(t,'0.4.7-local</strong>','0.4.8-local</strong>')
        t=once(t,"'Generate install / rollback scripts','secondary',True)","'Install / connecting script','secondary',True)+form(csrf,'rollback_script',hidden('ip',a),'Rollback / disconnect','danger',True)")
        t=once(t,"        dialogs+=ui_details('node-'+a,('Enroll ' if active_enrollment else 'Manage ')+n['name'],inside)","        rollback_only=bool(active_enrollment and enrollment.get('rollback_only'))\n        if rollback_only: inside=ui_enrollment_panel(csrf,n,enrollment)\n        dialogs+=ui_details('node-'+a,('Rollback ' if rollback_only else 'Enroll ' if active_enrollment else 'Manage ')+n['name'],inside)")
        return t
    s=change_func(s,'dashboard',dash)
    s=change_func(s,'wrap',lambda t:once(t,'<small>0.4.7</small>','<small>0.4.8</small>'))
    def post(t):
        return once(t,"            if action=='download':",'''            if action=='download_rollback':
                result=ui_rpc('rollback_script',f)
                name='pveups-rollback-'+str(ipaddress.IPv4Address(result['ip']))+'.sh'
                return self.send("#!/bin/bash\\nbash -s -- --remove <<'PVEUPS_HOST_SCRIPT'\\n"+result['script']+"PVEUPS_HOST_SCRIPT\\n",attachment=name)
            if action=='download':''')
    s=change_func(s,'do_POST',post,'Handler')
    return s

def unit_checks(core,web):
    import html
    tree=ast.parse(web)
    names={'perform','fail','find','ui_enrollment_panel','ui_action_route'}
    ns={'core':mock.Mock(),'addr':lambda x:x,'active':mock.Mock(return_value=False),'enroll':mock.Mock(return_value='#!/bin/bash\n# test\n'),'esc':html.escape,'form':lambda *a:'<form></form>','hidden':lambda *a:''}
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names],type_ignores=[]),'<rollback actions>','exec'),ns)
    node={'ip':'192.0.2.5','name':'Test','local':True,'hostkey':''}
    ns['draft']=lambda:{'nodes':[node],'ups':[]}
    path=ns['core'].return_value.keypath.return_value
    path.is_file.return_value=False
    def reject():
        try: ns['perform']('rollback_script',{'ip':node['ip']})
        except ValueError: return
        raise AssertionError('Rollback generation unexpectedly allowed.')
    reject();ns['enroll'].assert_not_called()
    path.is_file.return_value=True;ns['active'].return_value=True
    reject();ns['enroll'].assert_not_called()
    ns['active'].return_value=False
    result=ns['perform']('rollback_script',{'ip':node['ip']})
    assert result['rollback_only'] and result['ip']==node['ip']
    page=ns['ui_enrollment_panel']('TOKEN',node,result)
    assert 'data-copy-rollback' in page and 'Download' not in page  # form is mocked
    assert 'bash -s -- --remove' in page and 'data-copy-enrollment' not in page
    assert ns['ui_action_route']('rollback_script')=='nodes'
    assert ns['ui_action_route']('download_rollback')=='nodes'
    print('PASS: separate rollback action, existing-key requirement, stopped-monitor guard and rollback-only panel.',flush=True)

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
    require(MARK.read_text().strip() in SUPPORTED,'Requires local 0.4.7; no changes made.')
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
        backup_dir=Path(tempfile.mkdtemp(prefix='pveups-local-pre-0.4.8-',dir='/var/backups'))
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
