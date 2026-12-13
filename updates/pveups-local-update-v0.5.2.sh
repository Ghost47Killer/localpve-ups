#!/bin/bash
clear 2>/dev/null || true
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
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
"""Dedicated low-battery dry-run acceptance section; no Proxmox changes."""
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

VERSION = '0.5.2-local-lab-web'
BASE = '0.5.1-local-lab-web'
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
    s=once(s,"VERSION='"+BASE+"'","VERSION='"+VERSION+"'")
    def report(t):
        return once(t,"    if not all(ok for _,ok in checks):", """    events.insert(0,'Synthetic on-battery reading: charge='+str(reading['charge'])+'%; runtime='+str(reading['runtime'])+' min; confirmation samples='+str(c['confirm']))
    events.insert(1,'Decision engine triggered: '+'; '.join(reasons))
    if not all(ok for _,ok in checks):""")
    return change_func(s,'real_test_report',report)

def patch_web(s):
    def panel(t):
        a=t.index("    p+='</section><section><h2>2. Real SSH dry run")
        b=t.index("    p+='</section><section><h2>3. Physical shutdown",a)
        section="""    policy=s.get('policy',{})
    p+='</section><section id="low-battery-test"><div class="panelhead"><h2>2. Low-battery shutdown simulation</h2><span class="badge">DRY RUN ONLY</span></div><p>Reproduce a critical UPS battery using the actual shutdown decision engine. Your physical UPS stays on utility power; live shutdown is disabled.</p>'
    p+='<div class="grid"><div class="tile"><small>Simulated battery charge</small><div class="metric">'+esc(str(policy.get('charge','—')))+'%</div></div><div class="tile"><small>Simulated runtime</small><div class="metric">'+esc(str(policy.get('runtime','—')))+' min</div></div><div class="tile"><small>Confirmation samples</small><div class="metric">'+esc(str(policy.get('confirm','—')))+' </div></div></div>'
    p+='<h3>Step 1 — Virtual low-battery test</h3><p>No real SSH requests or production state changes.</p>'+form(csrf,'testing_run',hidden('scenario','battery'),'Simulate critical battery','secondary')
    p+='<h3>Step 2 — Real Proxmox dry run</h3><p>Uses actual pinned Proxmox nodes, synthetic critical readings and the existing restricted receiver. Non-host nodes first, controller host last. Monitoring must be stopped before this test.</p>'
    if s.get('monitor'):
        p+='<p class="warn">Monitoring is running. Stop it before sending real dry-run requests.</p>'+form(csrf,'stop','','Stop monitoring','secondary')
    p+=form(csrf,'testing_run',hidden('scenario','real_ssh')+check('confirm','I confirm real dry-run SSH requests to all configured nodes.'),'Run real SSH dry run','secondary')
    p+='<h3>Step 3 — Watch the Proxmox console</h3><p>Before the real dry run, open a terminal on each Proxmox host and run this read-only command:</p><pre>journalctl -t pveups -f -n 0</pre><p>Expected host log: <code>Shutdown request received; DRY RUN; poweroff not executed</code>. The PVEUPS result must show ACK for each node. This is the existing receiver log, not a new echo command.</p><p>Press Ctrl+C to stop following the journal. After the test, restart UPS-only monitoring from Dashboard.</p>'
"""
        return t[:a]+section+t[b:]
    s=change_func(s,'testing_panel',panel)
    s=change_func(s,'dashboard',lambda t:once(t,'0.5.1-local</strong>','0.5.2-local</strong>'))
    s=change_func(s,'wrap',lambda t:once(t,'<small>0.5.1</small>','<small>0.5.2</small>'))
    return s

def unit_checks(core,web):
    w={'__name__':'low_battery_web'}
    exec(compile(web,'<low-battery-web>','exec'),w)
    policy={'charge':30,'runtime':10,'confirm':3,'poll':5,'loss_timeout':0}
    page=w['testing_panel']('TEST_TOKEN',{'policy':policy,'monitor':True})
    for value in ('id="low-battery-test"','Simulate critical battery','Run real SSH dry run','journalctl -t pveups -f -n 0','Stop monitoring','30%','10 min','DRY RUN; poweroff not executed','name="csrf"'):
        assert value in page,value
    assert 'Stop monitoring' not in w['testing_panel']('TEST_TOKEN',{'policy':policy,'monitor':False})
    w['active']=mock.Mock(return_value=True);w['monitor_command']=mock.Mock()
    try: w['testing_action'](None,{}, {'scenario':'real_ssh','confirm':'yes'})
    except ValueError: pass
    else: raise AssertionError('Real dry run allowed while monitoring')
    w['monitor_command'].assert_not_called()
    c={'__name__':'low_battery_core'}
    exec(compile(core,'<low-battery-core>','exec'),c)
    config=dict(policy,ups=[{'ip':'192.0.2.18'}],nodes=[{'ip':'192.0.2.20','hostkey':'fixture','local':True}])
    c['validate']=mock.Mock();c['RUN']=mock.Mock();c['RUN'].exists.return_value=False
    c['check_node']=mock.Mock(return_value=(True,'PVEUPS_CHECK_SAFE'))
    c['dispatch']=mock.Mock(return_value=[('192.0.2.20','ACK',1)])
    result=c['real_test_report'](config)
    assert result['status']=='PASS',result
    assert 'Synthetic on-battery reading: charge=30%; runtime=10 min; confirmation samples=3' in result['events']
    assert any(x.startswith('Decision engine triggered: ') for x in result['events'])
    c['dispatch'].assert_called_once_with(config,False)
    c['check_node'].return_value=(False,'')
    c['dispatch'].reset_mock()
    assert c['real_test_report'](config)['status']=='FAIL'
    c['dispatch'].assert_not_called()
    print('PASS: low-battery section, real dry-run report, preflight failure and running-monitor safety gate.',flush=True)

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
    require(MARK.read_text().strip() in SUPPORTED,'Requires local 0.5.1; no changes made.')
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
        require(config.get('monitor_mode','ups')=='ups','Stop cluster protection and select UPS-only mode before updating.')
        rules='delete table inet pveups_guard\n'+ns['firewall_text'](config,settings)
        run(['nft','-c','-f','-'],input=rules,text=True,capture_output=True)
        backup_dir=Path(tempfile.mkdtemp(prefix='pveups-local-pre-0.5.2-',dir='/var/backups'))
        originals={p:(p.read_bytes(),check_file(p)) for p in (CORE,WEB,CFG,MARK)}
        for p,(data,st) in originals.items(): atomic(backup_dir/p.name,data,0o600,0,0)
        print('Private rollback backup: '+str(backup_dir),flush=True)
        print('===== APPLYING LOCAL UPDATE =====',flush=True)
        resume_ups=(config.get('monitor_mode','ups')=='ups' and sp.run(['systemctl','is-active','--quiet','pveups.service']).returncode==0)
        run(['systemctl','disable','--now','pveups.service'])
        try:
            run(['systemctl','stop','pveups-web.service','pveups-web-broker.socket'])
            updates={CORE:c.encode(),WEB:w.encode(),MARK:(VERSION+'\n').encode()}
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
            for p,(data,st) in originals.items():
                if p!=CFG: atomic(p,data,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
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
