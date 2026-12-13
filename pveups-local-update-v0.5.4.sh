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
"""Standalone restricted shutdown delivery test; no receiver changes."""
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

VERSION = '0.5.4-local-lab-web'
BASE = '0.5.3-local-lab-web'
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







DELIVERY_CORE = "def shutdown_delivery_report(address):\n    # One selected pinned endpoint, existing restricted receiver, no policy or incident writes.\n    a=ip(address)\n    if RUN.exists(): fail('Unexpected legacy arming marker.')\n    d=json.loads((CFG/'config.json').read_text())\n    if d.get('monitor_mode','ups')!='ups': fail('Select UPS-only mode before testing shutdown delivery.')\n    nodes=[n for n in d['nodes'] if n['ip']==a and n.get('hostkey')]\n    if len(nodes)!=1: fail('Select an enrolled node with a pinned host key.')\n    n=nodes[0]\n    events=['Target: '+a,'Mode: lab dry run; no simulated UPS incident.']\n    ok,_=check_node(n)\n    events.append('Restricted SSH preflight: '+('PASS (PVEUPS_CHECK_SAFE)' if ok else 'FAIL'))\n    if not ok:\n        return {'scenario':'shutdown_delivery','status':'FAIL','events':events+['No shutdown request sent.']}\n    # This is the exact fixed command used by dispatch(). Do not run negative\n    # security probes or retry a possibly delivered command for this receipt test.\n    rc,reply=ssh(n,'shutdown')\n    ack=rc==0 and reply=='PVEUPS_ACK_DRY_RUN'\n    events.append('Command: shutdown (restricted receiver)')\n    events.append('Receiver acknowledgment: '+('PVEUPS_ACK_DRY_RUN' if ack else 'UNCONFIRMED'))\n    events.append('Host receipt confirmed; lab receiver reports no poweroff.' if ack else 'Delivery not confirmed. Inspect the host journal; the request may have arrived.')\n    return {'scenario':'shutdown_delivery','status':'PASS' if ack else 'FAIL','events':events}\n\n"
DELIVERY_ACTION = "    if scenario=='shutdown_delivery':\n        if f.get('confirm')!='yes': fail('Confirm the real shutdown delivery dry run first.')\n        if d.get('monitor_mode','ups')!='ups': fail('Select UPS-only mode before testing shutdown delivery.')\n        if c.RUN.exists() or not active('pveups-firewall.service'): fail('Firewall inactive or unexpected legacy arming marker.')\n        a=addr(f.get('ip',''))\n        n=find(d['nodes'],a)\n        if not n.get('hostkey'): fail('Pin the selected host key first.')\n        try:\n            report=json.loads(monitor_command('testing-delivery-internal',a,timeout=25))\n        except (sp.SubprocessError,OSError,ValueError):\n            report={'scenario':'shutdown_delivery','status':'FAIL','events':['Target: '+a,'Delivery not confirmed; diagnostic failed or timed out. Inspect the host journal.']}\n        return testing_save([report])\n"
DELIVERY_PANEL = "    p+='<section class=\"test-card\" id=\"shutdown-delivery-test\"><div class=\"panelhead\"><h2>Test shutdown delivery</h2><span class=\"badge\">REAL SSH / DRY RUN</span></div><p>Send the actual restricted shutdown command to one pinned Proxmox node. No simulated battery incident, no echo command and no poweroff. UPS-only monitoring can remain running.</p>'\n    delivery_nodes=[(n['ip'],n.get('name',n['ip'])+' — '+n['ip']) for n in s.get('nodes',[]) if n.get('pinned')]\n    delivery_ready=bool(delivery_nodes and s.get('mode','ups')=='ups' and s.get('firewall'))\n    if not delivery_ready:\n        p+='<p class=\"test-notice\">Select UPS-only mode, enable the firewall and pin at least one Proxmox node.</p>'\n    if delivery_nodes:\n        fields=select('ip','Target Proxmox node',delivery_nodes,delivery_nodes[0][0])+hidden('scenario','shutdown_delivery')+check('confirm','I confirm a real restricted shutdown dry-run request.').replace('type=\"checkbox\"','type=\"checkbox\" required',1)\n        p+='<div class=\"test-confirm\">'+local_control(csrf,'testing_run',fields,'Test shutdown delivery','',False,not delivery_ready)+'</div>'\n    else:\n        p+='<button type=\"button\" disabled>Test shutdown delivery</button>'\n    p+='<p class=\"muted small\">PASS requires the exact PVEUPS_ACK_DRY_RUN response from the selected host. Results are stored in test history.</p></section>'\n"

def patch_core(s):
    s=once(s,"VERSION='"+BASE+"'","VERSION='"+VERSION+"'")
    s=once(s,'def real_test_report(c):',DELIVERY_CORE+'def real_test_report(c):')
    return change_func(s,'main',lambda t:once(t,"    elif cmd=='testing-real-internal':","    elif cmd=='testing-delivery-internal': say(json.dumps(shutdown_delivery_report(args[0])))\n    elif cmd=='testing-real-internal':"))

def patch_web(s):
    s=change_func(s,'testing_action',lambda t:once(t,"    if scenario=='real_ssh':",DELIVERY_ACTION+"    if scenario=='real_ssh':"))
    s=change_func(s,'testing_panel',lambda t:once(t,"    p+='<section class=\"test-card\" id=\"low-battery-test\">'",DELIVERY_PANEL+"    p+='<section class=\"test-card\" id=\"low-battery-test\">'"))
    s=change_func(s,'dashboard',lambda t:once(t,'0.5.3-local</strong>','0.5.4-local</strong>'))
    s=change_func(s,'wrap',lambda t:once(t,'<small>0.5.3</small>','<small>0.5.4</small>'))
    return s

def unit_checks(core,web):
    c={'__name__':'delivery_core'}
    exec(compile(core,'<delivery-core>','exec'),c)
    a='192.0.2.20'; n={'ip':a,'hostkey':'fixture','local':True}
    config={'nodes':[n],'monitor_mode':'ups'}
    c['CFG']=mock.MagicMock()
    c['CFG'].__truediv__.return_value.read_text.return_value=json.dumps(config)
    c['RUN']=mock.Mock();c['RUN'].exists.return_value=False
    c['check_node']=mock.Mock(return_value=(True,'PVEUPS_CHECK_SAFE'))
    c['ssh']=mock.Mock(return_value=(0,'PVEUPS_ACK_DRY_RUN'))
    c['save_state']=mock.Mock(side_effect=AssertionError('No production state writes'))
    c['incident_step']=mock.Mock(side_effect=AssertionError('No battery simulation'))
    for rc,reply,expected in ((0,'PVEUPS_ACK_DRY_RUN','PASS'),(0,'WRONG_ACK','FAIL'),(255,'','FAIL'),(1,'PVEUPS_ACK_DRY_RUN','FAIL')):
        c['ssh'].reset_mock();c['ssh'].return_value=(rc,reply)
        report=c['shutdown_delivery_report'](a)
        assert report['status']==expected,report
        c['ssh'].assert_called_once_with(n,'shutdown')
    c['ssh'].reset_mock();c['check_node'].return_value=(False,'')
    assert c['shutdown_delivery_report'](a)['status']=='FAIL'
    c['ssh'].assert_not_called()
    for bad in ('192.0.2.99','192.0.2.20; id'):
        try: c['shutdown_delivery_report'](bad)
        except (RuntimeError,ValueError): pass
        else: raise AssertionError('Unconfigured node accepted')
    c['RUN'].exists.return_value=True
    try: c['shutdown_delivery_report'](a)
    except RuntimeError: pass
    else: raise AssertionError('Arming marker allowed')
    c['ssh'].assert_not_called();c['save_state'].assert_not_called();c['incident_step'].assert_not_called()
    w={'__name__':'delivery_web'}
    exec(compile(web,'<delivery-web>','exec'),w)
    policy={'charge':30,'runtime':10,'confirm':3,'poll':5,'loss_timeout':0}
    data={'policy':policy,'monitor':True,'mode':'ups','firewall':True,'ups':[],'nodes':[{'ip':a,'name':'Fixture PVE','pinned':True,'local':True}]}
    page=w['testing_panel']('TOKEN',data)
    assert 'id="shutdown-delivery-test"' in page and 'Test shutdown delivery' in page and 'Fixture PVE' in page
    assert 'UPS-only monitoring can remain running.' in page
    section=page.split('id="shutdown-delivery-test"',1)[1].split('</section>',1)[0]
    assert '<button disabled' not in section
    blocked=w['testing_panel']('TOKEN',dict(data,mode='cluster')).split('id="shutdown-delivery-test"',1)[1].split('</section>',1)[0]
    assert '<button disabled' in blocked
    w['addr']=lambda v:v
    w['active']=mock.Mock(return_value=True)
    w['monitor_command']=mock.Mock(return_value=json.dumps({'scenario':'shutdown_delivery','status':'PASS','events':['PVEUPS_ACK_DRY_RUN']}))
    w['testing_save']=mock.Mock(return_value='saved report')
    core_ref=mock.Mock();core_ref.RUN.exists.return_value=False
    f={'scenario':'shutdown_delivery','confirm':'yes','ip':a}
    assert w['testing_action'](core_ref,config,f)=='saved report'
    w['monitor_command'].assert_called_once_with('testing-delivery-internal',a,timeout=25)
    w['monitor_command'].reset_mock()
    for bad_config,bad_fields in ((config,dict(f,confirm='no')),(dict(config,monitor_mode='cluster'),f),(config,dict(f,ip='192.0.2.99')),(dict(config,nodes=[dict(n,hostkey='')]),f)):
        try: w['testing_action'](core_ref,bad_config,bad_fields)
        except ValueError: pass
        else: raise AssertionError('Unsafe delivery allowed')
    w['monitor_command'].assert_not_called()
    assert w['ui_action_route']('testing_run')=='testing'
    print('PASS: exact shutdown delivery acknowledgment, failure paths, single target, no production state changes, web confirmation and mode gates.',flush=True)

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
    require(MARK.read_text().strip() in SUPPORTED,'Requires local 0.5.3; no changes made.')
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
        backup_dir=Path(tempfile.mkdtemp(prefix='pveups-local-pre-0.5.4-',dir='/var/backups'))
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
