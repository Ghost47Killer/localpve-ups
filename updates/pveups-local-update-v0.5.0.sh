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
"""Isolated testing center using the real decision and dispatch engines."""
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

VERSION = '0.5.0-local-lab-web'
BASE = '0.4.10-local-lab-web'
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







CORE_TESTING = '''def incident_step(c,state,readings,now,mode):
    # Shared by the monitor and isolated tests. Never performs network I/O.
    if mode!='cluster': return []
    reasons=[]
    for address,r in readings:
        trip,reason=evaluate(c,state['history'],address,r,now)
        if trip: reasons.append(address+' '+reason)
    if readings and all(r is not None and r['source']==3 for _,r in readings):
        state['sent']=None
    return reasons if state['sent'] is None else []

def simulation_report(policy,scenario,charge=25,runtime=8):
    # Only synthetic addresses and a fake transport. No config/state writes,
    # real SSH, SNMP, subprocesses, or global monkeypatches.
    from threading import Lock
    c={k:int(policy[k]) for k in ('poll','charge','runtime','confirm','loss_timeout')}
    c['nodes']=[{'ip':'192.0.2.11','local':False},{'ip':'192.0.2.12','local':False},{'ip':'192.0.2.13','local':True}]
    normal=dict(source=3,battery_status=2,charge=100,runtime=120,seconds=0)
    high=dict(source=5,battery_status=2,charge=100,runtime=121,seconds=30)
    # Strictly above policy, including a configured 100% threshold, is
    # impossible at that boundary. Use utility or report a skipped scenario.
    low=dict(high,charge=c['charge'],runtime=c['runtime'])
    n=c['confirm']; base=1000; poll=c['poll']
    cases={
        'normal':([dict(normal,charge=0)]*n,False,'cluster'),
        'battery':([dict(high,charge=c['charge'])]*n,True,'cluster'),
        'runtime':([dict(high,runtime=c['runtime'])]*n,True,'cluster'),
        'emergency':([dict(high,battery_status=3)],True,'cluster'),
        'short':([low]*(n-1)+[normal],False,'cluster'),
        'recovery':([low]*(n-1)+[normal]+[low]*(n-1),False,'cluster'),
        'duplicate':([low]*(n+2),True,'cluster'),
        'offline':([low]*n,True,'cluster'),
        'wrong_ack':([low]*n,True,'cluster'),
        'ups_only':([low]*(n+2),False,'ups'),
        'invalid':([dict(high,charge=101)]*n,False,'cluster'),
        'outage':([high]*n,c['charge']==100,'cluster'),
        'loss':([high,high,None],bool(c['loss_timeout']), 'cluster'),
        'custom':([dict(high,charge=charge,runtime=runtime)]*n,charge<=c['charge'] or runtime<=c['runtime'],'cluster')
    }
    if scenario not in cases: fail('Unknown test scenario.')
    readings,expected,mode=cases[scenario]
    if scenario=='loss' and c['charge']==100:
        return {'scenario':scenario,'status':'SKIP','events':['100% charge threshold can trigger before loss is isolated.']}
    state={'history':{},'sent':None}; events=[]; dispatches=[]; calls=[]; lock=Lock()
    def fake_send(node,command):
        with lock: calls.append((node['ip'],command))
        if scenario=='offline' and node['ip']=='192.0.2.11': return 255,''
        if scenario=='wrong_ack' and node['ip']=='192.0.2.11': return 0,'WRONG_ACK'
        return 0,'PVEUPS_ACK_DRY_RUN'
    for index,r in enumerate(readings):
        now=base+index*poll
        if scenario=='loss' and r is None: now=base+poll+max(poll,c['loss_timeout'])
        if r is not None:
            try: r=validate_reading(dict(r))
            except RuntimeError:
                events.append('Invalid reading rejected'); r=None
        reasons=incident_step(c,state,[('192.0.2.20',r)],now,mode)
        events.append('Reading '+str(index+1)+': '+('; '.join(reasons) if reasons else 'no new shutdown incident'))
        if reasons:
            results=dispatch(c,False,send=fake_send,retry_sleep=lambda _:None)
            state['sent']={'mode':'test','results':results,'at':now}
            dispatches.append(results)
            events.extend('SIMULATED '+a+' '+status+' attempts='+str(attempts) for a,status,attempts in results)
    ok=len(dispatches)==int(expected)
    if dispatches:
        expected_results=[('ACK',1),('ACK',1),('ACK',1)]
        if scenario in ('offline','wrong_ack'): expected_results[0]=('UNCONFIRMED',3)
        ok=ok and [tuple(x[1:]) for x in dispatches[0]]==expected_results
        ok=ok and calls[-1][0]=='192.0.2.13' and all(x[1]=='shutdown' for x in calls)
    else: ok=ok and not calls
    events.append('Simulated dispatches: '+str(len(dispatches))+'; expected: '+str(int(expected)))
    events.append('No physical network requests or production state writes.')
    return {'scenario':scenario,'status':'PASS' if ok else 'FAIL','events':events}

def real_test_report(c):
    # Runs under the existing unprivileged monitor account only.
    validate(c)
    if RUN.exists(): fail('Unexpected legacy arming marker.')
    if not c['nodes'] or not all(n.get('hostkey') for n in c['nodes']): fail('Pin every node first.')
    state={'history':{},'sent':None}
    reading=dict(source=5,battery_status=2,charge=c['charge'],runtime=c['runtime'],seconds=30)
    for i in range(c['confirm']):
        reasons=incident_step(c,state,[(c['ups'][0]['ip'],validate_reading(dict(reading)))],1000+i*c['poll'],'cluster')
    if not reasons: fail('Decision engine did not trigger.')
    checks=parallel(c['nodes'],lambda n:(n['ip'],check_node(n)[0]))
    events=['Real restricted SSH preflight: '+a+' '+('PASS' if ok else 'FAIL') for a,ok in checks]
    if not all(ok for _,ok in checks):
        return {'scenario':'real_ssh','status':'FAIL','events':events+['No shutdown commands sent; preflight failed.']}
    results=dispatch(c,False)
    events.extend('REAL DRY RUN '+a+' '+status+' attempts='+str(attempts) for a,status,attempts in results)
    return {'scenario':'real_ssh','status':'PASS' if all(x[1]=='ACK' for x in results) else 'FAIL','events':events+['Physical poweroff remains disabled by the lab receiver.']}
'''

WEB_TESTING = '''def testing_history():
    path=Path('/var/lib/pveups-testing.json')
    if not path.exists(): return []
    st=path.lstat()
    if path.is_symlink() or st.st_uid!=0 or st.st_mode & 0o077 or st.st_size>262144:
        fail('Unsafe test history file; inspect from VM console.')
    data=json.loads(path.read_text())
    if not isinstance(data,list): fail('Invalid test history.')
    return data[-20:]

def testing_save(report):
    history=testing_history()
    report={'at':time.strftime('%Y-%m-%d %H:%M:%S UTC',time.gmtime()),'tests':report}
    history=(history+[report])[-20:]
    while len(history)>1 and len(json.dumps(history).encode())>250000: history.pop(0)
    path=Path('/var/lib/pveups-testing.json')
    fd,tmp=tempfile.mkstemp(prefix='.pveups-testing-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f: json.dump(history,f); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    return '\\n'.join([report['at']]+[x['scenario']+' — '+x['status']+'\\n'+'\\n'.join(x['events']) for x in report['tests']])

def testing_action(c,d,f):
    scenario=f.get('scenario','')
    if scenario=='real_ssh':
        if f.get('confirm')!='yes': fail('Confirm real SSH dry run first.')
        if active('pveups.service'): fail('Stop monitoring before real SSH dry run.')
        complete(d)
        report=json.loads(monitor_command('testing-real-internal',timeout=100))
        return testing_save([report])
    allowed=('normal','outage','battery','runtime','emergency','short','recovery','loss','offline','wrong_ack','invalid','duplicate','ups_only')
    if scenario=='all': reports=[c.simulation_report(d,k) for k in allowed]
    elif scenario=='custom':
        charge=c.number(f.get('charge',''),0,100); runtime=c.number(f.get('runtime',''),0,10080)
        reports=[c.simulation_report(d,scenario,charge,runtime)]
    elif scenario in allowed: reports=[c.simulation_report(d,scenario)]
    else: fail('Unknown testing scenario.')
    return testing_save(reports)

def testing_panel(csrf,s):
    scenarios=[('normal','Normal utility power'),('outage','Battery power above threshold'),('battery','Critical charge'),('runtime','Critical runtime'),('emergency','UPS low-battery alarm'),('short','Short outage'),('recovery','Power restored'),('loss','Communication loss'),('offline','Unreachable node'),('wrong_ack','Invalid acknowledgment'),('invalid','Invalid UPS reading'),('duplicate','Duplicate incident prevention'),('ups_only','UPS-only mode'),('custom','Custom readings')]
    p='<div data-page="testing" id="testing"><div class="toolbar"><h1>Test &amp; Simulation Center</h1><span class="badge">DRY RUN ONLY</span></div><section><h2>1. Virtual simulation</h2><p>Uses the saved shutdown policy and the actual incident engine. All nodes and readings are synthetic. No physical SSH or SNMP requests.</p>'
    p+=form(csrf,'testing_run',select('scenario','Scenario',scenarios,'battery')+field('charge','Custom battery %','25','number')+field('runtime','Custom runtime (min)','8','number'),'Run simulation')
    p+=form(csrf,'testing_run',hidden('scenario','all'),'Run all safe tests','secondary')
    p+='</section><section><h2>2. Real SSH dry run</h2><p>Uses actual configured nodes, synthetic critical readings and the restricted lab receiver. Non-host nodes first, controller host last. Monitoring must be stopped.</p>'
    p+=form(csrf,'testing_run',hidden('scenario','real_ssh')+check('confirm','I confirm real dry-run SSH requests to all configured nodes.'),'Run real SSH dry run','secondary')
    p+='</section><section><h2>3. Physical shutdown</h2><p class="warn">Locked — not implemented in this lab release.</p></section><section><h2>Test history</h2><p>Separate from real UPS incidents. Last 20 reports retained locally.</p>'+form(csrf,'testing_history','','View test history','secondary')+'</section></div>'
    return p
'''

def patch_core(s):
    s=once(s,"VERSION='"+BASE+"'","VERSION='"+VERSION+"'")
    s=once(s,'def monitor():',CORE_TESTING+'def monitor():')
    def dispatch(t):
        t=once(t,'send=ssh):','send=ssh,retry_sleep=None):')
        return once(t,'if i<2: time.sleep(1)','if i<2: (retry_sleep or time.sleep)(1)')
    s=change_func(s,'dispatch',dispatch)
    def monitor(t):
        a=t.index('        reasons=[]')
        b=t.index('        save_state(state)',a)
        return t[:a]+"        reasons=incident_step(c,state,readings,now,mode)\n"+t[b:]
    s=change_func(s,'monitor',monitor)
    return change_func(s,'main',lambda t:once(t,"    elif cmd=='simulate-internal':","    elif cmd=='testing-real-internal': say(json.dumps(real_test_report(load())))\n    elif cmd=='simulate-internal':"))

def patch_web(s):
    s=once(s,'def perform(action,f):',WEB_TESTING+'def perform(action,f):')
    s=change_func(s,'perform',lambda t:once(t,"    if action=='telemetry':","    if action=='testing_run': return testing_action(c,d,f)\n    if action=='testing_history':\n        return '\\n\\n'.join(x['at']+'\\n'+'\\n'.join(y['scenario']+' — '+y['status']+'\\n'+'\\n'.join(y['events']) for y in x['tests']) for x in testing_history())[-18000:] or 'No test history yet.'\n    if action=='telemetry':"))
    s=change_func(s,'perform',lambda t:once(t,"    if action=='simulate':\n        complete(d)\n        if f.get('confirm')!='yes': fail('Confirm the dry-run simulation.')\n        monitor_command('test-internal')\n        return monitor_command('simulate-internal')", "    if action=='simulate': return testing_action(c,d,{'scenario':'real_ssh','confirm':f.get('confirm','')})"))
    s=change_func(s,'ui_action_route',lambda t:once(t,"'logs':'events',","'testing_run':'testing','testing_history':'testing','logs':'events',"))
    s=change_func(s,'ui_place_feedback',lambda t:once(t,"'simulation','events','settings'","'simulation','testing','events','settings'"))
    s=change_func(s,'wrap',lambda t:once(once(t,"('events','Events')","('testing','Testing'),('events','Events')"),'<small>0.4.10</small>','<small>0.5.0</small>'))
    def dashboard(t):
        t=once(t,'0.4.10-local</strong>','0.5.0-local</strong>')
        a=t.index("    out+='<div data-page=\"events\"")
        return t[:a]+"    out+=testing_panel(csrf,s)\n"+t[a:]
    s=change_func(s,'dashboard',dashboard)
    s=replace_assignment(s,'UI_LAYOUT_JS',lambda js:once(js,"const pages=['dashboard','ups','protection','events','settings'];","const pages=['dashboard','ups','protection','testing','events','settings'];"))
    return s

def unit_checks(core,web):
    ns={'__name__':'simulation_test'}
    exec(compile(core,'<simulation-core>','exec'),ns)
    policy={'poll':5,'charge':30,'runtime':10,'confirm':3,'loss_timeout':0}
    cases=('normal','outage','battery','runtime','emergency','short','recovery','loss','offline','wrong_ack','invalid','duplicate','ups_only','custom')
    with mock.patch.object(ns['sp'],'run',side_effect=AssertionError('Network/subprocess forbidden during virtual tests')):
        for k in cases:
            report=ns['simulation_report'](policy,k)
            assert report['status']=='PASS',report
        assert ns['simulation_report'](dict(policy,loss_timeout=30),'loss')['status']=='PASS'
        assert ns['simulation_report'](dict(policy,charge=100),'outage')['status']=='PASS'
    w={'__name__':'simulation_web'};exec(compile(web,'<simulation-web>','exec'),w)
    assert w['ui_action_route']('testing_run')=='testing'
    panel=w['testing_panel']('TOKEN',{})
    assert 'Run all safe tests' in panel and 'Run real SSH dry run' in panel
    assert 'name="csrf"' in panel
    w['active']=mock.Mock(return_value=True);w['complete']=mock.Mock();w['monitor_command']=mock.Mock()
    for f in ({'scenario':'real_ssh'},{'scenario':'real_ssh','confirm':'yes'}):
        try: w['testing_action'](None,{},f)
        except ValueError: pass
        else: raise AssertionError('Unsafe real simulation allowed')
    w['monitor_command'].assert_not_called()
    print('PASS: shared decision engine, 14 virtual scenarios, zero subprocesses, real-test safety guards and web panel.',flush=True)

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
    require(MARK.read_text().strip() in SUPPORTED,'Requires local 0.4.10; no changes made.')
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
        backup_dir=Path(tempfile.mkdtemp(prefix='pveups-local-pre-0.5.0-',dir='/var/backups'))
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
