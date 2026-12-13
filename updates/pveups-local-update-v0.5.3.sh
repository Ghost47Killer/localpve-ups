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
"""Responsive Testing Center redesign; existing dry-run transport unchanged."""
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

VERSION = '0.5.3-local-lab-web'
BASE = '0.5.2-local-lab-web'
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







TEST_CSS = "\n/* Test center only: existing theme variables, no global navigation changes. */\n#testing .test-title{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;margin-bottom:16px}\n#testing .test-title h1{font-size:25px;margin:0 0 4px}\n#testing .test-title p{margin:0;color:var(--mut)}\n#testing .test-policy{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}\n#testing .test-policy .tile{padding:14px 16px;border-radius:10px;background:var(--panel)}\n#testing .test-policy .metric{font-size:24px;line-height:1.25;overflow-wrap:anywhere}\n#testing .test-policy .metric.test-mode{font-size:20px;color:var(--warning)}\n#testing .test-layout{display:grid;grid-template-columns:minmax(0,1.85fr) minmax(0,1fr);gap:14px;align-items:start}\n#testing .test-workflow{display:grid;gap:12px;min-width:0}\n#testing .test-card{padding:18px;border-radius:10px;margin:0;min-width:0}\n#testing .test-step{display:flex;align-items:flex-start;gap:12px;margin-bottom:12px}\n#testing .test-step h2{font-size:17px;margin:0 0 4px}\n#testing .test-step p{margin:0;color:var(--mut)}\n#testing .test-step-num{flex:0 0 30px;height:30px;border-radius:50%;display:grid;place-items:center;background:var(--soft);color:var(--accent);font-weight:750;font-size:15px}\n#testing .test-fields{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr) minmax(0,1fr);gap:12px}\n#testing .test-fields label{min-width:0;margin:0}\n#testing .test-fields input,#testing .test-fields select{min-height:36px}\n#testing .test-fields input:disabled{opacity:.6;cursor:not-allowed}\n#testing .test-actions{display:flex;flex-wrap:wrap;gap:9px;align-items:center;margin-top:12px}\n#testing .test-actions form{margin:0}\n#testing .test-actions button,#testing .test-card form>button,#testing .test-history button{min-height:36px;padding:8px 13px;font-size:13px}\n#testing .test-actions form>button{margin:0}\n#testing .test-notice{padding:10px 12px;border:1px solid var(--line);border-left:3px solid var(--warning);border-radius:6px;margin:10px 0;background:var(--hover);color:var(--warning)}\n#testing .test-notice.good{border-left-color:var(--accent);color:var(--accent)}\n#testing .test-confirm label{display:flex;align-items:flex-start;gap:7px;margin:12px 0;color:var(--fg)}\n#testing .test-confirm input[type=checkbox]{flex:none;margin:3px 0 0}\n#testing .test-locked{background:var(--hover)}\n#testing .test-locked .test-step{margin:0}\n#testing .test-locked .test-step-num{background:var(--panel);color:var(--mut);border:1px solid var(--line)}\n#testing .test-guide h2{font-size:17px}\n#testing .test-guide h3{font-size:13px;margin-top:18px}\n#testing .test-guide pre{font-size:12px;line-height:1.55;margin:6px 0;max-height:none}\n#testing .test-guide .test-log-example{border-left:3px solid var(--mut)}\n#testing .test-guide .test-guide-note{border-top:1px solid var(--line);padding-top:12px;margin-top:16px}\n#testing .test-history{display:flex;justify-content:space-between;align-items:center;gap:14px;margin:14px 0 0;padding:15px 18px}\n#testing .test-history h2{font-size:16px;margin:0 0 3px}\n#testing .test-history p{margin:0;color:var(--mut)}\n#testing .test-history form{margin:0;flex-shrink:0}\n#testing .test-history form>button{margin:0}\n@media(max-width:950px){#testing .test-layout{grid-template-columns:minmax(0,1fr)}}\n@media(max-width:620px){#testing .test-policy{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}#testing .test-fields{grid-template-columns:minmax(0,1fr)}#testing .test-card{padding:13px}#testing .test-title{flex-wrap:wrap}#testing .test-title h1{font-size:21px}#testing .test-history{align-items:flex-start;flex-direction:column}#testing .test-policy .metric{font-size:21px}}\n"
TEST_JS = "\n;(()=>{\n  const scenario=document.querySelector('#test-virtual-form select[name=\"scenario\"]');\n  if(!scenario)return;\n  const custom=[...document.querySelectorAll('#test-virtual-form input[type=\"number\"]')];\n  const update=()=>{for(const el of custom)el.disabled=scenario.value!=='custom';};\n  scenario.addEventListener('change',update);update();\n  const copy=document.getElementById('test-copy-journal'),code=document.getElementById('test-journal-command'),note=document.getElementById('test-copy-note');\n  if(copy&&code&&note)copy.addEventListener('click',async()=>{\n    try{await navigator.clipboard.writeText(code.textContent);note.textContent='Command copied.';}\n    catch{note.textContent='Clipboard unavailable. Select and copy the command manually.';}\n  });\n})();\n"
TEST_PANEL = "def testing_panel(csrf,s):\n    scenarios=[('normal','Normal utility power'),('outage','Battery power above threshold'),('battery','Critical charge'),('runtime','Critical runtime'),('emergency','UPS low-battery alarm'),('short','Short outage'),('recovery','Power restored'),('loss','Communication loss'),('offline','Unreachable node'),('wrong_ack','Invalid acknowledgment'),('invalid','Invalid UPS reading'),('duplicate','Duplicate incident prevention'),('ups_only','UPS-only mode'),('custom','Custom readings')]\n    policy=s.get('policy',{})\n    def metric(label,key,unit=''):\n        v=policy.get(key)\n        return '<div class=\"tile\"><small>'+esc(label)+'</small><div class=\"metric\">'+(esc(str(v))+unit if v is not None else '—')+'</div></div>'\n    def step(n,title,description):\n        return '<div class=\"test-step\"><span class=\"test-step-num\" aria-hidden=\"true\">'+str(n)+'</span><div><h2>'+esc(title)+'</h2><p>'+esc(description)+'</p></div></div>'\n    p='<div data-page=\"testing\" id=\"testing\"><div class=\"test-title\"><div><h1>Test &amp; Simulation Center</h1><p>Validate low-battery decisions and Proxmox connectivity without powering off hosts.</p></div><span class=\"badge\">DRY RUN ONLY</span></div>'\n    p+='<div class=\"test-policy\">'+metric('Critical charge','charge','%')+metric('Runtime threshold','runtime',' min')+metric('Confirmation samples','confirm')+'<div class=\"tile\"><small>Mode</small><div class=\"metric test-mode\">Dry run only</div></div></div>'\n    p+='<div class=\"test-layout\"><div class=\"test-workflow\"><section class=\"test-card\" id=\"test-virtual\">'+step(1,'Virtual simulation','Uses the saved shutdown policy and actual incident engine. All readings and nodes are synthetic; no physical SSH or SNMP requests.')\n    p+='<form id=\"test-virtual-form\" method=\"post\" action=\"/action\">'+hidden('csrf',csrf)+hidden('action','testing_run')+'<div class=\"test-fields\">'+select('scenario','Scenario',scenarios,'battery')+field('charge','Custom battery %','25','number')+field('runtime','Custom runtime (min)','8','number')+'</div></form><p class=\"muted small\">Custom values apply only when Custom readings is selected.</p><div class=\"test-actions\"><button type=\"submit\" form=\"test-virtual-form\">Run simulation</button>'+form(csrf,'testing_run',hidden('scenario','all'),'Run all safe tests','secondary',True)+'</div></section>'\n    p+='<section class=\"test-card\" id=\"low-battery-test\">'+step(2,'Real SSH dry run','Uses synthetic critical readings and the existing restricted lab receiver. Non-host nodes first, controller host last.')\n    running=bool(s.get('monitor'))\n    nodes=s.get('nodes',[])\n    ready=bool(s.get('ups') and nodes and all(n.get('pinned') for n in nodes) and (s.get('external_host') or any(n.get('local') for n in nodes)))\n    if running:\n        p+='<p class=\"test-notice\">Monitoring is running. Stop monitoring before performing a real SSH dry run.</p>'+form(csrf,'stop',hidden('_ui_page','testing'),'Stop monitoring','secondary',True)\n    elif ready:\n        p+='<p class=\"test-notice good\">Monitoring stopped. Configured nodes are ready for a confirmed dry run.</p>'\n    else:\n        p+='<p class=\"test-notice\">Monitoring stopped. Configure an UPS and enroll and pin all required Proxmox nodes before testing.</p>'\n    p+='<p class=\"muted small\">Configured nodes: '+str(len(nodes))+' · Pinned: '+str(sum(bool(n.get('pinned')) for n in nodes))+'</p>'\n    confirm=check('confirm','I confirm real dry-run SSH requests to all configured nodes.').replace('type=\"checkbox\"','type=\"checkbox\" required',1)\n    p+='<div class=\"test-confirm\">'+local_control(csrf,'testing_run',hidden('scenario','real_ssh')+confirm,'Run real SSH dry run','',False,running or not ready)+'</div></section>'\n    p+='<section class=\"test-card test-locked\">'+step(3,'Physical shutdown','Locked — not implemented in this lab release.')+'</section></div>'\n    p+='<section class=\"test-card test-guide\"><h2>How to validate on Proxmox</h2><p class=\"muted\">The existing receiver logs dry-run requests on the host. No new SSH command or receiver modification is required.</p><h3>Optional host-side verification</h3><pre id=\"test-journal-command\" tabindex=\"0\">journalctl -t pveups -f -n 0</pre><div class=\"test-actions\"><button type=\"button\" class=\"secondary\" id=\"test-copy-journal\">Copy command</button><span class=\"muted small\" id=\"test-copy-note\" role=\"status\"></span></div><h3>Expected host log</h3><pre class=\"test-log-example\">Shutdown request received; DRY RUN; poweroff not executed</pre><p class=\"muted small\">Example only — actual success requires ACK in the test result.</p><div class=\"test-guide-note\"><h3>After the test</h3><p>Verify each node returned ACK. Press Ctrl+C to exit the journal view. Restart UPS-only monitoring from Dashboard.</p></div></section></div>'\n    p+='<section class=\"test-card test-history\"><div><h2>Test history</h2><p>Separate from real UPS incidents. Last 20 reports retained locally.</p></div>'+form(csrf,'testing_history','','View test history','secondary',True)+'</section></div>'\n    return p\n"

def patch_core(s):
    return once(s,"VERSION='"+BASE+"'","VERSION='"+VERSION+"'")

def patch_web(s):
    s=change_func(s,'testing_panel',lambda _:TEST_PANEL)
    s=replace_assignment(s,'CSS',lambda value:value+TEST_CSS)
    s=replace_assignment(s,'UI_LAYOUT_JS',lambda value:value+TEST_JS)
    s=change_func(s,'ui_action_route',lambda t:once(t,"'stop':('dashboard','simulation')","'stop':('dashboard','simulation','testing')"))
    s=change_func(s,'dashboard',lambda t:once(t,'0.5.2-local</strong>','0.5.3-local</strong>'))
    s=change_func(s,'wrap',lambda t:once(t,'<small>0.5.2</small>','<small>0.5.3</small>'))
    return s

def unit_checks(core,web):
    w={'__name__':'testing_ui'}
    exec(compile(web,'<testing-ui>','exec'),w)
    policy={'charge':30,'runtime':10,'confirm':3,'poll':5,'loss_timeout':0}
    data={'policy':policy,'monitor':True,'ups':[{'ip':'192.0.2.18'}],'nodes':[{'ip':'192.0.2.20','pinned':True,'local':True}]}
    page=w['testing_panel']('TOKEN',data)
    for value in ('30%','10 min','test-policy','test-layout','Run simulation','Run all safe tests','Run real SSH dry run','Stop monitoring','Physical shutdown','View test history','journalctl -t pveups -f -n 0','type="checkbox" required','name="csrf"','form="test-virtual-form"','id="test-copy-journal"'):
        assert value in page,value
    assert '<button disabled aria-disabled="true"' in page
    assert w['ui_action_route']('stop','testing')=='testing'
    ready=w['testing_panel']('TOKEN',dict(data,monitor=False))
    assert '<button disabled aria-disabled="true"' not in ready
    assert 'Monitoring stopped. Configured nodes are ready' in ready
    unpinned=w['testing_panel']('TOKEN',dict(data,monitor=False,nodes=[{'pinned':False,'local':True}]))
    assert '<button disabled aria-disabled="true"' in unpinned
    assert 'Dry run only' in w['testing_panel']('TOKEN',{})
    assert '#testing .test-layout' in w['CSS'] and 'data-theme=light' in w['CSS']
    w['active']=mock.Mock(return_value=True);w['monitor_command']=mock.Mock()
    for f in ({'scenario':'real_ssh','confirm':'yes'},{'scenario':'real_ssh'}):
        try: w['testing_action'](None,{},f)
        except ValueError: pass
        else: raise AssertionError('Unsafe real dry run allowed')
    w['monitor_command'].assert_not_called()
    print('PASS: responsive test panel, policy cards, form ownership, monitoring and enrollment UI gates, existing server safety gates.',flush=True)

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
    require(MARK.read_text().strip() in SUPPORTED,'Requires local 0.5.2; no changes made.')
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
        backup_dir=Path(tempfile.mkdtemp(prefix='pveups-local-pre-0.5.3-',dir='/var/backups'))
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
