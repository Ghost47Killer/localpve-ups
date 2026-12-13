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
"""Offline, source-pinned patch for PVEUPS 0.3.2-local-lab-web."""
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

VERSION = '0.3.3-local-lab-web'
BASE = '0.3.2-local-lab-web'
CORE = Path('/usr/local/libexec/pveups.py')
WEB = Path('/usr/local/libexec/pveups-web.py')
CFG = Path('/etc/pveups/config.json')
MARK = Path('/etc/pveups/.managed')
SETTINGS = Path('/etc/pveups-web/settings.json')
HASHES = {CORE:'20b7e5a74ef7d0baea8edbd2ac5b52b99bc312f54bb09799cc634db2c3114d19', WEB:'c89af258fae7131fc65250531642af25f7e06476e31f4397bd8f7c567cd50c9c'}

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

CORE_MONITOR = '''def monitor():
    c=json.loads((CFG/'config.json').read_text())
    mode=c.get('monitor_mode','ups')
    if mode=='cluster': validate(c)
    elif mode=='ups':
        if not c['ups']: fail('Add at least one UPS first.')
        number(c['poll'],5,60)
    else: fail('Invalid monitoring mode.')
    state=read_state() if mode=='cluster' else None
    LOG.info('PVEUPS %s started; mode=%s; live shutdown disabled',VERSION,mode)
    import threading
    threading.Thread(target=local_metrics_loop,args=(c,),daemon=True).start()
    def poll(u):
        try: return u['ip'],read_ups(u)
        except Exception: LOG.warning('UPS %s: SNMP read failed',u['ip']); return u['ip'],None
    while True:
        start=time.monotonic(); readings=parallel(c['ups'],poll); now=time.time()
        save_state({'at':now,'readings':dict(readings)},'telemetry.json')
        for address,r in readings:
            if r is not None: LOG.info('UPS %s %s',address,r)
        if mode=='ups':
            time.sleep(max(0,c['poll']-(time.monotonic()-start)))
            continue
        reasons=[]
        for address,r in readings:
            trip,reason=evaluate(c,state['history'],address,r,now)
            if trip: reasons.append(address+' '+reason)
        if all(r is not None and r['source']==3 for _,r in readings): state['sent']=None
        save_state(state)
        if reasons and state['sent'] is None:
            LOG.warning('Threshold triggered (dry): %s','; '.join(reasons))
            results=dispatch(c,False)
            for result in results: LOG.warning('Dispatch %s %s attempts=%s',*result)
            state['sent']={'mode':'dry','results':results,'at':now}; save_state(state)
        time.sleep(max(0,c['poll']-(time.monotonic()-start)))
'''

CORE_HELPERS = '''def local_read_metrics(u):
    metrics={}
    for name,oid in [('input_voltage','3.3.1.3.1'),('output_voltage','4.4.1.2.1'),('load','4.4.1.5.1')]:
        try:
            values=snmp(u,[PREFIX+oid])
            if values and isinstance(values[0],int) and values[0]>=0: metrics[name]=values[0]
        except Exception: pass
    return metrics

def local_metrics_loop(c):
    while True:
        try:
            metrics=dict(parallel(c['ups'],lambda u:(u['ip'],local_read_metrics(u))))
            save_state({'at':time.time(),'metrics':metrics},'metrics.json')
        except Exception: LOG.warning('Optional UPS metrics unavailable.')
        time.sleep(30)

def local_test_all_ups():
    c=json.loads((CFG/'config.json').read_text())
    if not c['ups']: fail('Add at least one UPS first.')
    def read(u):
        try: return u['ip'],read_ups(u)
        except Exception: return u['ip'],None
    results=parallel(c['ups'],read)
    for a,r in results:
        say('UPS '+a+': '+(json.dumps(r) if r is not None else 'FAILED — check SNMP credentials, algorithm and network'))
    if any(r is None for _,r in results): fail('One or more UPS connection tests failed.')
    say('PASS: all UPS connections. No SSH requests sent.')

def local_probe_ups(u):
    a=ip(u['ip'])
    if u['version'] not in ('3','2c') or (u['version']=='3' and u['auth'] not in ('SHA','SHA-256')):
        fail('Unsupported SNMP profile.')
    try: r=read_ups(u)
    except Exception: fail('SNMP read failed; check UPS credentials, security algorithms and network.')
    say('PASS: UPS '+a+' reachable. Configuration not saved.')
    say(json.dumps(r,indent=2))

def local_telemetry():
    p=STATE/'telemetry.json'; data=json.loads(p.read_text()) if p.is_file() else {}
    p=STATE/'metrics.json'
    if p.is_file():
        extra=json.loads(p.read_text())
        if 0<=time.time()-extra.get('at',0)<90: data['metrics']=extra.get('metrics',{})
    say(json.dumps(data))

'''

WEB_HELPERS = '''def local_all_ups(d):
    if not d['ups']: fail('Add at least one UPS first.')
    return monitor_command('web-test-all-ups',timeout=90)

def local_start_mode(d,mode):
    c=core()
    if not active('pveups-firewall.service') or c.RUN.exists(): fail('Firewall inactive or unexpected legacy arming marker.')
    cmd(['nft','list','table','inet','pveups_guard'])
    if mode=='cluster': complete(d)
    elif mode=='ups':
        if not d['ups']: fail('Add at least one UPS first.')
    else: fail('Invalid monitoring mode.')
    stop_monitor()
    if mode=='cluster': monitor_command('test-internal')
    else: local_all_ups(d)
    d['monitor_mode']=mode; write_config(d)
    cmd(['systemctl','enable','--now','pveups.service'])
    return 'UPS-only monitoring started. No SSH requests are sent.' if mode=='ups' else 'Cluster dry-run protection started. Live shutdown disabled.'

def local_probe(d,u):
    proposal=dict(d,ups=replace(d['ups'],u)); validate_draft(proposal)
    if not active('pveups-firewall.service'): fail('Firewall must be active before testing.')
    a=addr(u['ip']); added=False
    cmd(['nft','list','set','inet','pveups_guard','probe_ups'])
    try:
        cmd(['nft','add','element','inet','pveups_guard','probe_ups','{',a,'timeout','90s','}']); added=True
        p=sp.run(['runuser','-u','pveups-monitor','--','/usr/bin/python3','-I','/usr/local/libexec/pveups.py','web-probe-ups'],input=json.dumps(u),text=True,capture_output=True,timeout=75)
        if p.returncode: fail('SNMP connection test failed. Check credentials, algorithms and UPS network. No settings saved.')
        return p.stdout.strip()
    finally:
        if added: sp.run(['nft','delete','element','inet','pveups_guard','probe_ups','{',a,'}'],stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=10)

def local_telemetry(d):
    try: t=json.loads(monitor_command('web-telemetry',timeout=10))
    except (sp.SubprocessError,OSError,ValueError): t={}
    return {'ups':sanitized(d)['ups'],'telemetry':t,'monitor':active('pveups.service'),'mode':d.get('monitor_mode','ups'),'poll':d['poll']}

def local_control(csrf,action,inside,title,style='',inline=False,disabled=False):
    out=form(csrf,action,inside,title,style,inline)
    return out.replace('<button','<button disabled aria-disabled="true"',1) if disabled else out

'''

JS = r'''"use strict";
const live=document.getElementById('local-live-telemetry'), note=document.getElementById('local-telemetry-note');
let probeBusy=false;
function add(parent,tag,value,cls){const x=document.createElement(tag);x.textContent=value;if(cls)x.className=cls;parent.appendChild(x);return x;}
async function refresh(){
 try{
  if(!live||document.hidden||probeBusy)return;
  const response=await fetch('/pveups-local-telemetry',{cache:'no-store',credentials:'same-origin'});
  if(!response.ok)throw Error();
  const d=await response.json(),t=d.telemetry||{},age=Date.now()/1000-(t.at||0);
  const fresh=d.monitor&&age>=-5&&age<Math.max(25,d.poll*3+10)&&!!t.at;
  live.replaceChildren();
  for(const u of d.ups){
   const box=document.createElement('div');box.className='tile';live.appendChild(box);add(box,'h3',u.name+' · '+u.ip);
   const r=(t.readings||{})[u.ip];
   if(!fresh){add(box,'p',d.monitor?'Waiting for fresh data':'Monitoring stopped','warn');continue;}
   if(!r){add(box,'p','Disconnected / SNMP read failed','warn');continue;}
   const state=r.battery_status===4?'Battery depleted':r.battery_status===3?'Low battery':r.source===5?'On battery':r.source===3?'Online / utility':'Other power source';
   add(box,'p',state,state==='Online / utility'?'good':'warn');add(box,'div',r.charge+'% battery','metric');
   const progress=document.createElement('progress');progress.max=100;progress.value=Math.max(0,Math.min(100,r.charge));progress.style.width='100%';box.appendChild(progress);
   add(box,'p','Remaining runtime: '+r.runtime+' min');
   const m=(t.metrics||{})[u.ip]||{};
   for(const [k,label,unit] of [['input_voltage','Input',' V'],['output_voltage','Output',' V'],['load','Load','%']])add(box,'p',label+': '+(m[k]==null?'Unavailable':m[k]+unit),'muted');
  }
  note.textContent=d.monitor?'Automatic refresh every 5 seconds · '+(t.at?'Last poll '+new Date(t.at*1000).toLocaleTimeString():'Waiting for readings'):'Monitoring stopped. Start UPS monitoring above.';
 }catch{if(note)note.textContent='Live refresh temporarily unavailable; retrying.';}
 finally{if(live)setTimeout(refresh,5000);}
}
if(live)refresh();
for(const button of document.querySelectorAll('button[data-local-probe]')){
 const form=button.form;if(!form)continue;
 form.addEventListener('submit',async event=>{
  if(event.submitter!==button)return;
  event.preventDefault();if(probeBusy)return;
  const output=form.querySelector('.local-probe-result'),buttons=form.querySelectorAll('button');
  output.hidden=false;output.textContent='Testing read-only SNMP connection…';
  const body=new URLSearchParams(new FormData(form));body.set('probe','yes');
  probeBusy=true;for(const b of buttons)b.disabled=true;
  try{
   const response=await fetch('/action',{method:'POST',body,credentials:'same-origin'});
   const page=new DOMParser().parseFromString(await response.text(),'text/html');
   const result=page.getElementById('local-action-result');
   output.textContent=result?result.textContent:'Test did not return a result. Check session and service status.';
  }catch{output.textContent='Connection test could not complete. No settings were saved.';}
  finally{probeBusy=false;for(const b of buttons)b.disabled=false;}
 });
}
'''

CONTROLS = '''    out+='<section><h2>UPS monitoring</h2><p>Independent SNMP monitoring. No Proxmox nodes or SSH requests required.</p>'
    out+=local_control(csrf,'test_ups_all','','Test UPS connections','secondary',True,not s['ups'])+local_control(csrf,'start_ups','','Start UPS monitoring','',True,not s['ups'])+local_control(csrf,'stop','','Stop monitoring','secondary',True,not s['monitor'])
    out+='<div id="local-live-telemetry" class="grid" aria-live="polite"></div><p id="local-telemetry-note" class="muted">Live readings load automatically when monitoring is running.</p></section>'
    out+='<section><h2>Proxmox shutdown protection</h2><p class="'+('good' if ready else 'warn')+'">'+('Cluster configuration ready for diagnostics.' if ready else 'Optional — add nodes, pin keys and identify the VM host to enable protection.')+'</p>'
    out+=local_control(csrf,'test','','Test cluster connections','secondary',True,not ready)+local_control(csrf,'start','','Start cluster dry-run protection','',True,not ready)
    out+=local_control(csrf,'simulate',check('confirm','I confirm this sends dry-run requests to all configured nodes.'),'Simulate critical battery','secondary',disabled=not ready)+'</section>'
'''

GET_INJECTION = '''        if self.path in ('/pveups-local.js','/pveups-local-telemetry'):
            if not self.valid_host(): return self.send('Invalid Host',400)
            if not self.server.sessions.get(self.token()): return self.send('Unauthorized',401)
            try:
                if self.path=='/pveups-local.js': body=LOCAL_DASHBOARD_JS; mime='application/javascript; charset=utf-8'
                else: body=json.dumps(rpc('telemetry')); mime='application/json; charset=utf-8'
            except (ValueError,OSError): return self.send('Telemetry temporarily unavailable',503)
            payload=body.encode('utf-8')
            self.send_response(200); self.close_connection=True
            self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(payload)))
            self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Connection','close')
            self.end_headers(); self.wfile.write(payload); return
'''

def patch_core(s):
    s=once(s,"VERSION='"+BASE+"'","VERSION='"+VERSION+"'")
    s=change_func(s,'monitor',lambda _:CORE_MONITOR)
    def fw(t):
        anchor='        inp.append(f\'iifname "{interface}" ip saddr {clients} ip daddr {bind} tcp dport 8443 ct state new,established accept\')'
        t=once(t,anchor,"        inp.append('ip saddr @probe_ups udp sport 161 ct state established accept')\n        out.append('meta skuid \\\"pveups-monitor\\\" ip daddr @probe_ups udp dport 161 accept')\n"+anchor)
        return once(t,"return ('table inet pveups_guard {\\n chain input", "return ('table inet pveups_guard {\\n'+(' set probe_ups { type ipv4_addr; flags timeout; timeout 90s; }\\n' if web else '')+' chain input")
    s=change_func(s,'firewall_text',fw)
    s=s.replace("self.assertNotIn('udp dport 161',t)","self.assertIn('ip daddr @probe_ups udp dport 161',t)")
    s=once(s,'def web_test_ups(a):',CORE_HELPERS+'def web_test_ups(a):')
    def main(t):
        t=once(t,"    elif cmd=='web-test-ups': web_test_ups(args[0])", "    elif cmd=='web-test-ups': web_test_ups(args[0])\n    elif cmd=='web-test-all-ups': local_test_all_ups()\n    elif cmd=='web-probe-ups':\n        raw=sys.stdin.read(8193)\n        if len(raw)>8192: fail('UPS probe too large.')\n        local_probe_ups(json.loads(raw))")
        t=once(t,"    elif cmd=='web-telemetry':\n        p=STATE/'telemetry.json'; say(p.read_text() if p.is_file() else '{}')","    elif cmd=='web-telemetry': local_telemetry()")
        return once(t,"root(); vm_only(); c=load(); say('Mode: DRY RUN ONLY')","root(); vm_only(); c=json.loads((CFG/'config.json').read_text()); say('Mode: DRY RUN ONLY')")
    s=change_func(s,'main',main)
    return s

def patch_web(s):
    s=change_func(s,'save_config',lambda t:once(t,'c=core(); validate_draft(new)',"c=core(); new['monitor_mode']='ups'; validate_draft(new)"))
    s=once(s,'def perform(action,f):',WEB_HELPERS+'def perform(action,f):')
    def perform(t):
        t=once(t,"out.update(monitor=active('pveups.service'),firewall=", "out.update(monitor=active('pveups.service'),mode=d.get('monitor_mode','ups'),firewall=")
        t=once(t,"    if action=='save_ups':", "    if action=='telemetry': return local_telemetry(d)\n    if action=='test_ups_all': return local_all_ups(d)\n    if action=='start_ups': return local_start_mode(d,'ups')\n    if action=='save_ups':")
        t=once(t,"        d['ups']=replace(d['ups'],u); save_config(d)","        if f.get('probe')=='yes': return local_probe(d,u)\n        d['ups']=replace(d['ups'],u); save_config(d)")
        a=t.index("    if action=='start':\n"); b=t.index("    if action=='stop':\n",a)
        t=t[:a]+"    if action=='start': return local_start_mode(d,'cluster')\n"+t[b:]
        return once(t,"        stop_monitor(); return 'Monitoring stopped and disabled.'","        stop_monitor(); d['monitor_mode']='ups'; write_config(d); return 'Monitoring stopped and disabled.'")
    s=change_func(s,'perform',perform)
    s=change_func(s,'ups_form',lambda t:once(t,"    return form(csrf,'save_ups',fields,'Save UPS')",'''    out=form(csrf,'save_ups',fields,'Save UPS')
    out=out.replace('<button','<button type="submit" name="probe" value="yes" data-local-probe="1" class="secondary">Test connection</button> <button',1)
    return out.replace('</form>','<pre class="local-probe-result" hidden></pre></form>',1)'''))
    def dashboard(t):
        t=once(t,"status='Running' if s['monitor'] else 'Stopped'","status=('UPS only' if s.get('mode','ups')=='ups' else 'Cluster dry run') if s['monitor'] else 'Stopped'")
        t=once(t,'<pre>\'+esc(msg)', '<pre id="local-action-result">\'+esc(msg)')
        a=t.index("    out+='<section><h2>Monitoring controls"); b=t.index("    out+='<section id=\"ups\">",a)
        t=t[:a]+CONTROLS+t[b:]
        t=once(t,"        if reading: status=", "        if reading and s['monitor'] and 0<=time.time()-telemetry.get('at',0)<max(25,s['policy']['poll']*3+10): status=")
        t=once(t,"        elif a in telemetry.get('readings',{}): status='Communication failed'","        elif s['monitor'] and a in telemetry.get('readings',{}) and 0<=time.time()-telemetry.get('at',0)<max(25,s['policy']['poll']*3+10): status='Communication failed'")
        t=once(t,'Version 0.3.2-local ·','Version 0.3.3-local ·')
        return once(t,'return wrap(out,csrf=csrf)', '''return wrap(out,csrf=csrf).replace('</head>','<script src="/pveups-local.js" defer></script></head>',1)''')
    s=change_func(s,'dashboard',dashboard)
    n,_=find_func(s,'do_GET','Handler')
    # Existing handler must have the same origin and session APIs used by new endpoints.
    _,old=find_func(s,'do_GET','Handler')
    for name in ('self.valid_host()', 'self.server.sessions.get(', 'self.token()'):
        require(name in old,'Local GET handler differs: '+name)
    s=change_func(s,'do_GET',lambda t:once(t,'    def do_GET(self):\n','    def do_GET(self):\n'+GET_INJECTION),'Handler')
    s=once(s,"style-src 'unsafe-inline'; form-action 'self';","style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self';")
    # Put JS before Handler definition; no inline JS, retain strict CSP.
    s=once(s,'class Handler(', 'LOCAL_DASHBOARD_JS='+repr(JS)+'\n\nclass Handler(')
    return s

# Test actual patched functions in isolation: no privileged commands, no SNMP or SSH.
def unit_checks(core,web):
    import ipaddress, re, logging, threading
    def extract(src,names):
        tree=ast.parse(src)
        return compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names],type_ignores=[]),'<isolated patched functions>','exec')
    def fail(msg): raise ValueError(msg)
    def ip(s): return str(ipaddress.IPv4Address(s))
    # The key safety property must hold even for a critically depleted UPS and configured nodes.
    config={'ups':[{'ip':'192.0.2.1'}],'nodes':[{'ip':'192.0.2.2'}],'poll':5,'monitor_mode':'ups'}
    cfg=mock.MagicMock(); cfg.__truediv__.return_value.read_text.return_value=json.dumps(config)
    critical={'battery_status':4,'charge':1,'runtime':0,'source':5,'seconds':60}
    state=mock.Mock(side_effect=AssertionError('UPS-only read incident state'))
    ev=mock.Mock(side_effect=AssertionError('UPS-only evaluated shutdown')); dispatch=mock.Mock(side_effect=AssertionError('UPS-only dispatched shutdown'))
    ns={'CFG':cfg,'json':json,'time':mock.Mock(monotonic=mock.Mock(return_value=0),time=mock.Mock(return_value=1),sleep=mock.Mock(side_effect=StopIteration)), 'VERSION':VERSION,'LOG':logging.getLogger('test'), 'number':lambda *a:5,'fail':fail,'validate':mock.Mock(),'read_state':state,'parallel':lambda *a:[('192.0.2.1',critical)],'save_state':mock.Mock(),'evaluate':ev,'dispatch':dispatch,'local_metrics_loop':mock.Mock(),'ip':ip,'ipaddress':ipaddress,'re':re}
    exec(extract(core,{'monitor','firewall_text'}),ns)
    with mock.patch.object(threading,'Thread'):
        try: ns['monitor']()
        except StopIteration: pass
        else: raise AssertionError('monitor did not execute')
    state.assert_not_called(); ev.assert_not_called(); dispatch.assert_not_called()
    fw={'interface':'eth0','bind':'192.0.2.5','clients':'192.0.2.0/24,198.51.100.0/24','ssh_enabled':True}
    rules=ns['firewall_text']({'ups':[],'nodes':[]},fw)
    assert 'set probe_ups' in rules and 'timeout 90s' in rules and 'meta skuid "pveups-monitor"' in rules
    assert '198.51.100.0/24' in rules and 'tcp dport 22' in rules and 'policy drop' in rules
    assert 'tcp dport 22' not in ns['firewall_text']({'ups':[],'nodes':[]},dict(fw,ssh_enabled=False))
    # Local broker starts UPS-only mode without invoking cluster diagnostics or completeness checks.
    ns={'core':mock.Mock(),'active':lambda *a:True,'cmd':mock.Mock(),'stop_monitor':mock.Mock(),'complete':mock.Mock(side_effect=AssertionError('cluster validation')),'monitor_command':mock.Mock(side_effect=AssertionError('cluster diagnostics')),'local_all_ups':mock.Mock(return_value='PASS'),'write_config':mock.Mock(),'fail':fail}
    ns['core'].return_value.RUN.exists.return_value=False
    exec(extract(web,{'local_start_mode'}),ns)
    d={'ups':[{'ip':'192.0.2.1'}],'nodes':[]}
    assert 'UPS-only' in ns['local_start_mode'](d,'ups') and d['monitor_mode']=='ups'
    ns['complete'].assert_not_called(); ns['monitor_command'].assert_not_called()
    # Probe sends credentials via stdin and never persists them; cleanup occurs even on failure.
    proc=mock.Mock(returncode=0,stdout='PASS')
    fake_sp=mock.Mock(); fake_sp.run.return_value=proc
    ns={'replace':lambda xs,u:[u],'validate_draft':mock.Mock(),'active':lambda *a:True,'addr':ip,'cmd':mock.Mock(),'sp':fake_sp,'json':json,'fail':fail}
    exec(extract(web,{'local_probe'}),ns)
    d={'ups':[],'nodes':[]}; u={'ip':'192.0.2.1','authpass':'test credential'}
    assert ns['local_probe'](d,u)=='PASS' and d['ups']==[]
    assert 'test credential' not in str(fake_sp.run.call_args_list[0].args)
    assert json.loads(fake_sp.run.call_args_list[0].kwargs['input'])==u
    assert 'delete' in fake_sp.run.call_args_list[-1].args[0]
    fake_sp.run.reset_mock(); proc.returncode=1
    try: ns['local_probe'](d,u)
    except ValueError: pass
    else: raise AssertionError('failed SNMP test accepted')
    assert 'delete' in fake_sp.run.call_args_list[-1].args[0]
    print('PASS: UPS-only no-dispatch, independent startup, temporary probe cleanup and local ACL/SSH preservation.',flush=True)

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
    for p,digest in HASHES.items(): require(hashlib.sha256(p.read_bytes()).hexdigest()==digest,'Local source changed: '+str(p)+'; no changes made.')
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
        for p,digest in HASHES.items(): require(hashlib.sha256(p.read_bytes()).hexdigest()==digest,'Local source changed during preparation.')
        # Re-read config after acquiring lock, to avoid overwriting concurrent edits.
        config=json.loads(CFG.read_text()); settings=json.loads(SETTINGS.read_text())
        rules='delete table inet pveups_guard\n'+ns['firewall_text'](config,settings)
        run(['nft','-c','-f','-'],input=rules,text=True,capture_output=True)
        backup_dir=Path(tempfile.mkdtemp(prefix='pveups-local-0.3.2-',dir='/var/backups'))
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
    print('Version: '+VERSION+'\nURL: https://'+settings['bind']+':8443\nMonitoring stopped; sign in again and choose Start UPS monitoring.\nExisting UPS, node, network, password, certificate and SSH settings retained.',flush=True)

if __name__=='__main__':
    try: main()
    except sp.CalledProcessError as e:
        # Do not dump command output that could include configuration or secrets.
        print('ERROR: '+str(e),file=sys.stderr); sys.exit(1)
    except (RuntimeError,ValueError,OSError,KeyError) as e:
        print('ERROR: '+str(e),file=sys.stderr); sys.exit(1)
PVEUPS_LOCAL_UPDATE_PY
sudo -- /usr/bin/python3 -I "$work/update.py"
