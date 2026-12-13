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
"""Compact, two-theme UI migration for PVEUPS 0.3.5."""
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

VERSION = '0.4.0-local-lab-web'
BASE = '0.3.5-local-lab-web'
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

UI_CSS = """
:root{color-scheme:dark;--bg:#0e1624;--panel:#172436;--fg:#e5edf6;--mut:#91a5bb;--line:#304158;--accent:#58c5ad;--soft:#173d37;--hover:#203147;--warning:#e6bd6b;--danger:#f29ba1;--blue:#8ebcff;--field:#111d2e;--primary:#187d72;font:14px/1.42 system-ui,sans-serif;background:var(--bg);color:var(--fg)}
:root[data-theme=light]{color-scheme:light;--bg:#eef2f6;--panel:#fff;--fg:#24354a;--mut:#5d6e82;--line:#d6dfe9;--accent:#187d72;--soft:#e6f3ef;--hover:#f4f7fa;--warning:#855814;--danger:#a52234;--blue:#235fa5;--field:#fff;--primary:#187d72}
*{box-sizing:border-box}body{margin:0}header{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:12px;padding:9px 18px;background:var(--panel);border-bottom:1px solid var(--line);flex-wrap:wrap}header strong{font-size:17px;white-space:nowrap;color:var(--fg)}header small{font-weight:400}nav{display:flex;gap:3px;flex:1;overflow-x:auto}nav a,.subnav a{white-space:nowrap;color:var(--mut);padding:7px 10px;border-radius:5px;text-decoration:none}nav a[aria-current=page],.subnav a[aria-current=page]{background:var(--soft);color:var(--accent);font-weight:650}a{color:var(--blue);text-decoration:none}a:hover{text-decoration:underline}main{max-width:1360px;margin:auto;padding:16px 20px 26px}footer{border-top:1px solid var(--line);padding:9px 20px;color:var(--mut);font-size:11px;display:flex;justify-content:space-between;gap:8px}section{scroll-margin-top:66px;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:13px;margin:0 0 10px}h1,h2,h3{margin:0 0 8px;font-weight:680}h1{font-size:21px}h2{font-size:15px}h3{font-size:13px}p{margin:5px 0;line-height:1.45}.muted,small{color:var(--mut)}small,.small{font-size:11px}.good{color:var(--accent)}.warn{color:var(--warning)}.error,.critical{color:var(--danger)}section.error{border-color:var(--danger)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px}.summary-grid{grid-template-columns:repeat(4,minmax(0,1fr));margin-bottom:10px}.tile{padding:10px 13px;background:var(--panel);border:1px solid var(--line);border-radius:7px;min-width:0}.metric{font-size:21px;font-weight:660;margin:3px 0}.row,.actions,.toolbar,.panelhead{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.toolbar,.panelhead{justify-content:space-between}.toolbar{margin-bottom:12px}.toolbar h1,.panelhead h2{margin:0}.panelhead{margin-bottom:8px}.actions{margin:0}.right{margin-left:auto;display:flex;gap:8px;align-items:center}.badge{color:var(--warning);background:var(--hover);border:1px solid var(--line);border-radius:5px;font-size:11px;padding:3px 7px;white-space:nowrap}.state{font-size:12px;font-weight:650;white-space:nowrap}.state:before{content:"";display:inline-block;width:7px;height:7px;border-radius:50%;background:currentColor;margin-right:5px}.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:11px;margin:9px 0;color:var(--mut)}.legend .state{font-size:11px}.ups-grid{grid-template-columns:repeat(auto-fill,minmax(min(350px,100%),1fr));align-items:start}.ups-card{border-left:3px solid var(--mut)}.ups-card.good{border-left-color:var(--accent)}.ups-card.warn{border-left-color:var(--warning)}.ups-card.critical{border-left-color:var(--danger)}.ups-card h3,.ups-card .metric,.ups-card .read-value{color:var(--fg)}.ups-card .panelhead{align-items:flex-start}.battery-line{display:flex;align-items:baseline;justify-content:space-between;margin-top:10px}.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;border-block:1px solid var(--line);padding:9px 0;margin:8px 0}.stats strong{font-size:16px;color:var(--fg);display:block}.ups-card progress{width:100%;height:8px;display:block;accent-color:var(--accent)}progress::-webkit-progress-bar{background:var(--line);border-radius:8px}progress::-webkit-progress-value{background:var(--accent);border-radius:8px}progress::-moz-progress-bar{background:var(--accent);border-radius:8px}.subnav{display:flex;gap:5px;overflow:auto;border-bottom:1px solid var(--line);margin:0 0 12px;padding-bottom:5px}.tablewrap{overflow-x:auto}table{width:100%;border-collapse:collapse;text-align:left;font-size:13px}th{color:var(--mut);font-size:11px;background:var(--hover);font-weight:600}td,th{padding:8px;border-bottom:1px solid var(--line);white-space:nowrap}td:last-child,th:last-child{text-align:right}tr:last-child td{border-bottom:0}.empty{padding:18px;text-align:center;color:var(--mut)}label{display:block;margin:5px 0;color:var(--mut);font-size:12px}input,select,textarea{display:block;width:100%;padding:7px 9px;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:5px;margin:4px 0;font:inherit}input[type=checkbox]{width:auto;display:inline;vertical-align:middle;margin-right:5px}input[type=hidden]{display:none}button{background:var(--primary);color:#fff;border:1px solid transparent;border-radius:5px;padding:6px 10px;font:600 12px system-ui,sans-serif;cursor:pointer}button.secondary,.theme-toggle,.dialog-close{background:var(--panel);border-color:var(--line);color:var(--fg)}button.danger{background:var(--panel);color:var(--danger);border-color:var(--danger)}button:disabled{opacity:.45;cursor:not-allowed}button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid var(--blue);outline-offset:2px}form.inline{display:inline-block;margin:2px 3px 2px 0}form:not(.inline)>button{margin-top:5px}details{border-top:1px solid var(--line);padding:8px 0}summary{cursor:pointer;color:var(--fg);font-weight:600}pre,textarea.script{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--field);padding:10px;border:1px solid var(--line);border-radius:5px;max-height:380px;overflow:auto;color:var(--fg);font-size:12px;margin:7px 0}textarea.script{height:300px;font:12px monospace;white-space:pre}code{color:var(--blue)}.login{max-width:390px;margin:9vh auto}.login button{width:100%}.settingsrow{display:flex;justify-content:space-between;align-items:center;gap:10px;border-bottom:1px solid var(--line);padding:8px 0}.settingsrow:last-child{border:0}dialog{background:var(--panel);color:var(--fg);border:1px solid var(--line);border-radius:9px;padding:16px;width:min(620px,calc(100% - 28px));max-height:90vh;overflow:auto;box-shadow:0 16px 50px #0005}dialog::backdrop{background:#0b12209c}dialog .grid{grid-template-columns:repeat(auto-fit,minmax(190px,1fr))}.dialog-fallback{margin-top:8px}.js-ready .dialog-fallback:not([open]){display:none}.js-ready .dialog-fallback[open]{border:0;padding:0;margin:0}.js-ready .dialog-fallback[open]>summary{display:none}.result{margin-bottom:10px}.result pre{max-height:240px}.topology{display:flex;gap:12px;align-items:center;flex-wrap:wrap}.topology .tile{flex:1;min-width:135px}.topology .arrow{color:var(--mut);font-size:22px}.nowrap{white-space:nowrap}[hidden]{display:none!important}@media(max-width:780px){header{padding:8px 12px;gap:6px}nav{order:3;flex-basis:100%}main{padding:12px}.summary-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.right{gap:4px}.stats{grid-template-columns:repeat(2,minmax(0,1fr))}.toolbar{align-items:flex-start}}@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto}}
"""

THEME_JS = r"""(function(){
'use strict';
const root=document.documentElement;
function apply(theme){root.dataset.theme=theme==='light'?'light':'dark';try{localStorage.setItem('pveups-theme',root.dataset.theme)}catch{};const b=document.getElementById('theme-toggle');if(b){b.textContent=root.dataset.theme==='dark'?'☀ Light':'☾ Dark';b.setAttribute('aria-label','Switch to '+(root.dataset.theme==='dark'?'light':'dark')+' theme');}}
try{apply(localStorage.getItem('pveups-theme')||'dark')}catch{apply('dark')}
document.addEventListener('DOMContentLoaded',()=>{apply(root.dataset.theme||'dark');const b=document.getElementById('theme-toggle');if(b)b.addEventListener('click',()=>apply(root.dataset.theme==='dark'?'light':'dark'));});
})();"""

LAYOUT_JS = r"""(function(){
'use strict';
document.documentElement.classList.add('js-ready');
const pages=['dashboard','ups','protection','events','settings'];
const sub={nodes:'protection',policy:'protection',simulation:'protection',network:'settings',security:'settings',monitoring:'settings',backups:'settings'};
const defaults={protection:'nodes',settings:'network'};
let selection='dashboard';
function route(){
 let target=location.hash.slice(1);
 if(!pages.includes(target)&&!sub[target]){try{target=sessionStorage.getItem('pveups-page')||'dashboard'}catch{target='dashboard'}}
 if(!pages.includes(target)&&!sub[target])target='dashboard';
 selection=target;const page=sub[target]||target,tab=sub[target]?target:defaults[page];
 for(const p of document.querySelectorAll('[data-page]'))p.hidden=p.dataset.page!==page;
 for(const p of document.querySelectorAll('[data-subpage]'))p.hidden=p.dataset.subpage!==tab;
 for(const a of document.querySelectorAll('nav a[data-nav]')){if(a.dataset.nav===page)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current')}
 for(const a of document.querySelectorAll('a[data-subnav]')){if(a.dataset.subnav===tab)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current')}
 try{sessionStorage.setItem('pveups-page',target)}catch{}
}
window.addEventListener('hashchange',route);route();
const modal=document.getElementById('ui-dialog'),slot=document.getElementById('ui-dialog-slot'),title=document.getElementById('ui-dialog-title');
let moved=null,placeholder=null,trigger=null;
function close(){if(!modal)return;if(modal.open)modal.close();else restore();}
function restore(){if(moved&&placeholder){placeholder.replaceWith(moved);moved.open=false;}moved=null;placeholder=null;slot.replaceChildren();if(trigger&&trigger.isConnected)trigger.focus();trigger=null}
if(modal){modal.addEventListener('close',restore);document.getElementById('ui-dialog-close').addEventListener('click',close);}
document.addEventListener('click',e=>{
 const b=e.target.closest('[data-dialog]');if(!b||!modal||typeof modal.showModal!=='function')return;
 const d=document.getElementById(b.dataset.dialog);if(!d)return;
 e.preventDefault();
 if(modal.open)return;
 placeholder=document.createComment('dialog position');d.before(placeholder);moved=d;trigger=b;title.textContent=d.querySelector('summary').textContent;slot.appendChild(d);d.open=true;modal.showModal();
});
for(const form of document.querySelectorAll('form'))form.addEventListener('submit',e=>{
 if(e.submitter&&e.submitter.hasAttribute('data-local-probe'))return;
 try{sessionStorage.setItem('pveups-page',selection)}catch{}
});
const log=document.getElementById('local-action-result'),search=document.getElementById('event-search');
if(log&&search&&selection==='events'){const lines=log.textContent.split('\n');search.addEventListener('input',()=>{const q=search.value.toLowerCase();log.textContent=lines.filter(x=>x.toLowerCase().includes(q)).join('\n')||'No matching lines.'});}
})();"""

UI_JS = r"""(function(){
'use strict';
const live=document.getElementById('local-live-telemetry'),note=document.getElementById('local-telemetry-note');
let probeBusy=false,refreshPending=null;
function add(parent,tag,value,cls){const x=document.createElement(tag);x.textContent=value;if(cls)x.className=cls;parent.appendChild(x);return x;}
function set(id,value){const x=document.getElementById(id);if(x)x.textContent=value}
function status(r,fresh,running,known){
 if(!running)return ['Monitoring stopped','muted'];
 if(!fresh)return ['Waiting for readings','muted'];
 if(!r)return [known?'Offline / read failed':'Waiting for readings','muted'];
 if(r.battery_status===4)return ['Critical battery','critical'];
 if(r.battery_status===3)return ['Low battery','warn'];
 if(r.source===5)return ['On battery','warn'];
 if(r.source===3)return ['Utility power','good'];
 return ['Other power source','warn'];
}
function value(v,unit=''){return v==null?'—':String(v)+unit}
function timeText(t){return t?new Date(t*1000).toLocaleTimeString():'—'}
function render(d){
 const t=d.telemetry||{},age=Date.now()/1000-(t.at||0),fresh=!!(d.monitor&&t.at&&age>=-5&&age<Math.max(25,d.poll*3+10));
 const readings=t.readings||{},metrics=t.metrics||{};let online=0;
 live.replaceChildren();
 for(const u of d.ups){
  const known=Object.prototype.hasOwnProperty.call(readings,u.ip),r=fresh?readings[u.ip]:null,m=r?(metrics[u.ip]||{}):{},st=status(r,fresh,d.monitor,known);
  if(r)online++;
  const box=document.createElement('article');box.className='tile ups-card '+st[1];live.appendChild(box);
  const head=document.createElement('div');head.className='panelhead';box.appendChild(head);
  const identity=document.createElement('div');head.appendChild(identity);add(identity,'h3',u.name);add(identity,'small',u.ip+' · SNMP v'+u.version);
  add(head,'span',st[0],'state '+st[1]);
  const battery=document.createElement('div');battery.className='battery-line';box.appendChild(battery);add(battery,'small','Battery charge');add(battery,'strong',value(r?.charge,'%'),'metric');
  const progress=document.createElement('progress');progress.max=100;if(r)progress.value=r.charge;else progress.value=0;progress.setAttribute('aria-label','Battery charge');box.appendChild(progress);
  const stats=document.createElement('div');stats.className='stats';box.appendChild(stats);
  for(const [label,v] of [['Runtime',value(r?.runtime,' min')],['Load',value(m.load,'%')],['Input',value(m.input_voltage,' V')],['Output',value(m.output_voltage,' V')]]){const x=document.createElement('div');stats.appendChild(x);add(x,'small',label);add(x,'strong',v)}
  const foot=document.createElement('div');foot.className='panelhead';box.appendChild(foot);add(foot,'small','Last poll: '+(fresh?timeText(t.at):'—'));
  const b=add(foot,'button','Details','secondary');b.type='button';b.dataset.dialog='details-'+u.ip;
  const row=document.getElementById('row-'+u.ip);
  if(row){for(const [key,v] of [['state',st[0]],['charge',value(r?.charge,'%')],['runtime',value(r?.runtime,' min')],['load',value(m.load,'%')]]){const cell=row.querySelector('[data-reading="'+key+'"]');if(cell){cell.textContent=v;if(key==='state')cell.className='state '+st[1]}}}
  for(const [k,v] of Object.entries({state:st[0],charge:value(r?.charge,'%'),runtime:value(r?.runtime,' min'),input:value(m.input_voltage,' V'),output:value(m.output_voltage,' V'),load:value(m.load,'%'),seconds:value(r?.seconds,' s'),query:fresh?timeText(t.at):'—'}))set('detail-'+u.ip+'-'+k,v);
 }
 if(!d.ups.length)add(live,'p','No UPS devices configured. Add one under UPS.','empty');
 set('online-count',online+' / '+d.ups.length);set('monitor-mode',d.monitor?(d.mode==='cluster'?'Cluster dry run':'UPS only'):'Stopped');
 note.textContent=d.monitor?'Poll interval '+d.poll+' s · Dashboard refresh 5 s · Last poll '+(fresh?timeText(t.at):'waiting'):'Monitoring stopped. Start UPS monitoring to see live data.';
}
async function refresh(){
 try{
  if(!live||document.hidden||probeBusy)return;
  refreshPending=fetch('/pveups-local-telemetry',{cache:'no-store',credentials:'same-origin'}).then(async response=>{if(!response.ok)throw Error('HTTP '+response.status);return response.json()});
  render(await refreshPending);
 }catch{if(note)note.textContent='Live refresh unavailable; retrying. Displayed readings may be stale.';if(live)for(const card of live.querySelectorAll('.ups-card')){card.className='tile ups-card muted';const state=card.querySelector('.state');if(state)state.textContent='Refresh unavailable — stale';}}
 finally{refreshPending=null;if(live)setTimeout(refresh,5000);}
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
  try{if(refreshPending){try{await refreshPending}catch{}}
   const response=await fetch('/probe',{method:'POST',body,credentials:'same-origin',cache:'no-store'});
   output.textContent=(response.ok?'':'HTTP '+response.status+' — ')+await response.text();
  }catch{output.textContent='Connection test could not complete. No settings were saved.';}
  finally{probeBusy=false;for(const b of buttons)b.disabled=false;}
 });
}
})();"""

WRAP = '''def wrap(body,title='PVEUPS',csrf=None):
    nav=''
    if csrf:
        nav='<nav aria-label="Primary navigation">'+''.join('<a href="#'+k+'" data-nav="'+k+'">'+label+'</a>' for k,label in [('dashboard','Dashboard'),('ups','UPS'),('protection','Protection'),('events','Events'),('settings','Settings')])+'</nav>'
    right='<div class="right"><button type="button" id="theme-toggle" class="theme-toggle" aria-label="Switch theme">☀ Light</button>'+(form(csrf,'logout','','Sign out','secondary',True) if csrf else '')+'</div>'
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+esc(title)+'</title><style>'+CSS+'</style><script src="/appearance.js"></script></head><body><header><strong>◈ PVEUPS <small>0.4.0</small></strong><span class="badge">LAB / DRY RUN</span>'+nav+right+'</header><main>'+body+'</main><footer><span>HTTPS · Dedicated appliance</span><span>Live shutdown disabled</span></footer></body></html>'
'''

HELPERS = '''def ui_legend():
    return '<div class="legend" aria-label="Status legend"><span class="state good">Utility / passed</span><span class="state warn">On battery / warning</span><span class="state critical">Critical / failed</span><span class="state muted">Offline / unknown</span><span class="state" style="color:var(--blue)">Testing / processing</span></div>'

def ui_button(label,ident,primary=False):
    return '<button type="button" class="'+('' if primary else 'secondary')+'" data-dialog="'+esc(ident)+'">'+esc(label)+'</button>'

def ui_details(ident,title,inside):
    return '<details class="dialog-fallback" id="'+esc(ident)+'"><summary>'+esc(title)+'</summary>'+inside+'</details>'

def ui_subnav(items):
    return '<div class="subnav">'+''.join('<a href="#'+k+'" data-subnav="'+k+'">'+esc(v)+'</a>' for k,v in items)+'</div>'

def ui_policy(csrf,s,monitor=False):
    p=s['policy']; fields=[('poll','Poll interval (seconds)'),('charge','Battery threshold (%)'),('runtime','Runtime threshold (minutes)'),('confirm','Consecutive critical readings'),('loss_timeout','Communication-loss timeout (0 = disabled)')]
    inside='<div class="grid">'
    for k,label in fields:
        visible=(k=='poll') if monitor else (k!='poll')
        inside+=field(k,label,p[k],'number') if visible else hidden(k,p[k])
    inside+='</div>'
    if monitor:
        if s['external_host']: inside+=hidden('external_host','yes')
    else: inside+=check('external_host','PVEUPS VM is outside the protected cluster',s['external_host'])
    return form(csrf,'policy',inside,'Save settings' if monitor else 'Save policy')

'''

DASH = '''def dashboard(csrf,s,msg='',error=False,result=None):
    mode=s.get('mode','ups')
    ready=bool(s['ups'] and s['nodes'] and all(n['pinned'] for n in s['nodes']) and (s['external_host'] or any(n['local'] for n in s['nodes'])))
    out=''
    if msg: out+='<section class="result'+(' error' if error else '')+'"><div class="panelhead"><h2>'+('Action failed' if error else 'Result')+'</h2></div><pre id="local-action-result">'+esc(msg)+'</pre></section>'
    if result and isinstance(result,dict) and 'script' in result:
        script=result['script']; a=result['ip']
        out+='<section><h2>Connecting script: '+esc(a)+'</h2><p>Run on the trusted Proxmox console. No private key is included. Save privately for removal; copy the host public key to pin it.</p><textarea class="script" readonly>'+esc("bash <<'PVEUPS_HOST_SCRIPT'\\n"+script+"PVEUPS_HOST_SCRIPT")+'</textarea>'+form(csrf,'download',hidden('ip',a),'Download .sh','secondary')+'</section>'
    out+='<div data-page="dashboard" id="dashboard"><div class="toolbar"><h1>Dashboard</h1><div class="actions">'+local_control(csrf,'test_ups_all','','Test UPS connections','secondary',True,not s['ups'])+local_control(csrf,'start_ups','','Start UPS monitoring','',True,not s['ups'] or s['monitor'])+local_control(csrf,'stop','','Stop monitoring','secondary',True,not s['monitor'])+'</div></div>'
    out+='<div class="grid summary-grid"><div class="tile"><small>UPS online / configured</small><div class="metric" id="online-count">— / '+str(len(s['ups']))+'</div></div><div class="tile"><small>Proxmox nodes</small><div class="metric">'+str(len(s['nodes']))+'</div></div><div class="tile"><small>Monitoring</small><div class="metric" id="monitor-mode">'+esc(('UPS only' if mode=='ups' else 'Cluster dry run') if s['monitor'] else 'Stopped')+'</div></div><div class="tile"><small>Firewall</small><div class="metric '+('good' if s['firewall'] else 'critical')+'">'+('Active' if s['firewall'] else 'Inactive')+'</div></div></div>'
    out+='<div class="grid ups-grid" id="local-live-telemetry" aria-live="polite"></div><p class="muted small" id="local-telemetry-note">Loading live readings…</p>'+ui_legend()
    out+='<section><div class="panelhead"><h2>Shutdown protection</h2><span class="badge">'+('Cluster dry run' if s['monitor'] and mode=='cluster' else 'Not active')+'</span></div><p class="muted">'+('Nodes enrolled; configure cluster protection separately.' if ready else 'Optional — enroll Proxmox nodes to configure protection.')+'</p><a href="#protection">Configure protection</a>'
    if s['nodes']:
        out+='<div class="topology"><div class="tile"><small>Trigger sources</small><strong>'+esc(', '.join(u['name'] for u in s['ups']) or 'No UPS')+'</strong></div><span class="arrow">→</span><div class="tile"><small>Parallel dry-run requests</small>'+esc(', '.join(n['name'] for n in s['nodes'] if not n['local']) or 'None')+'</div>'
        if any(n['local'] for n in s['nodes']): out+='<span class="arrow">→</span><div class="tile"><small>VM host · last</small>'+esc(', '.join(n['name'] for n in s['nodes'] if n['local']))+'</div>'
        out+='</div><small>Logical protection sequence, not physical power cabling.</small>'
    out+='</section></div>'
    out+='<div data-page="ups" id="ups"><div class="toolbar"><h1>UPS management</h1><div class="actions">'+local_control(csrf,'test_ups_all','','Test all UPS','secondary',True,not s['ups'])+ui_button('Add UPS v3','add-ups',True)+ui_button('Add v2c','add-ups-v2')+'</div></div><section><div class="tablewrap"><table><thead><tr><th>Device</th><th>Status</th><th>Battery</th><th>Runtime</th><th>Load</th><th>Actions</th></tr></thead><tbody>'
    dialogs=''
    for u in s['ups']:
        a=u['ip']; suffix=esc(a)
        out+='<tr id="row-'+suffix+'"><td><strong>'+esc(u['name'])+'</strong><br><small>'+suffix+' · SNMP v'+esc(u['version'])+'</small></td><td data-reading="state">—</td><td data-reading="charge">—</td><td data-reading="runtime">—</td><td data-reading="load">—</td><td><div class="actions">'+form(csrf,'test_ups',hidden('ip',a),'Test','secondary',True)+ui_button('Details','details-'+a)+ui_button('Edit','edit-'+a)+ui_button('Remove','remove-'+a)+'</div></td></tr>'
        details='<div class="settingsrow"><span>IP address</span><strong>'+suffix+'</strong></div>'
        for k,label in [('state','Power / battery status'),('charge','Battery charge'),('runtime','Remaining runtime'),('input','Input voltage'),('output','Output voltage'),('load','Output load'),('seconds','Seconds on battery'),('query','Last query')]:
            details+='<div class="settingsrow"><span>'+label+'</span><strong id="detail-'+suffix+'-'+k+'">—</strong></div>'
        if u['version']=='3': details+='<div class="settingsrow"><span>SNMP security</span><strong>v3 · '+esc(u.get('auth','SHA'))+' / '+esc(u.get('privacy','AES'))+'</strong></div>'
        dialogs+=ui_details('details-'+a,u['name']+' — UPS details',details)+ui_details('edit-'+a,'Edit '+u['name'],ups_form(csrf,u))+ui_details('remove-'+a,'Remove '+u['name'],form(csrf,'remove_ups',hidden('ip',a)+check('confirm','Confirm removal'),'Remove UPS','danger'))
    out+='</tbody></table></div>'+('' if s['ups'] else '<p class="empty">No UPS devices configured.</p>')+'</section>'+ui_legend()+dialogs+ui_details('add-ups','Add UPS — SNMP v3',ups_form(csrf))+ui_details('add-ups-v2','Add UPS — SNMP v2c',ups_form(csrf,version='2c'))+'</div>'
    out+='<div data-page="protection" id="protection"><div class="toolbar"><h1>Shutdown protection</h1><span class="badge">DRY RUN ONLY</span></div>'+ui_subnav([('nodes','Nodes'),('policy','Shutdown policy'),('simulation','Simulation')])
    out+='<div data-subpage="nodes" id="nodes"><section><div class="panelhead"><h2>Proxmox management</h2>'+ui_button('Add node','add-node',True)+'</div><div class="tablewrap"><table><thead><tr><th>Node</th><th>IP address</th><th>Role</th><th>Enrollment</th><th>Actions</th></tr></thead><tbody>'
    dialogs=''
    for n in s['nodes']:
        a=n['ip']
        out+='<tr><td>'+esc(n['name'])+'</td><td>'+esc(a)+'</td><td>'+('VM host · last' if n['local'] else 'Parallel')+'</td><td>'+('Host key pinned' if n['pinned'] else 'Awaiting key')+'</td><td>'+ui_button('Manage','node-'+a)+'</td></tr>'
        inside=node_form(csrf,n)+form(csrf,'enroll',hidden('ip',a),'Generate connecting script','secondary',True)+form(csrf,'pin',hidden('ip',a)+field('hostkey','HOST Ed25519 public key from trusted console')+(check('confirm','I independently verified a changed host key') if n['pinned'] else ''),'Pin host key')+local_control(csrf,'test_node',hidden('ip',a),'Test restricted SSH','secondary',True,not n['pinned'])+form(csrf,'remove_node',hidden('ip',a)+check('confirm','I revoked this host enrollment using its saved script --remove'),'Remove node','danger')
        dialogs+=ui_details('node-'+a,'Manage '+n['name'],inside)
    out+='</tbody></table></div>'+('' if s['nodes'] else '<p class="empty">No nodes configured.</p>')+'</section>'+dialogs+ui_details('add-node','Add Proxmox node',node_form(csrf))+'<section><h2>Shutdown order</h2><p>Other nodes receive requests concurrently; the physical VM host is contacted last. All requests remain dry-run.</p></section></div>'
    out+='<div data-subpage="policy" id="policy"><section><h2>Shutdown policy</h2><p>ANY UPS reaching the confirmed critical threshold triggers the configured cluster. Live poweroff is disabled.</p>'+ui_policy(csrf,s)+'</section></div>'
    out+='<div data-subpage="simulation" id="simulation"><section><h2>Cluster validation & simulation</h2><p class="'+('good' if ready else 'warn')+'">'+('Configuration ready for diagnostics.' if ready else 'Add nodes, pin host keys and identify VM hosting before enabling protection.')+'</p>'+local_control(csrf,'test','','Test cluster connections','secondary',True,not ready)+local_control(csrf,'start','','Start cluster dry-run protection','',True,not ready)+form(csrf,'stop','','Stop monitoring','secondary',True)+local_control(csrf,'simulate',check('confirm','I confirm this sends dry-run requests to all configured nodes.'),'Simulate critical battery','secondary',disabled=not ready)+'</section></div></div>'
    out+='<div data-page="events" id="events"><div class="toolbar"><h1>Events & incidents</h1>'+form(csrf,'logs','','Refresh logs','secondary',True)+'</div><section><h2>Latest incident</h2><pre>'+esc(s.get('incident','No incident recorded'))+'</pre><p class="muted">Load recent monitoring logs using Refresh logs above. Filter the returned result below.</p><label>Filter displayed log lines<input id="event-search" placeholder="Search logs"></label></section></div>'
    out+='<div data-page="settings" id="settings"><h1>Settings</h1>'+ui_subnav([('network','Network'),('security','Security'),('monitoring','Monitoring'),('backups','Backup & updates')])
    out+='<div data-subpage="network">'
__NETWORK__
    out+='</div><div data-subpage="security" id="security"><section><h2>System & security</h2><div class="settingsrow"><span>Administrator</span><strong>admin</strong></div><div class="settingsrow"><span>HTTPS</span><strong>Enabled · 8443</strong></div><div class="settingsrow"><span>Firewall</span><strong>'+('Active' if s['firewall'] else 'Inactive')+'</strong></div>'+ui_button('Change administrator password','change-password')+'</section>'+ui_details('change-password','Change administrator password',form(csrf,'password',field('current','Current password','','password')+field('new','New password (12+ characters)','','password')+field('repeat','Repeat new password','','password'),'Change password'))+'</div>'
    out+='<div data-subpage="monitoring" id="monitoring"><section><h2>Monitoring preferences</h2>'+ui_policy(csrf,s,True)+'<p class="muted">Dashboard refresh: 5 seconds. Optional voltage and load readings: every 30 seconds. Saving policy stops monitoring; start it again from Dashboard.</p></section></div>'
    out+='<div data-subpage="backups" id="backups"><section><h2>Application</h2><div class="settingsrow"><span>Version</span><strong>0.4.0-local</strong></div><div class="settingsrow"><span>Update source</span><strong>GitHub main · verified console updates</strong></div><p class="muted">Updates and backup restoration require trusted VM console maintenance. Browser updates are not implemented.</p></section><section><h2>Private local backups</h2>'+form(csrf,'backup','','Create backup','',True)+form(csrf,'backups','','List backups','secondary',True)+'</section></div></div>'
    out+='<dialog id="ui-dialog" aria-labelledby="ui-dialog-title"><div class="panelhead"><h2 id="ui-dialog-title">Settings</h2><button class="dialog-close" id="ui-dialog-close" type="button" aria-label="Close dialog">Close</button></div><div id="ui-dialog-slot"></div></dialog>'
    return wrap(out,csrf=csrf).replace('</head>','<script src="/layout.js" defer></script><script src="/pveups-local.js" defer></script></head>',1)
'''

def replace_assignment(s,name,value):
    tree=ast.parse(s)
    nodes=[n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id==name for x in n.targets)]
    require(len(nodes)==1,'Expected assignment '+name)
    n=nodes[0]; lines=s.splitlines(keepends=True)
    return ''.join(lines[:n.lineno-1])+name+'='+repr(value)+'\n'+''.join(lines[n.end_lineno:])

def patch_core(s):
    return once(s,"VERSION='"+BASE+"'","VERSION='"+VERSION+"'")

def patch_web(s):
    s=replace_assignment(s,'CSS',UI_CSS)
    s=replace_assignment(s,'LOCAL_DASHBOARD_JS',UI_JS)
    s=change_func(s,'wrap',lambda _:WRAP)
    def dash(t):
        # Preserve the exact local management / SSH forms, not a cloud reconstruction.
        a=t.index("    st=s['settings']")
        b=t.index("    out+='<section id=\"system\">",a)
        network=t[a:b]
        if "save_management" in network:
            # Preserve the installed form expressions and all their confirmation fields.
            tree=ast.parse(t)
            forms={}
            for call in ast.walk(tree):
                if isinstance(call,ast.Call) and isinstance(call.func,ast.Name) and call.func.id=='form' and len(call.args)>1 and isinstance(call.args[1],ast.Constant) and call.args[1].value in ('save_management','save_ssh'):
                    forms[call.args[1].value]=ast.get_source_segment(t,call)
            require(set(forms)=={'save_management','save_ssh'},'Expected local network and SSH forms.')
            prefix=network[:network.index("    out+='<section id=\"network\">")]
            network=prefix+'''    enabled=st.get('ssh_enabled',True)
    out+='<section id="network"><h2>Management network</h2><div class="settingsrow"><span>Interface / address</span><strong>'+esc(st['interface'])+' · '+esc(st['bind'])+'</strong></div><div class="settingsrow"><span>HTTPS port</span><strong>8443</strong></div><div class="settingsrow"><span>Authorized browser networks</span><strong>'+esc(st['clients'])+'</strong></div><div class="settingsrow"><span>SSH access · TCP 22</span><strong class="'+('good' if enabled else 'muted')+'">'+('Enabled' if enabled else 'Disabled')+'</strong></div><div class="actions">'+ui_button('Edit network','edit-network')+ui_button('SSH settings','edit-ssh')+'</div></section>'
'''
            network+="    out+=ui_details('edit-network','Edit management network','<p class=\"warn\">HTTPS restarts after applying settings. Select an existing interface and retain VM console access; no timed rollback.</p>'+"+forms['save_management']+")\n"
            network+="    out+=ui_details('edit-ssh','SSH management','<p class=\"muted\">SSH access is independent of the browser allowlist. Linux SSH authentication is unchanged. Disabling SSH may disconnect active sessions.</p>'+"+forms['save_ssh']+")\n"
        else:
            # Common source used by CI lacks the local management settings.
            network+="    out+='<section id=\"network\"><h2>Management network</h2><p>'+esc(st['bind'])+'</p></section>'\n"
        return DASH.replace('__NETWORK__',network.rstrip('\n'))
    s=change_func(s,'dashboard',dash)
    s=once(s,'def dashboard(csrf,s,msg=',HELPERS+'def dashboard(csrf,s,msg=')
    s=once(s,'class Handler(', 'UI_THEME_JS='+repr(THEME_JS)+'\nUI_LAYOUT_JS='+repr(LAYOUT_JS)+'\n\nclass Handler(')
    def get(t):
        return once(t,'    def do_GET(self):\n', '''    def do_GET(self):
        if self.path in ('/appearance.js','/layout.js'):
            if not self.valid_host(): return self.send('Invalid Host',400)
            if self.path=='/layout.js' and not self.server.sessions.get(self.token()): return self.send('Unauthorized',401)
            payload=(UI_THEME_JS if self.path=='/appearance.js' else UI_LAYOUT_JS).encode('utf-8')
            self.send_response(200); self.close_connection=True
            self.send_header('Content-Type','application/javascript; charset=utf-8')
            self.send_header('Content-Length',str(len(payload))); self.send_header('Cache-Control','no-store')
            self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Connection','close')
            self.end_headers(); self.wfile.write(payload); return
''')
    s=change_func(s,'do_GET',get,'Handler')
    # Explicit anchor; avoid browser filling administrator credentials into SNMP fields.
    def field_safe(t):
        t=once(t,'    return ','''    autocomplete=' autocomplete="off"' if k=='user' else (' autocomplete="new-password"' if k in ('authpass','privpass','community','new','repeat') else ' autocomplete="current-password"' if k in ('password','current') else ' autocomplete="username"' if k=='username' else '')
    return ''')
        return once(t,"+'></label>'","+autocomplete+'></label>'")
    s=change_func(s,'field',field_safe)
    # Update the old HTTPS assertion for the approved new landing-page title.
    s=s.replace("self.assertIn('Cluster overview',body)","self.assertIn('Dashboard',body)")
    return s

def unit_checks(core,web):
    import html, time as tm
    tree=ast.parse(web)
    names={'esc','hidden','field','select','check','form','wrap','ups_form','node_form','dashboard','local_control','ui_legend','ui_button','ui_details','ui_subnav','ui_policy','login_page'}
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    ns={'html':html,'time':tm,'CSS':UI_CSS}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),'<ui checks>','exec'),ns)
    d={'ups':[{'ip':'192.0.2.2','name':'<Example>','version':'3','auth':'MD5','privacy':'DES'}],'nodes':[{'ip':'192.0.2.3','name':'Node','local':True,'pinned':True}],'monitor':True,'mode':'ups','firewall':True,'external_host':False,'policy':{'poll':5,'charge':30,'runtime':10,'confirm':3,'loss_timeout':0},'settings':{'bind':'192.0.2.1','interface':'eth0','clients':'192.0.2.0/24','ssh_enabled':True}}
    page=ns['dashboard']('TOKEN',d)
    for v in ('data-page="dashboard"','data-page="ups"','data-page="protection"','data-page="events"','data-page="settings"','id="local-live-telemetry"','id="ui-dialog"','&lt;Example&gt;','MD5','DES','name="csrf"','name="action"','/appearance.js','/layout.js','/pveups-local.js','data-local-probe','formaction="/probe"','autocomplete="new-password"','name="hostkey"'):
        assert v in page,v
    assert '<Example>' not in page
    assert 'DRY RUN' in page and 'Live shutdown disabled' in page
    assert 'appearance.js' in ns['login_page']()
    assert '[data-theme=light]' in UI_CSS and 'localStorage' in THEME_JS
    d['nodes']=[]; d['ups']=[]; d['monitor']=False
    empty=ns['dashboard']('TOKEN',d)
    assert 'No UPS devices configured' in empty and 'No nodes configured' in empty
    assert 'disabled aria-disabled="true"' in empty
    print('PASS: compact navigation, dual themes, safe HTML, dialogs, retained forms, empty-state controls and login appearance.',flush=True)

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
        backup_dir=Path(tempfile.mkdtemp(prefix='pveups-local-0.3.5-',dir='/var/backups'))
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
