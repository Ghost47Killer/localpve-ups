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
"""One-run Proxmox enrollment and combined trust verification."""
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

VERSION = '0.4.5-local-lab-web'
BASE = '0.4.4-local-lab-web'
SUPPORTED = ('0.4.0-local-lab-web','0.4.1-local-lab-web','0.4.2-local-lab-web','0.4.3-local-lab-web',BASE)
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

TILE_CSS = """
.settings-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;align-items:stretch}
.settings-grid>div{display:flex;flex-direction:column;min-width:0}
.settings-grid>div>section{flex:1;margin:0;min-width:0}
.settings-grid .settingsrow{padding:7px 0;align-items:baseline}
.settings-grid .settingsrow strong{text-align:right;overflow-wrap:anywhere;min-width:0}
.settings-grid h2{margin-bottom:8px}
.settings-grid .actions{margin-top:10px}
.settings-grid .grid{grid-template-columns:minmax(0,1fr)}
.settings-grid input[type=number]{max-width:150px}
.settings-grid .muted{font-size:12px}
.settings-grid .settingsrow span{min-width:0}
.settings-grid .settings-caption{margin-bottom:8px}
@media(max-width:760px){.settings-grid{grid-template-columns:minmax(0,1fr)}}
"""

def replace_assignment(s,name,change):
    tree=ast.parse(s)
    nodes=[n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id==name for x in n.targets)]
    require(len(nodes)==1,'Expected assignment '+name)
    n=nodes[0]; lines=s.splitlines(keepends=True); v=ast.literal_eval(n.value)
    return ''.join(lines[:n.lineno-1])+name+'='+repr(change(v))+'\n'+''.join(lines[n.end_lineno:])

def normalize_040(s):
    s=replace_assignment(s,'CSS',lambda v:v+TILE_CSS)
    def layout(js):
        js=once(js,"const defaults={protection:'nodes',settings:'network'};","const defaults={protection:'nodes'};")
        js=once(js,"let selection='dashboard';","let selection='dashboard',resultPage=null;")
        js=once(js," selection=target;const page=sub[target]||target,tab=sub[target]?target:defaults[page];"," if(sub[target]==='settings')target='settings';\n selection=target;const page=sub[target]||target,tab=sub[target]?target:defaults[page];\n const result=document.getElementById('ui-action-result');\n if(result){if(resultPage===null)resultPage=page;result.hidden=resultPage!==page;}")
        js=once(js,"window.addEventListener('hashchange',route);route();","window.addEventListener('hashchange',route);route();\nconst dismiss=document.getElementById('ui-dismiss-result');if(dismiss)dismiss.addEventListener('click',()=>{const result=document.getElementById('ui-action-result');if(result)result.remove();});")
        js=once(js,"if(log&&search&&selection==='events')","if(log&&search&&resultPage==='events')")
        return js
    s=replace_assignment(s,'UI_LAYOUT_JS',layout)
    def dashboard(t):
        t=once(t,"<section class=\"result'+(' error' if error else '')+'\"><div class=\"panelhead\"><h2>'+('Action failed' if error else 'Result')+'</h2></div>","<section id=\"ui-action-result\" class=\"result'+(' error' if error else '')+'\"><div class=\"panelhead\"><h2>'+('Action failed' if error else 'Result')+'</h2><button type=\"button\" id=\"ui-dismiss-result\" class=\"secondary\" aria-label=\"Dismiss result\">Dismiss</button></div>")
        t=once(t,"<div data-page=\"settings\" id=\"settings\"><h1>Settings</h1>'+ui_subnav([('network','Network'),('security','Security'),('monitoring','Monitoring'),('backups','Backup & updates')])","<div data-page=\"settings\" id=\"settings\"><div class=\"toolbar\"><h1>Settings</h1></div><div class=\"settings-grid\">'")
        for key in ('network','security','monitoring','backups'):
            t=once(t,'data-subpage="'+key+'"','data-settings-tile="'+key+'"')
        t=once(t,'<h2>Application</h2>','<h2>Backup &amp; updates</h2>')
        t=once(t,'Browser updates are not implemented.</p></section><section><h2>Private local backups</h2>','Browser updates are not implemented.</p><h3>Private local backups</h3>')
        t=once(t,'0.4.0-local</strong>','0.4.1-local</strong>')
        t=once(t,"'List backups','secondary',True)+'</section></div></div>'","'List backups','secondary',True)+'</section></div></div></div>'")
        return t
    s=change_func(s,'dashboard',dashboard)
    s=change_func(s,'wrap',lambda t:once(t,'<small>0.4.0</small>','<small>0.4.1</small>'))
    return s


AUDIT_CSS = """
.event-log{margin:0;max-height:440px;min-height:100px;overflow:auto;white-space:pre-wrap;font-size:12px;line-height:1.5}
.event-controls{display:flex;gap:8px;align-items:end;flex-wrap:wrap;margin-bottom:8px}
.event-controls label{margin:0;min-width:140px;flex:1}
.event-controls select,.event-controls input{margin-bottom:0}
.event-log-status{font-size:11px;color:var(--mut);margin:6px 0}
[data-result-route]{margin-bottom:10px}
"""

EVENT_PAGE = '''<div data-page="events" id="events"><div class="toolbar"><h1>Events &amp; incidents</h1></div><section><div class="panelhead"><h2>Monitoring logs</h2>'''+'''__LOG_FORM__'''+'''</div><div class="event-controls"><label>Level<select id="event-level"><option value="all">All levels</option><option value="warning">Warnings</option><option value="error">Errors / critical</option><option value="info">Information</option></select></label><label>Search<input id="event-search" placeholder="Filter log lines" autocomplete="off"></label></div><p id="event-log-status" class="event-log-status" role="status">Load recent monitoring logs.</p><pre id="event-log" class="event-log" tabindex="0">No logs loaded.</pre></section><section><h2>Latest incident</h2>__INCIDENT__</section></div>'''

ROUTE_HELPER = '''def ui_action_route(action,requested=''):
    allowed={'test_ups_all':('dashboard','ups'),'stop':('dashboard','simulation'),'policy':('policy','settings')}
    if action in allowed:
        return requested if requested in allowed[action] else allowed[action][0]
    return {'logs':'events','save_ups':'ups','remove_ups':'ups','test_ups':'ups','start_ups':'dashboard','save_node':'nodes','remove_node':'nodes','enroll':'nodes','pin':'nodes','test_node':'nodes','test':'simulation','start':'simulation','simulate':'simulation','save_management':'settings','save_ssh':'settings','backup':'settings','backups':'settings','password':'settings'}.get(action,'dashboard')

def ui_place_feedback(out,feedback,route):
    if not feedback: return out
    valid=('dashboard','ups','nodes','policy','simulation','events','settings')
    route=route if route in valid else 'dashboard'
    key='data-subpage' if route in ('nodes','policy','simulation') else 'data-page'
    anchor='<div '+key+'="'+route+'" id="'+route+'">'
    if out.count(anchor)!=1: raise ValueError('Invalid UI result destination.')
    return out.replace(anchor,anchor+'<div data-result-route="'+route+'">'+feedback+'</div>',1)

'''

LOG_JS = r"""(function(){
'use strict';
const form=document.querySelector('#events form input[name="action"][value="logs"]')?.form;
const output=document.getElementById('event-log'),status=document.getElementById('event-log-status'),search=document.getElementById('event-search'),level=document.getElementById('event-level');
if(!form||!output||!status||!search||!level)return;
let lines=[],loaded=false,busy=false;
function filter(){
 if(!loaded)return;
 const q=search.value.toLowerCase(),l=level.value;
 const matches=lines.filter(line=>{
  const match=line.match(/\b(DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL)\b/);
  const type=match?match[1]:'';
  return line.toLowerCase().includes(q)&&(l==='all'||(l==='warning'&&['WARN','WARNING'].includes(type))||(l==='error'&&['ERROR','CRITICAL'].includes(type))||(l==='info'&&type==='INFO'));
 });
 output.textContent=matches.join('\n')||'No matching log lines.';
 status.textContent=matches.length+' / '+lines.length+' lines · newest first';
}
search.addEventListener('input',filter);level.addEventListener('change',filter);
form.addEventListener('submit',async e=>{
 e.preventDefault();if(busy)return;
 const button=form.querySelector('button');busy=true;button.disabled=true;status.textContent='Loading logs…';
 try{
  const res=await fetch('/logs',{method:'POST',body:new URLSearchParams(new FormData(form)),credentials:'same-origin',cache:'no-store'});
  const text=await res.text();
  if(!res.ok){status.textContent='Log request failed (HTTP '+res.status+'). '+text;return;}
  lines=text.trim()?text.trimEnd().split('\n').reverse():[];loaded=true;filter();output.scrollTop=0;
 }catch{status.textContent='Could not load logs. Retry; previous readings are retained.';}
 finally{busy=false;button.disabled=false;}
});
})();"""

def inventory_patch_core(s):
    matches=[v for v in SUPPORTED if "VERSION='"+v+"'" in s]
    require(len(matches)==1,'Unexpected core version.')
    return once(s,"VERSION='"+matches[0]+"'","VERSION='"+VERSION+"'")

def audit_patch_web(s):
    if '<small>0.4.0</small>' in s: s=normalize_040(s)
    s=replace_assignment(s,'CSS',lambda v:v+AUDIT_CSS)
    def layout(js):
        js=once(js,"let selection='dashboard',resultPage=null;","let selection='dashboard',initial=true;")
        js=once(js," let target=location.hash.slice(1);"," let target=location.hash.slice(1);\n const result=document.querySelector('[data-result-route]');\n if(initial&&result){target=result.dataset.resultRoute;history.replaceState(null,'',location.pathname+location.search+'#'+target);}\n initial=false;")
        js=once(js," const result=document.getElementById('ui-action-result');\n if(result){if(resultPage===null)resultPage=page;result.hidden=resultPage!==page;}","")
        js=once(js," try{sessionStorage.setItem('pveups-page',selection)}catch{}"," const source=form.querySelector('input[name=\"_ui_page\"]')||document.createElement('input');\n source.type='hidden';source.name='_ui_page';source.value=selection;if(!source.isConnected)form.appendChild(source);\n try{sessionStorage.setItem('pveups-page',selection)}catch{}")
        start=js.index("const log=document.getElementById('local-action-result')")
        end=js.index("})();",start)
        js=js[:start]+js[end:]
        js=once(js,"placeholder.replaceWith(moved);moved.open=false;","placeholder.replaceWith(moved);moved.open=false;for(const input of moved.querySelectorAll('input[type=password]'))input.value='';for(const result of moved.querySelectorAll('.local-probe-result')){result.textContent='';result.hidden=true;}")
        return js
    s=replace_assignment(s,'UI_LAYOUT_JS',layout)
    def live(js):
        js=once(js,"if(!live||document.hidden||probeBusy)return;","if(!live||document.hidden||probeBusy)return;\n  const dashboard=document.getElementById('dashboard'),ups=document.getElementById('ups');\n  if(dashboard?.hidden&&ups?.hidden)return;")
        js=once(js," live.replaceChildren();"," const focused=document.activeElement?.dataset?.dialog;const hadFocus=live.contains(document.activeElement);\n live.replaceChildren();")
        js=once(js," if(!d.ups.length)add(live"," if(hadFocus&&focused){const b=Array.from(live.querySelectorAll('[data-dialog]')).find(x=>x.dataset.dialog===focused);if(b)b.focus({preventScroll:true});}\n if(!d.ups.length)add(live")
        js=once(js,"}catch{if(note)note.textContent='Live refresh unavailable; retrying. Displayed readings may be stale.';if(live)for(const card of live.querySelectorAll('.ups-card')){card.className='tile ups-card muted';const state=card.querySelector('.state');if(state)state.textContent='Refresh unavailable — stale';}}","}catch{if(note)note.textContent='Live refresh unavailable; retrying. Displayed readings may be stale.';set('online-count','—');if(live)for(const card of live.querySelectorAll('.ups-card')){card.className='tile ups-card muted';const state=card.querySelector('.state');if(state)state.textContent='Refresh unavailable — stale';}for(const cell of document.querySelectorAll('[data-reading=\"state\"]')){cell.textContent='Refresh unavailable — stale';cell.className='state muted';}for(const cell of document.querySelectorAll('[id^=\"detail-\"][id$=\"-state\"]'))cell.textContent='Refresh unavailable — stale';}")
        return js
    s=replace_assignment(s,'LOCAL_DASHBOARD_JS',live)
    s=once(s,'UI_LAYOUT_JS=', 'UI_LOG_JS='+repr(LOG_JS)+'\nUI_LAYOUT_JS=')
    def dash(t):
        t=once(t,"def dashboard(csrf,s,msg='',error=False,result=None):","def dashboard(csrf,s,msg='',error=False,result=None,page='dashboard'):")
        t=once(t,"    out+='<div data-page=\"dashboard\"","    feedback=out; out=''\n    out+='<div data-page=\"dashboard\"")
        a=t.index("    out+='<div data-page=\"events\"")
        b=t.index("\n",a)
        event=EVENT_PAGE.replace('__LOG_FORM__', "'+form(csrf,'logs','','Refresh logs','secondary',True)+'").replace('__INCIDENT__'," <pre>'+esc('No incident recorded' if s.get('incident') in (None,'null','') else s.get('incident'))+'</pre>")
        t=t[:a]+"    out+='"+event+"'"+t[b:]
        t=once(t,"    return wrap(out,csrf=csrf)","    out=ui_place_feedback(out,feedback,page)\n    return wrap(out,csrf=csrf)")
        t=once(t,'<script src="/layout.js" defer></script>','<script src="/layout.js" defer></script><script src="/events.js" defer></script>')
        t=once(t,'0.4.1-local</strong>','0.4.2-local</strong>')
        return t
    s=change_func(s,'dashboard',dash)
    s=once(s,'def dashboard(csrf,s,msg=',ROUTE_HELPER+'def dashboard(csrf,s,msg=')
    s=change_func(s,'wrap',lambda t:once(t,'<small>0.4.1</small>','<small>0.4.2</small>'))
    def get(t):
        t=once(t,"('/appearance.js','/layout.js')","('/appearance.js','/layout.js','/events.js')")
        t=once(t,"if self.path=='/layout.js' and not","if self.path!='/appearance.js' and not")
        return once(t,"(UI_THEME_JS if self.path=='/appearance.js' else UI_LAYOUT_JS)","({'/appearance.js':UI_THEME_JS,'/layout.js':UI_LAYOUT_JS,'/events.js':UI_LOG_JS}[self.path])")
    s=change_func(s,'do_GET',get,'Handler')
    def post(t):
        t=once(t,"('/action','/probe')","('/action','/probe','/logs')")
        t=once(t,"        action=f.pop('action','')","""        action=f.pop('action','')
        self.ui_result_page=ui_action_route(action,f.pop('_ui_page',''))
        if self.path=='/logs':
            if action!='logs': return self.send('Invalid log action.',400,plain=True)
            try: return self.send(str(ui_rpc('logs',{})),plain=True)
            except (ValueError,OSError,KeyError) as e:
                return self.send(str(e) if isinstance(e,ValueError) else 'Log service unavailable.',422,plain=True)""")
        t=once(t,"            result=rpc(action,f)","            result=ui_rpc(action,f)")
        return t
    s=change_func(s,'do_POST',post,'Handler')
    s=change_func(s,'render_dashboard',lambda t:once(t,"dashboard(csrf,rpc('status'),msg,error,result)","dashboard(csrf,ui_rpc('status',{}),msg,error,result,page=getattr(self,'ui_result_page','dashboard'))"),'Handler')
    s=once(s,'def rpc(action,fields=None):', '''def ui_rpc(action,fields):
    # Retry only an explicit pre-dispatch broker-lock rejection, never a
    # timeout, transport failure, or result that may follow a mutation.
    for i in range(5):
        try: return rpc(action,fields)
        except ValueError as e:
            if str(e)!='Another operation is running; retry when it finishes.' or i==4: raise
            time.sleep(.25)

def rpc(action,fields=None):''')
    return s

def audit_unit_checks(core,web):
    tree=ast.parse(web)
    names={'ui_action_route','ui_place_feedback'}
    ns={}
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names],type_ignores=[]),'<route checks>','exec'),ns)
    route=ns['ui_action_route']; place=ns['ui_place_feedback']
    assert route('logs','settings')=='events'
    assert route('policy','settings')=='settings'
    assert route('start','settings')=='simulation'
    assert route('backup','events')=='settings'
    html='<div data-page="dashboard" id="dashboard">A</div><div data-page="events" id="events">B</div>'
    assert place(html,'RESULT','events')=='<div data-page="dashboard" id="dashboard">A</div><div data-page="events" id="events"><div data-result-route="events">RESULT</div>B</div>'
    _,handler=find_func(web,'do_POST','Handler')
    assert "if self.path=='/logs':" in handler and "if action!='logs':" in handler
    assert handler.index('compare_digest')<handler.index("if self.path=='/logs':")
    _,dash=find_func(web,'dashboard')
    assert 'id="event-log"' in dash and 'ui_place_feedback(out,feedback,page)' in dash
    print('PASS: server-scoped results, fixed log route, existing CSRF gate, action routing and settings compatibility.',flush=True)


# Optional inventory fields are presentation metadata, never protection inputs.
META_HELPER = '''def ups_metadata(value):
    if not isinstance(value,str): fail('Invalid UPS metadata.')
    value=value.strip()
    if len(value)>80 or (value and not value.isprintable()):
        fail('Brand and location must be printable text of at most 80 characters.')
    return value

'''

def inventory_patch_web(s):
    if '<small>0.4.2</small>' not in s:
        s=audit_patch_web(s)
    s=once(s,'def validate_draft(d):',META_HELPER+'def validate_draft(d):')
    s=change_func(s,'validate_draft',lambda t:once(t,"        label(u['name'])","        label(u['name'])\n        for k in ('brand','location'): ups_metadata(u.get(k,''))"))
    s=change_func(s,'sanitized',lambda t:once(t,"('ip','name','version')","('ip','name','version','brand','location')"))
    s=change_func(s,'perform',lambda t:once(t,"        u={'ip':a,'name':label(f['name']),'version':v}","        u={'ip':a,'name':label(f['name']),'version':v}\n        for k in ('brand','location'):\n            u[k]=ups_metadata(f.get(k,old.get(k,'')))"))
    def form(t):
        return once(t,"+field('ip','UPS IPv4',u.get('ip',''))+'</div>'","+field('ip','UPS IPv4',u.get('ip',''))+field('brand','Brand',u.get('brand',''),'text',False,'e.g. Eaton')+field('location','Location',u.get('location',''),'text',False,'e.g. Server room / Rack A')+'</div>'")
    s=change_func(s,'ups_form',form)
    def dashboard(t):
        t=once(t,'<th>Device</th><th>Status</th>','<th>Device</th><th>Brand</th><th>Location</th><th>Status</th>')
        t=once(t,"esc(u['version'])+'</small></td><td data-reading=\"state\">","esc(u['version'])+'</small></td><td>'+esc(u.get('brand') or '—')+'</td><td>'+esc(u.get('location') or '—')+'</td><td data-reading=\"state\">")
        t=once(t,"        details='<div class=\"settingsrow\"><span>IP address</span><strong>'+suffix+'</strong></div>'","        details='<div class=\"settingsrow\"><span>IP address</span><strong>'+suffix+'</strong></div>'+''.join('<div class=\"settingsrow\"><span>'+title+'</span><strong>'+esc(u.get(k) or 'Not set')+'</strong></div>' for k,title in [('brand','Brand'),('location','Location')])")
        return once(t,'0.4.2-local</strong>','0.4.3-local</strong>')
    s=change_func(s,'dashboard',dashboard)
    s=change_func(s,'wrap',lambda t:once(t,'<small>0.4.2</small>','<small>0.4.3</small>'))
    s=replace_assignment(s,'LOCAL_DASHBOARD_JS',lambda js:once(js,"add(identity,'small',u.ip+' · SNMP v'+u.version);","add(identity,'small',u.ip+' · SNMP v'+u.version);const metadata=[u.brand,u.location].filter(Boolean).join(' · ');if(metadata)add(identity,'div',metadata,'muted small');"))
    s=replace_assignment(s,'CSS',lambda css:css+'\n#ups td:nth-child(2),#ups td:nth-child(3){max-width:230px;white-space:normal;overflow-wrap:anywhere}.ups-card .panelhead>div{min-width:0;overflow-wrap:anywhere}\n')
    return s

def inventory_unit_checks(core,web):
    audit_unit_checks(core,web)
    import html
    tree=ast.parse(web)
    names={'fail','ups_metadata','sanitized','perform','ups_form','field','esc','hidden','select','check','form','text','label','credential','replace'}
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    ns={'html':html,'POLICY':{},'core':mock.Mock(),'addr':lambda a:a,'save_config':mock.Mock(),'local_probe':mock.Mock(return_value='PASS')}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),'<inventory checks>','exec'),ns)
    u={'ip':'192.0.2.2','name':'Main','version':'3','auth':'MD5','privacy':'DES','user':'readuser','authpass':'secret-auth','privpass':'secret-priv'}
    fields={'ip':u['ip'],'name':'Main','version':'3','auth':'MD5','privacy':'DES','brand':' Eaton ','location':'Rack A / Café'}
    def save(fields,old):
        d={'ups':[dict(old)],'nodes':[]}
        ns['draft']=lambda:d
        ns['perform']('save_ups',fields)
        return d
    d=save(fields,u)
    actual=d['ups'][0]
    assert actual['brand']=='Eaton' and actual['location']=='Rack A / Café'
    for k in u: assert actual[k]==u[k],k
    visible=ns['sanitized'](d)['ups'][0]
    assert visible['brand']=='Eaton' and visible['location']=='Rack A / Café'
    assert 'secret-' not in json.dumps(visible)
    legacy=ns['sanitized']({'ups':[u],'nodes':[]})['ups'][0]
    assert legacy.get('brand','')=='' and legacy.get('location','')==''
    edit=ns['ups_form']('TOKEN',visible)
    assert 'name="brand"' in edit and 'value="Eaton"' in edit and 'name="location"' in edit
    assert 'secret-' not in edit
    assert ns['ups_metadata']('  ')=='' and ns['ups_metadata']('X'*80)=='X'*80
    for bad in ('X'*81,'bad\nvalue','bad\x00value',None):
        try: ns['ups_metadata'](bad)
        except ValueError: pass
        else: raise AssertionError('Accepted invalid metadata.')
    omitted={k:v for k,v in fields.items() if k not in ('brand','location')}
    assert save(omitted,actual)['ups'][0]['location']==actual['location']
    assert save(dict(fields,brand='',location=''),actual)['ups'][0]['brand']==''
    ns['save_config'].reset_mock()
    pending=save(dict(fields,probe='yes'),u)
    ns['save_config'].assert_not_called()
    ns['local_probe'].assert_called_once()
    assert pending['ups']==[u]
    print('PASS: optional metadata, credential preservation, legacy records, explicit clearing, safe rendering, and read-only probe.',flush=True)


SUDO_HELPER = '''def ensure_host_sudo():
    import shutil
    if shutil.which('sudo') and shutil.which('visudo'):
        say('[OK] sudo already installed.')
        return
    if shutil.which('sudo') or shutil.which('visudo'):
        fail('Incomplete sudo installation; repair the package before enrollment.')
    if not shutil.which('apt-get'):
        fail('APT unavailable; cannot install the required sudo package.')
    say('[DEPENDENCY] sudo is missing; installing from configured APT repositories.')
    env=dict(os.environ,DEBIAN_FRONTEND='noninteractive')
    try:
        run(['apt-get','-o','APT::Update::Error-Mode=any','update'],env=env)
        run(['apt-get','-o','DPkg::Lock::Timeout=30','install','-y','--no-install-recommends','--no-remove','sudo'],env=env)
    except sp.CalledProcessError:
        fail('sudo installation failed. Check the host APT repositories, subscription, connectivity and package locks. No repository changes were made.')
    if not shutil.which('sudo') or not shutil.which('visudo'):
        fail('sudo package did not provide the required executables.')
    say('[OK] sudo installed.')

'''

def adaptive_patch_core(s):
    s=inventory_patch_core(s)
    s=once(s,'def host_setup(src=None, key=None):',SUDO_HELPER+'def host_setup(src=None, key=None):')
    def setup(t):
        t=once(t,'def host_setup(src=None, key=None):','def host_setup(src=None, key=None, target=None):')
        a=t.index("    for c in ('sudo','visudo','sshd','ssh-keygen','systemctl'):")
        b=t.index("    if (HB/'.managed').is_file()",a)
        t=t[:a]+'''    import shutil
    say('[1/4] Detecting Proxmox host and prerequisites')
    for c in ('sshd','ssh-keygen','systemctl','ip','ss','useradd','userdel','passwd','logger'):
        if not shutil.which(c): fail('Missing host prerequisite: '+c+'. No SSH or cluster settings changed.')
    src=ip(src or prompt('PVEUPS VM management source IPv4')); key=keyline(key or prompt('Paste VM public key'))
    say('Host: '+capture(['hostname'])+' | '+capture(['pveversion']))
    say('Controller source: '+src)
    if target is not None:
        target=ip(target)
        addresses=[line.split()[3].split('/')[0] for line in capture(['ip','-4','-o','addr','show']).splitlines() if len(line.split())>=4]
        if target not in addresses: fail('Wrong Proxmox node: target IP not assigned locally.')
        say('Target: '+target+' | TCP 22')
    say('Return route: '+capture(['ip','-4','route','get',src]))
    run(['sshd','-t'])
    sockets=capture(['ss','-H','-lnt']).splitlines()
    listeners={line.split()[3] for line in sockets if len(line.split())>3}
    if not ({'0.0.0.0:22','*:22','[::]:22'} & listeners or (target and target+':22' in listeners)):
        fail('No compatible SSH listener on TCP 22. Check the host SSH configuration; no changes made.')
    hostkey=keyline(Path('/etc/ssh/ssh_host_ed25519_key.pub').read_text())
    say('[2/4] Checking sudo dependency')
    ensure_host_sudo()
    run(['visudo','-c'])
'''+t[b:]
        t=once(t,"    if not yes('Create local restricted account and sudo rule (no SSH reload or config edits)?',True): return","    say('[3/4] Creating restricted local enrollment (no SSH reload or cluster edits)')")
        t=once(t,"        host_verify(src)\n    except BaseException:","        say('[4/4] Verifying restricted account and sudo policy')\n        host_verify(src)\n    except BaseException:")
        return t
    s=change_func(s,'host_setup',setup)
    def enrollment(t):
        t=once(t,'verify_ssh_policy,host_verify,host_setup,host_remove','verify_ssh_policy,host_verify,ensure_host_sudo,host_setup,host_remove')
        t=once(t,'host_setup(SOURCE,PUBLIC_KEY)','host_setup(SOURCE,PUBLIC_KEY,TARGET)')
        t=once(t,"sudo required; no packages installed","sudo missing: use the Proxmox root console; the script will install sudo automatically")
        return t
    s=change_func(s,'enrollment_text',enrollment)
    # The former test prohibited any APT operation. Now only sudo installation is permitted.
    s=once(s,"self.assertNotIn('apt-get',payload)","self.assertIn('apt-get',payload); self.assertIn('--no-remove',payload); self.assertNotIn('apt-get upgrade',payload)")
    return s

def adaptive_patch_web(s):
    if '<small>0.4.3</small>' not in s: s=inventory_patch_web(s)
    s=change_func(s,'wrap',lambda t:once(t,'<small>0.4.3</small>','<small>0.4.4</small>'))
    def dash(t):
        t=once(t,'0.4.3-local</strong>','0.4.4-local</strong>')
        return once(t,'Run on the trusted Proxmox console. No private key is included. Save privately for removal; copy the host public key to pin it.','Run on the target Proxmox root console (or an existing sudo administrator). Missing sudo is installed automatically; the target and prerequisites are checked. No private key is included. Save the script privately for removal; copy the host public key to pin it.')
    return change_func(s,'dashboard',dash)

def adaptive_unit_checks(core,web):
    inventory_unit_checks(core,web)
    import shutil
    tree=ast.parse(core)
    helper=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='ensure_host_sudo')
    def fail(msg): raise RuntimeError(msg)
    ns={'say':mock.Mock(),'run':mock.Mock(),'os':os,'sp':sp,'fail':fail}
    exec(compile(ast.Module(body=[helper],type_ignores=[]),'<sudo dependency>','exec'),ns)
    with mock.patch.object(shutil,'which',return_value='/usr/bin/tool'):
        ns['ensure_host_sudo']()
    ns['run'].assert_not_called()
    available={'apt-get':'/usr/bin/apt-get'}
    def install(args,**kw):
        if args[1:]==['-o','DPkg::Lock::Timeout=30','install','-y','--no-install-recommends','--no-remove','sudo']:
            available.update(sudo='/usr/bin/sudo',visudo='/usr/sbin/visudo')
    ns['run'].side_effect=install
    with mock.patch.object(shutil,'which',side_effect=lambda n:available.get(n)):
        ns['ensure_host_sudo']()
    assert ns['run'].call_count==2
    assert ns['run'].call_args_list[0].args[0]==['apt-get','-o','APT::Update::Error-Mode=any','update']
    assert ns['run'].call_args_list[1].args[0][-1]=='sudo'
    assert ns['run'].call_args.kwargs['env']['DEBIAN_FRONTEND']=='noninteractive'
    ns['run'].reset_mock();ns['run'].side_effect=sp.CalledProcessError(100,['apt-get'])
    with mock.patch.object(shutil,'which',side_effect=lambda n:'/usr/bin/apt-get' if n=='apt-get' else None):
        try: ns['ensure_host_sudo']()
        except RuntimeError as e: assert 'repository changes' in str(e)
        else: raise AssertionError('APT failure not handled')
    assert ns['run'].call_count==1
    _,host=find_func(core,'host_setup')
    assert host.index('target not in addresses')<host.index('ensure_host_sudo()')
    assert host.index("run(['sshd','-t'])")<host.index('ensure_host_sudo()')
    assert "if not yes('Create local restricted" not in host
    print('PASS: sudo already present, automatic install, APT failure, target checks and noninteractive enrollment.',flush=True)


def patch_core(s):
    if "VERSION='"+BASE+"'" in s:
        s=once(s,"VERSION='"+BASE+"'","VERSION='"+VERSION+"'")
    else:
        s=adaptive_patch_core(s)
    def setup(t):
        t=once(t,"        put(SHELL,RECEIVER,0o755);","        if not SHELL.parent.exists():\n            SHELL.parent.mkdir(mode=0o755,parents=True)\n            SHELL.parent.chmod(0o755)\n        if SHELL.parent.is_symlink() or SHELL.parent.stat().st_uid!=0 or SHELL.parent.stat().st_mode & 0o022:\n            fail('Unsafe receiver directory; inspect '+str(SHELL.parent))\n        put(SHELL,RECEIVER,0o755);")
        t=once(t,"        run(['passwd','-l',HOST]);","        run(['passwd','-l',HOST]);")
        # Verify the account can actually traverse the receiver directory. Use
        # the existing sudo dependency without running the receiver or poweroff.
        return once(t,"        say('[4/4] Verifying restricted account and sudo policy')","        run(['sudo','-n','-u',HOST,'--','/usr/bin/test','-x',str(SHELL)])\n        run(['sudo','-n','-u',HOST,'--','/usr/bin/test','-r',str(AUTHKEY)])\n        say('[4/4] Verifying restricted account and sudo policy')")
    s=change_func(s,'host_setup',setup)
    return s

def patch_web(s):
    if '<small>0.4.4</small>' not in s: s=adaptive_patch_web(s)
    s=change_func(s,'wrap',lambda t:once(t,'<small>0.4.4</small>','<small>0.4.5</small>'))
    def perform(t):
        return once(t,"        n['hostkey']=k; save_config(d); return 'Host key pinned. Test restricted SSH now.'",'''        n['hostkey']=k; save_config(d)
        try:
            report=monitor_command('web-test-node',n['ip'],timeout=100)
        except (DiagnosticError,sp.SubprocessError,OSError):
            return 'Host key pinned, but restricted SSH verification failed. Monitoring remains stopped. Use Test restricted SSH to inspect and retry; do not enable protection.'
        return 'Host key pinned and restricted SSH verified (dry run only). Monitoring remains stopped.\\n'+report''')
    s=change_func(s,'perform',perform)
    def dash(t):
        t=once(t,'0.4.4-local</strong>','0.4.5-local</strong>')
        t=once(t,"'Pin host key'","'Pin & verify'")
        return once(t,'Save the script privately for removal; copy the host public key to pin it.','Save the script privately for removal. Copy the HOST public key from the trusted Proxmox console, then select Pin &amp; verify. The controller initiates SSH to the host; no SSH into the controller is required.')
    s=change_func(s,'dashboard',dash)
    # Ensure the dialog cleanup also runs synchronously when Close is clicked,
    # rather than depending on a deferred native close event.
    s=replace_assignment(s,'UI_LAYOUT_JS',lambda js:once(js,"function close(){if(!modal)return;if(modal.open)modal.close();else restore();}","function close(){if(!modal)return;if(modal.open)modal.close();restore();}"))
    return s

def unit_checks(core,web):
    adaptive_unit_checks(core,web)
    import types
    tree=ast.parse(web)
    names={'perform','fail','find'}
    ns={'core':mock.Mock(),'addr':lambda x:x,'save_config':mock.Mock(),'monitor_command':mock.Mock(return_value='PVEUPS_CHECK_SAFE\\nPVEUPS_ACK_DRY_RUN'),'DiagnosticError':ValueError,'sp':sp}
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names],type_ignores=[]),'<enrollment verify>','exec'),ns)
    node={'ip':'192.0.2.3','name':'pve','local':False,'hostkey':''}
    config={'ups':[],'nodes':[node]}
    ns['draft']=lambda:config
    c=ns['core'].return_value
    c.keyline.side_effect=lambda key:key
    c.keypath.return_value.is_file.return_value=True
    key='ssh-ed25519 TEST'
    result=ns['perform']('pin',{'ip':node['ip'],'hostkey':key})
    assert 'restricted SSH verified' in result and 'PVEUPS_ACK_DRY_RUN' in result
    ns['save_config'].assert_called_once_with(config)
    ns['monitor_command'].assert_called_once_with('web-test-node',node['ip'],timeout=100)
    ns['save_config'].reset_mock(); ns['monitor_command'].reset_mock()
    try: ns['perform']('pin',{'ip':node['ip'],'hostkey':'ssh-ed25519 CHANGED'})
    except ValueError: pass
    else: raise AssertionError('Host key replacement accepted without confirmation.')
    ns['save_config'].assert_not_called();ns['monitor_command'].assert_not_called()
    ns['monitor_command'].side_effect=ValueError('test failed')
    result=ns['perform']('pin',{'ip':node['ip'],'hostkey':key})
    assert 'verification failed' in result and 'do not enable protection' in result
    print('PASS: one-run enrollment, explicit trust pin, immediate dry-run verification and failure handling.',flush=True)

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
    require(MARK.read_text().strip() in SUPPORTED,'Requires local 0.4.0 through 0.4.4; no changes made.')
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
        backup_dir=Path(tempfile.mkdtemp(prefix='pveups-local-pre-0.4.5-',dir='/var/backups'))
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
