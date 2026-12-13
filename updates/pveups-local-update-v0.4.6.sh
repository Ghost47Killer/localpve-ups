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
"""Guided Proxmox enrollment, Debian 13 SSH compatibility and colored scripts."""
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

VERSION = '0.4.6-local-lab-web'
BASE = '0.4.5-local-lab-web'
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


HOST_SAY = """def say(s):
    color=''
    if sys.stdout.isatty() and os.environ.get('TERM')!='dumb' and 'NO_COLOR' not in os.environ:
        if s.startswith(('[1/4]','[2/4]','[3/4]','[4/4]')): color='36'
        elif s.startswith(('[OK]','Existing matching')): color='32'
        elif s.startswith(('[DEPENDENCY]','LAB RECEIVER:')): color='33'
        elif s.startswith(('Host:','Controller source:','Target:','Return route:')): color='94'
    print(('\\033['+color+'m'+s+'\\033[0m') if color else s,flush=True)
"""

def patch_core(s):
    s=once(s,"VERSION='"+BASE+"'","VERSION='"+VERSION+"'")
    def policy(t):
        return once(t,"{'LANG','LC_*'}","{'LANG','LC_*','COLORTERM','NO_COLOR'}")
    s=change_func(s,'verify_ssh_policy',policy)
    s=change_func(s,'enrollment_text',lambda t:once(t,"    header += '''\nif __name__=='__main__':","    header += "+repr('\n'+HOST_SAY)+"\n    header += '''\nif __name__=='__main__':"))
    return s

ENROLLMENT_HELPER = '''def ui_enrollment_panel(csrf,n,result):
    a=n['ip']
    out='<div class="enrollment-step"><h3>1. Run the connecting script</h3><p>Open the physical Proxmox root console for '+esc(n['name'])+' (<strong>'+esc(a)+'</strong>). Copy and run the complete block once. Keep the downloaded script for removal.</p><p class="muted small">Detect environment → Install dependencies → Create restricted account → Verify permissions</p>'
    if result.get('script'):
        script="bash <<'PVEUPS_HOST_SCRIPT'\\n"+result['script']+"PVEUPS_HOST_SCRIPT"
        out+='<div class="script-legend"><span class="syntax-command">Commands</span><span class="syntax-string">Strings / keys</span><span class="syntax-comment">Comments</span><span class="syntax-number">Numbers / IPs</span></div><pre class="enrollment-code" id="enroll-command" tabindex="0" aria-label="Connecting script">'+esc(script)+'</pre><div class="actions"><button type="button" class="secondary" data-copy-enrollment>Copy script</button>'+form(csrf,'download',hidden('ip',a),'Download .sh','secondary',True)+'</div><p id="enroll-copy-status" role="status" class="muted small"></p>'
    else:
        out+='<p class="warn">Node saved, but script generation did not complete. Retry generation below. Check controller routing and key permissions if it fails again.</p>'+form(csrf,'enroll',hidden('ip',a),'Generate connecting script','',True)
    return out+'</div><div class="enrollment-step"><h3>2. Pin and verify</h3><p>Copy the HOST Ed25519 public key printed by the trusted console. PVEUPS will test restricted SSH without powering off the host.</p></div>'

'''

def patch_web(s):
    def perform(t):
        return once(t,"        save_config(d)\n        return 'Node saved. Generate its connecting script and pin the host public key.'",'''        save_config(d)
        if not old or not n.get('hostkey'):
            try:
                return {'script':enroll(n),'ip':a}
            except (RuntimeError,ValueError,OSError,sp.SubprocessError):
                return {'enrollment_error':True,'ip':a}
        return 'Node saved. Existing enrollment retained.' ''')
    s=change_func(s,'perform',perform)
    s=once(s,'def dashboard(csrf,s,msg=',ENROLLMENT_HELPER+'def dashboard(csrf,s,msg=')
    def dash(t):
        a=t.index("    if result and isinstance(result,dict) and 'script' in result:")
        b=t.index("    feedback=out; out=''",a)
        t=t[:a]+'''    enrollment=result if isinstance(result,dict) and ('script' in result or result.get('enrollment_error')) and any(n['ip']==result.get('ip') for n in s['nodes']) else None
    if enrollment:
        page='nodes'
        out+='<span hidden></span>'
'''+t[b:]
        t=once(t,"        out+='<tr><td>'+esc(n['name'])","        active_enrollment=bool(enrollment and enrollment['ip']==a)\n        manage=ui_button('Manage','node-'+a)\n        if active_enrollment: manage=manage.replace('data-dialog=','data-enrollment-open data-dialog=',1)\n        generate=form(csrf,'enroll',hidden('ip',a),'Generate connecting script','secondary',True) if not n['pinned'] else ''\n        out+='<tr><td>'+esc(n['name'])")
        t=once(t,"+'</td><td>'+ui_button('Manage','node-'+a)+'</td></tr>'","+'</td><td><div class=\"actions\">'+generate+manage+'</div></td></tr>'")
        t=once(t,"        inside=node_form(csrf,n)+form(csrf,'enroll',hidden('ip',a),'Generate connecting script','secondary',True)+form(csrf,'pin',","        pin_form=form(csrf,'pin',")
        t=once(t,"'Pin & verify')+local_control(csrf,'test_node'","'Pin & verify')\n        other_actions=local_control(csrf,'test_node'")
        t=once(t,"        dialogs+=ui_details('node-'+a,'Manage '+n['name'],inside)","        edit=node_form(csrf,n)+form(csrf,'enroll',hidden('ip',a),'Generate connecting script','secondary',True)+other_actions\n        inside=ui_enrollment_panel(csrf,n,enrollment)+pin_form+'<details><summary>Other node settings</summary>'+edit+'</details>' if active_enrollment else edit+pin_form\n        dialogs+=ui_details('node-'+a,('Enroll ' if active_enrollment else 'Manage ')+n['name'],inside)")
        return once(t,'0.4.5-local</strong>','0.4.6-local</strong>')
    s=change_func(s,'dashboard',dash)
    s=change_func(s,'node_form',lambda t:once(t,"'Save node')","'Save node' if n else 'Save & generate script')"))
    s=change_func(s,'wrap',lambda t:once(t,'<small>0.4.5</small>','<small>0.4.6</small>'))
    def layout(js):
        a=js.rindex('})();')
        return js[:a]+r"""
const code=document.getElementById('enroll-command'),copy=document.querySelector('[data-copy-enrollment]');
if(code){
 const raw=code.textContent;
 const token=/(#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b\d+\b|\b(?:bash|sudo|apt-get|systemctl|sshd|ssh-keygen|useradd|passwd|visudo|python3|import|from|def|if|else|elif|return|try|except|for|in|raise|run|capture|print|set|export|trap|cat|fi|then)\b)/g;
 const frag=document.createDocumentFragment();let pos=0;
 for(const m of raw.matchAll(token)){
  frag.append(document.createTextNode(raw.slice(pos,m.index)));
  const x=document.createElement('span'),v=m[0];x.className='syntax-'+(v.startsWith('#')?'comment':v.startsWith('"')||v.startsWith("'")?'string':/^\d/.test(v)?'number':'command');x.textContent=v;frag.append(x);pos=m.index+v.length;
 }
 frag.append(document.createTextNode(raw.slice(pos)));code.replaceChildren(frag);
 if(copy)copy.addEventListener('click',async()=>{
  const status=document.getElementById('enroll-copy-status');
  try{await navigator.clipboard.writeText(raw);status.textContent='Script copied.'}
  catch{const range=document.createRange();range.selectNodeContents(code);const sel=window.getSelection();sel.removeAllRanges();sel.addRange(range);status.textContent='Script selected. Press Ctrl+C to copy.'}
 });
}
const enrollment=document.querySelector('[data-enrollment-open]');
if(enrollment){if(typeof modal?.showModal==='function')enrollment.click();else{const d=document.getElementById(enrollment.dataset.dialog);if(d)d.open=true;}}
"""+js[a:]
    s=replace_assignment(s,'UI_LAYOUT_JS',layout)
    s=replace_assignment(s,'CSS',lambda css:css+"""
:root{--syntax-command:#8ebcff;--syntax-string:#9dd9a3;--syntax-number:#e6bd6b;--syntax-comment:#a2b0c0}
:root[data-theme=light]{--syntax-command:#235fa5;--syntax-string:#246d39;--syntax-number:#88530e;--syntax-comment:#536577}
#ui-dialog:has(.enrollment-code){width:min(850px,calc(100% - 28px))}
.enrollment-step{margin-bottom:12px}.enrollment-step h3{margin-bottom:5px}.enrollment-code{height:230px;max-height:35vh;white-space:pre;overflow:auto;tab-size:4}
.syntax-command{color:var(--syntax-command);font-weight:600}.syntax-string{color:var(--syntax-string)}.syntax-number{color:var(--syntax-number)}.syntax-comment{color:var(--syntax-comment)}
.script-legend{display:flex;gap:12px;flex-wrap:wrap;font-size:11px}#nodes td:last-child .actions{justify-content:flex-end}
""")
    return s

def unit_checks(core,web):
    tree=ast.parse(core)
    fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='verify_ssh_policy')
    def fail(msg): raise RuntimeError(msg)
    ns={'fail':fail}
    exec(compile(ast.Module(body=[fn],type_ignores=[]),'<ssh policy>','exec'),ns)
    policy=['pubkeyauthentication yes','kbdinteractiveauthentication no','hostbasedauthentication no','gssapiauthentication no','authorizedkeyscommand none','trustedusercakeys none','forcecommand none','permituserenvironment no','strictmodes yes','usepam yes','permittunnel no','authenticationmethods any','authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2','acceptenv LANG LC_* COLORTERM NO_COLOR']
    ns['verify_ssh_policy'](policy)
    for bad in ('PATH','LD_PRELOAD','BASH_ENV','SSH_ORIGINAL_COMMAND','*'):
        try: ns['verify_ssh_policy'](policy+['acceptenv '+bad])
        except RuntimeError: pass
        else: raise AssertionError('Unsafe AcceptEnv accepted: '+bad)
    tree=ast.parse(web)
    names={'perform','fail','label','text','replace'}
    ns={'core':mock.Mock(),'addr':lambda x:x,'save_config':mock.Mock(),'enroll':mock.Mock(return_value='#!/bin/bash\n# test script\n'),'sp':sp}
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names],type_ignores=[]),'<new node enrollment>','exec'),ns)
    d={'ups':[],'nodes':[],'external_host':True}
    ns['draft']=lambda:d
    f={'ip':'192.0.2.5','name':'PVE','local':'yes'}
    result=ns['perform']('save_node',f)
    assert result['ip']==f['ip'] and result['script'].startswith('#!/bin/bash')
    assert d['nodes'][0]['local'] and not d['external_host']
    ns['save_config'].assert_called_once_with(d)
    ns['enroll'].assert_called_once()
    ns['enroll'].side_effect=RuntimeError('test')
    assert ns['perform']('save_node',f)=={'enrollment_error':True,'ip':f['ip']}
    print('PASS: Debian 13 AcceptEnv compatibility, unsafe environment rejection, automatic enrollment generation and retry.',flush=True)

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
    require(MARK.read_text().strip() in SUPPORTED,'Requires local 0.4.5; no changes made.')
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
        backup_dir=Path(tempfile.mkdtemp(prefix='pveups-local-pre-0.4.6-',dir='/var/backups'))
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
