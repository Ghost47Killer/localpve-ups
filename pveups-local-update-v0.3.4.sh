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
"""Local SNMP algorithm upgrade for PVEUPS 0.3.3."""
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

VERSION = '0.3.4-local-lab-web'
BASE = '0.3.3-local-lab-web'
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

def patch_core(s):
    s=once(s,"VERSION='"+BASE+"'","VERSION='"+VERSION+"'")
    def validate(t):
        return once(t,"if u['version']=='3' and u['auth'] not in ('SHA','SHA-256'): fail('Invalid auth algorithm.')","if u['version']=='3':\n            if u['auth'] not in ('SHA','SHA-256','MD5'): fail('Invalid auth algorithm.')\n            if u.get('privacy','AES') not in ('AES','DES'): fail('Invalid privacy algorithm.')")
    s=change_func(s,'validate',validate)
    def probe(t):
        return once(t,"u['auth'] not in ('SHA','SHA-256')","(u['auth'] not in ('SHA','SHA-256','MD5') or u.get('privacy','AES') not in ('AES','DES'))")
    s=change_func(s,'local_probe_ups',probe)
    def snmp(t):
        t=once(t,"'defPrivType':'AES'","'defPrivType':u.get('privacy','AES')")
        # Explicit flags match the successful local Net-SNMP diagnostic.
        t=once(t,"        result=sp.run(['/usr/bin/snmpget','-v',u['version'],","        security=[]\n        if u['version']=='3':\n            auth=u['auth']; privacy=u.get('privacy','AES')\n            if auth not in ('SHA','SHA-256','MD5') or privacy not in ('AES','DES'): fail('Invalid SNMP security algorithms.')\n            security=['-l','authPriv','-u',u['user'],'-a',auth,'-x',privacy]\n        result=sp.run(['/usr/bin/snmpget','-v',u['version'],*security,")
        return t
    return change_func(s,'snmp',snmp)

def patch_web(s):
    def validate(t):
        return once(t,"if u['auth'] not in ('SHA','SHA-256'): fail('Unsupported authentication algorithm.')","if u['auth'] not in ('SHA','SHA-256','MD5'): fail('Unsupported authentication algorithm.')\n            if u.get('privacy','AES') not in ('AES','DES'): fail('Unsupported privacy algorithm.')")
    s=change_func(s,'validate_draft',validate)
    s=change_func(s,'sanitized',lambda t:once(t,"{'auth':u['auth']}","{'auth':u['auth'],'privacy':u.get('privacy','AES')}"))
    s=change_func(s,'perform',lambda t:once(t,"u.update(auth=f['auth'].upper())","u.update(auth=f['auth'].upper(),privacy=f.get('privacy') or old.get('privacy','AES'))"))
    def form(t):
        t=once(t,"[('SHA','SHA'),('SHA-256','SHA-256')],u.get('auth','SHA'))","[('SHA','SHA'),('SHA-256','SHA-256'),('MD5','MD5 (legacy)')],u.get('auth','SHA'))+select('privacy','Privacy encryption',[('AES','AES-128'),('DES','DES (legacy)')],u.get('privacy','AES'))")
        t=once(t,"'AES privacy passphrase'","'Privacy passphrase'")
        return once(t,"    out=form(csrf,'save_ups',fields,'Save UPS')","    if v=='3': fields+='<p class=\"warn\">SHA / AES recommended. MD5 / DES are weak legacy algorithms; use only when required by the UPS on a trusted isolated network. No automatic downgrade.</p>'\n    out=form(csrf,'save_ups',fields,'Save UPS')")
    s=change_func(s,'ups_form',form)
    return change_func(s,'dashboard',lambda t:once(t,'Version 0.3.3-local ·','Version 0.3.4-local ·'))

def unit_checks(core,web):
    import re
    def extract(src,names):
        tree=ast.parse(src)
        return compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names],type_ignores=[]),'<isolated functions>','exec')
    def fail(msg): raise ValueError(msg)
    def fake_run(args,**kw):
        path=Path(kw['env']['SNMPCONFPATH'])/'snmp.conf'
        calls.append((args,path.read_text(),path.stat().st_mode & 0o777))
        return mock.Mock(returncode=0,stdout='98\n')
    calls=[]
    ns={'tempfile':tempfile,'Path':Path,'sp':mock.Mock(run=fake_run),'re':re,'snmp_token':json.dumps,'fail':fail}
    exec(extract(core,{'snmp'}),ns)
    profile={'ip':'192.0.2.1','version':'3','user':'readuser','auth':'MD5','privacy':'DES','authpass':'exampleSecret1','privpass':'exampleSecret2'}
    assert ns['snmp'](profile,['.1.3.6.1.2.1.33.1.2.4.0'])==[98]
    args,conf,mode=calls[-1]
    assert args[args.index('-a')+1]=='MD5' and args[args.index('-x')+1]=='DES'
    assert 'defPrivType DES' in conf and mode==0o600
    assert profile['authpass'] not in str(args) and profile['privpass'] not in str(args)
    modern=dict(profile,auth='SHA'); modern.pop('privacy')
    ns['snmp'](modern,['.1.3.6.1.2.1.33.1.2.4.0'])
    assert calls[-1][0][calls[-1][0].index('-x')+1]=='AES'
    try: ns['snmp'](dict(profile,privacy='invalid'),['.1.3.6.1.2.1.33.1.2.4.0'])
    except ValueError: pass
    else: raise AssertionError('Invalid privacy accepted')
    assert len(calls)==2
    ns={'POLICY':[]}
    exec(extract(web,{'sanitized'}),ns)
    sanitized=ns['sanitized']({'ups':[profile|{'name':'UPS'}],'nodes':[]})
    assert sanitized['ups'][0]['privacy']=='DES' and sanitized['ups'][0]['auth']=='MD5'
    assert 'exampleSecret' not in json.dumps(sanitized)
    print('PASS: explicit MD5/DES, SHA/AES backward compatibility, invalid algorithm rejection, private passphrases and sanitized settings.',flush=True)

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
        backup_dir=Path(tempfile.mkdtemp(prefix='pveups-local-0.3.3-',dir='/var/backups'))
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
    print('Version: '+VERSION+'\nURL: https://'+settings['bind']+':8443\nMonitoring stopped; sign in, select MD5 and DES for your legacy Eaton, test, save, then start UPS monitoring.\nExisting UPS, node, network, password, certificate and SSH settings retained.',flush=True)

if __name__=='__main__':
    try: main()
    except sp.CalledProcessError as e:
        # Do not dump command output that could include configuration or secrets.
        print('ERROR: '+str(e),file=sys.stderr); sys.exit(1)
    except (RuntimeError,ValueError,OSError,KeyError) as e:
        print('ERROR: '+str(e),file=sys.stderr); sys.exit(1)
PVEUPS_LOCAL_UPDATE_PY
sudo -- /usr/bin/python3 -I "$work/update.py"
