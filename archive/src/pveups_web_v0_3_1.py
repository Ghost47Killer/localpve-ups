#!/usr/bin/python3
"""PVEUPS web-first lab: local HTTPS UI and bounded Unix-socket maintenance broker."""
import contextlib
import copy
import fcntl
import hashlib
import hmac
import html
import http.cookies
import http.server
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import pwd
import grp
import re
import secrets
import socket
import ssl
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
import urllib.parse

WEB='pveups-web'
WCFG=Path('/etc/pveups-web')
LIB=Path('/usr/local/libexec')
SOCKET='/run/pveups-web-broker.sock'
PORT=8443
LIMIT=65536
POLICY={'poll':5,'charge':30,'runtime':10,'confirm':3,'loss_timeout':0}
CORE=None

def core():
    global CORE
    if CORE is None:
        spec=importlib.util.spec_from_file_location('pveups_core',LIB/'pveups.py')
        CORE=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(CORE)
    return CORE

def cmd(args, timeout=45, **kwargs):
    return sp.run(args,check=True,text=True,capture_output=True,timeout=timeout,**kwargs).stdout.strip()

def settings():
    s=json.loads((WCFG/'settings.json').read_text())
    s['bind']=str(ipaddress.IPv4Address(s['bind']))
    s['clients']=str(ipaddress.IPv4Network(s['clients']))
    if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',s['interface']): raise ValueError('Invalid interface.')
    if s['clients']=='0.0.0.0/0': raise ValueError('Unrestricted clients are forbidden.')
    return s

def default_config():
    return dict(POLICY,ups=[],nodes=[],monitor_mode='ups')

def draft():
    c=core()
    p=c.CFG/'config.json'
    return json.loads(p.read_text()) if p.exists() else default_config()

def fail(msg):
    raise ValueError(msg)

def addr(v):
    return core().ip(v)

def text(v, maximum=128):
    if not isinstance(v,str) or not 0<len(v)<=maximum or not all(32<=ord(x)<127 for x in v):
        fail('Enter a nonempty printable ASCII value of at most '+str(maximum)+' characters.')
    return v

def credential(v, minimum=1):
    # Core encodes every secret as a quoted Net-SNMP token; reject controls.
    v=text(v,255)
    if len(v)<minimum: fail('SNMP passphrases require at least '+str(minimum)+' characters.')
    return v

def label(v):
    return text(v,80)

def validate_policy(f):
    c=core()
    p={k:c.number(f[k],lo,hi) for k,lo,hi in [('poll',5,60),('charge',1,100),('runtime',1,120),('confirm',2,10),('loss_timeout',0,3600)]}
    if 0<p['loss_timeout']<30: fail('Communication loss timeout must be 0 or at least 30 seconds.')
    return p

def validate_draft(d):
    if len(d['ups'])>16 or len(d['nodes'])>32: fail('Maximum 16 UPS units and 32 nodes.')
    ips=[addr(x['ip']) for x in d['ups']+d['nodes']]
    if len(ips)!=len(set(ips)): fail('Duplicate or overlapping endpoint.')
    if sum(n['local'] for n in d['nodes'])>1: fail('Only one physical hosting node is allowed.')
    s=settings()
    if s['bind'] in ips: fail('An endpoint cannot be the web interface address.')
    validate_policy(d)
    for u in d['ups']:
        label(u['name'])
        if u['version']=='3':
            credential(u['user'])
            if u['auth'] not in ('SHA','SHA-256'): fail('Unsupported authentication algorithm.')
            credential(u['authpass'],8); credential(u['privpass'],8)
        elif u['version']=='2c': credential(u['community'])
        else: fail('Unsupported SNMP version.')
    for n in d['nodes']:
        label(n['name'])
        if type(n['local']) is not bool: fail('Invalid hosting-node value.')
        if n.get('hostkey'): core().keyline(n['hostkey'])
    return d

def complete(d):
    validate_draft(d)
    if not d['ups'] or not d['nodes'] or not all(n.get('hostkey') for n in d['nodes']):
        fail('Add at least one UPS and one node, and pin every node host key first.')
    if any(n['local'] for n in d['nodes']) and d.get('external_host',False): fail('Hosting node and external hosting are mutually exclusive.')
    if not any(n['local'] for n in d['nodes']) and not d.get('external_host',False):
        fail('Mark the VM-hosting node, or explicitly confirm the VM is outside the protected cluster.')

def stop_monitor():
    cmd(['systemctl','disable','--now','pveups.service'])

def save_config(new):
    c=core(); new['monitor_mode']='ups'; validate_draft(new)
    old=draft()
    stop_monitor()
    # Apply a validated atomic nft transaction before exposing the new endpoint set.
    c.firewall_apply_config(new)
    try:
        write_config(new)
    except Exception:
        # Fail closed: monitor stays disabled. Best effort restore.
        c.firewall_apply_config(old)
        write_config(old)
        raise

def write_config(d):
    c=core()
    c.put(c.CFG/'known_hosts',''.join(n['ip']+' '+n['hostkey']+'\n' for n in d['nodes'] if n.get('hostkey')),0o640,c.group())
    c.put(c.CFG/'config.json',json.dumps(d,indent=2)+'\n',0o640,c.group())

def find(xs,a):
    for x in xs:
        if x['ip']==a: return x
    fail('Endpoint not found.')

def replace(xs,item):
    return [x for x in xs if x['ip']!=item['ip']]+[item]

def sanitized(d):
    return {'ups':[{k:u[k] for k in ('ip','name','version') if k in u}|({'auth':u['auth']} if u['version']=='3' else {}) for u in d['ups']],
            'nodes':[{k:n[k] for k in ('ip','name','local')}|{'pinned':bool(n.get('hostkey'))} for n in d['nodes']],
            'policy':{k:d[k] for k in POLICY},'external_host':bool(d.get('external_host',False))}

def monitor_command(*args,timeout=360,input_data=None):
    # Diagnostics never run with root privileges. Fixed executable and modes only.
    p=sp.run(['runuser','-u',core().MON,'--','/usr/bin/python3','-I',str(LIB/'pveups.py'),*args],timeout=timeout,text=True,capture_output=True,input=input_data)
    if p.returncode: raise DiagnosticError('Diagnostics failed:\n'+p.stdout[-18000:]+'\nCheck UPS credentials, host key and endpoint connectivity.')
    return p.stdout.strip()

class DiagnosticError(ValueError):
    pass

def enroll(n):
    c=core(); a=addr(n['ip']); p=c.keypath(a)
    if not p.exists():
        cmd(['ssh-keygen','-q','-t','ed25519','-N','','-C','pveups-'+a,'-f',str(p)])
        os.chown(p,pwd.getpwnam(c.MON).pw_uid,c.group()); p.chmod(0o400)
    st=p.lstat()
    if p.is_symlink() or st.st_uid!=pwd.getpwnam(c.MON).pw_uid or st.st_mode & 0o277:
        fail('Private key ownership or mode is unsafe.')
    route=json.loads(cmd(['ip','-j','-4','route','get',a]))
    if len(route)!=1: fail('Ambiguous route to node.')
    src=addr(route[0].get('prefsrc') or route[0].get('src') or '')
    key=c.keyline(cmd(['ssh-keygen','-y','-f',str(p)]))
    return c.enrollment_text(a,src,key)

def password_record(password):
    if not isinstance(password,str) or not 12<=len(password)<=256: fail('Web password must be 12–256 characters.')
    salt=secrets.token_bytes(32)
    digest=hashlib.pbkdf2_hmac('sha256',password.encode(),salt,600000)
    return {'salt':salt.hex(),'digest':digest.hex()}

def check_password(password,rec):
    if not isinstance(password,str) or len(password)>256: return False
    digest=hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(rec['salt']),600000)
    return hmac.compare_digest(digest,bytes.fromhex(rec['digest']))

def auth_record():
    return json.loads((WCFG/'auth.json').read_text())

def set_password(password):
    core().put(WCFG/'auth.json',json.dumps(password_record(password))+'\n',0o640,grp.getgrnam(WEB).gr_gid)

def active(unit):
    return sp.run(['systemctl','is-active','--quiet',unit],timeout=10).returncode==0

def ups_fields(d,f):
    a=addr(f['ip']); v=f['version']; old=next((x for x in d['ups'] if x['ip']==a and x['version']==v),{})
    u={'ip':a,'name':label(f.get('name') or a),'version':v}
    if v=='3':
        u['auth']=f['auth'].upper()
        for k,m in [('user',1),('authpass',8),('privpass',8)]:
            u[k]=credential(f.get(k) or old.get(k,''),m)
    elif v=='2c': u['community']=credential(f.get('community') or old.get('community',''))
    else: fail('Unsupported SNMP version.')
    proposed=copy.deepcopy(d); proposed['ups']=replace(proposed['ups'],u); validate_draft(proposed)
    return u

def probe_ups(d,f):
    u=ups_fields(d,f); a=u['ip']
    if not active('pveups-firewall.service'): fail('Firewall must be active before testing.')
    # The dedicated timed set permits only this destination and the monitor UID.
    # Its element expires even if the broker is terminated.
    cmd(['nft','list','set','inet','pveups_guard','probe_ups'])
    cmd(['nft','add','element','inet','pveups_guard','probe_ups','{',a,'timeout','90s','}'])
    try:
        return monitor_command('web-probe-ups',timeout=75,input_data=json.dumps(u))
    finally:
        sp.run(['nft','delete','element','inet','pveups_guard','probe_ups','{',a,'}'],stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=10)

def all_ups(d):
    if not d['ups']: fail('Add at least one UPS first.')
    # Parallel core diagnostics, never SSH.
    return monitor_command('web-test-all-ups',timeout=90)

def start_mode(d,mode):
    c=core()
    if not active('pveups-firewall.service') or c.RUN.exists(): fail('Firewall inactive or unexpected legacy arming marker.')
    cmd(['nft','list','table','inet','pveups_guard'])
    stop_monitor()
    if mode=='cluster':
        complete(d)
        monitor_command('test-internal')
    elif mode=='ups':
        all_ups(d)
    else: fail('Invalid monitoring mode.')
    d['monitor_mode']=mode
    write_config(d)
    cmd(['systemctl','enable','--now','pveups.service'])
    return 'UPS-only monitoring started. No SSH requests are sent.' if mode=='ups' else 'Cluster dry-run protection started. No live shutdown.'

def telemetry_status(d):
    try: t=json.loads(monitor_command('web-telemetry',timeout=10))
    except (sp.SubprocessError,OSError,ValueError): t={}
    return {'ups':sanitized(d)['ups'],'telemetry':t,'monitor':active('pveups.service'),'mode':d.get('monitor_mode','ups'),'poll':d['poll']}

def perform(action,f):
    # Only this closed dispatch is callable by the separate web account.
    c=core(); d=draft()
    if action=='status':
        out=sanitized(d)
        out.update(monitor=active('pveups.service'),mode=d.get('monitor_mode','ups'),firewall=active('pveups-firewall.service'),settings=settings())
        try: out['incident']=monitor_command('incident-status-internal',timeout=10)
        except (sp.SubprocessError,OSError,DiagnosticError): out['incident']='Unavailable'
        try: out['telemetry']=json.loads(monitor_command('web-telemetry',timeout=10))
        except (sp.SubprocessError,OSError,ValueError): out['telemetry']={}
        return out
    if action=='telemetry': return telemetry_status(d)
    if action=='probe_ups': return probe_ups(d,f)
    if action=='test_ups_all': return all_ups(d)
    if action=='start_ups': return start_mode(d,'ups')
    if action=='save_ups':
        u=ups_fields(d,f); d['ups']=replace(d['ups'],u); save_config(d)
        return 'UPS saved. Monitoring stopped; test before restarting.'
    if action=='remove_ups':
        a=addr(f['ip']); find(d['ups'],a)
        if f.get('confirm')!='yes': fail('Confirm removal.')
        d['ups']=[u for u in d['ups'] if u['ip']!=a]; save_config(d); return 'UPS removed.'
    if action=='save_node':
        a=addr(f['ip']); old=next((n for n in d['nodes'] if n['ip']==a),{})
        n={'ip':a,'name':label(f['name']),'local':f.get('local')=='yes','hostkey':old.get('hostkey','')}
        d['nodes']=replace(d['nodes'],n)
        if n['local']: d['external_host']=False
        save_config(d)
        return 'Node saved. Generate its connecting script and pin the host public key.'
    if action=='enroll':
        n=find(d['nodes'],addr(f['ip']))
        payload=enroll(n)
        return {'script':payload,'ip':n['ip']}
    if action=='pin':
        n=find(d['nodes'],addr(f['ip'])); k=c.keyline(f['hostkey'])
        if n.get('hostkey') and n['hostkey']!=k and f.get('confirm')!='yes': fail('Host key changed. Verify it on the trusted console and explicitly confirm replacement.')
        if not c.keypath(n['ip']).is_file(): fail('Generate enrollment first.')
        n['hostkey']=k; save_config(d); return 'Host key pinned. Test restricted SSH now.'
    if action=='remove_node':
        a=addr(f['ip']); find(d['nodes'],a)
        if f.get('confirm')!='yes': fail('Revoke the host enrollment first and confirm.')
        d['nodes']=[n for n in d['nodes'] if n['ip']!=a]; save_config(d)
        # Never silently delete the key: retain it for controlled recovery/revocation.
        return 'Node removed from configuration. Its private key remains protected on the VM for recovery.'
    if action=='policy':
        d.update(validate_policy(f)); d['external_host']=f.get('external_host')=='yes'
        if d['external_host'] and any(n['local'] for n in d['nodes']): fail('Unmark the hosting node before selecting external hosting.')
        save_config(d); return 'Policy saved. Monitoring stopped.'
    if action=='test_ups':
        a=addr(f['ip']); find(d['ups'],a)
        return monitor_command('web-test-ups',a,timeout=75)
    if action=='test_node':
        a=addr(f['ip']); n=find(d['nodes'],a)
        if not n.get('hostkey'): fail('Pin the host key first.')
        return monitor_command('web-test-node',a,timeout=100)
    if action=='test':
        complete(d); return monitor_command('test-internal')
    if action=='simulate':
        complete(d)
        if f.get('confirm')!='yes': fail('Confirm the dry-run simulation.')
        monitor_command('test-internal')
        return monitor_command('simulate-internal')
    if action=='start':
        return start_mode(d,'cluster')
    if action=='stop':
        stop_monitor(); d['monitor_mode']='ups'; write_config(d); return 'Monitoring stopped and disabled.'
    if action=='logs':
        return cmd(['journalctl','-u','pveups.service','-n','80','--no-pager','-o','short-iso'],timeout=10)[-18000:]
    if action=='backup': return backup()
    if action=='backups':
        b,files=backup_files(); return '\n'.join(str(x) for x in files) or 'No backups yet.'
    if action=='password':
        if not check_password(f.get('current',''),auth_record()): fail('Current password is incorrect.')
        if f.get('new')!=f.get('repeat'): fail('New passwords do not match.')
        set_password(f['new']); return 'Password updated. Sign in again.'
    fail('Unknown action.')

def broker():
    c=core(); c.root(); c.vm_only()
    with socket.socket(fileno=os.dup(0)) as conn:
        # Keep child output and stdin separate from the JSON protocol socket.
        os.dup2(2, 1)
        with open(os.devnull, 'rb') as null:
            os.dup2(null.fileno(), 0)
        conn.settimeout(15)
        _,uid,_=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
        if uid!=pwd.getpwnam(WEB).pw_uid: return
        try:
            with conn.makefile('rb') as reader: data=reader.readline(LIMIT+1)
            if len(data)>LIMIT or not data.endswith(b'\n'): fail('Invalid request.')
            req=json.loads(data)
            if set(req)!= {'action','fields'} or not isinstance(req['action'],str) or not isinstance(req['fields'],dict): fail('Invalid request.')
            if any(not isinstance(k,str) or not isinstance(v,str) or len(v)>4096 for k,v in req['fields'].items()): fail('Invalid field.')
            with open('/run/lock/pveups-web-broker.lock','a') as lock:
                try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                except BlockingIOError: fail('Another operation is running; retry when it finishes.')
                result=perform(req['action'],req['fields'])
            reply={'ok':True,'result':result}
        except DiagnosticError as e:
            reply={'ok':False,'error':str(e)}
        except ValueError as e:
            # JSON parse errors may quote user data. Return only explicit validation messages.
            reply={'ok':False,'error':str(e) if type(e) is ValueError and len(str(e))<350 else 'Invalid request.'}
        except (KeyError,TypeError):
            reply={'ok':False,'error':'Missing or invalid field.'}
        except (RuntimeError,sp.SubprocessError,OSError):
            # Do not relay command output or exception arguments containing credentials.
            reply={'ok':False,'error':'Operation failed. Verify connectivity, prerequisites and console service status.'}
        conn.sendall(json.dumps(reply).encode()+b'\n')

def rpc(action,fields=None):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(380); s.connect(SOCKET)
        data=json.dumps({'action':action,'fields':fields or {}}).encode()+b'\n'
        if len(data)>LIMIT: fail('Request too large.')
        s.sendall(data)
        with s.makefile('rb') as f: raw=f.readline(262145)
    try:
        if not raw.endswith(b'\n') or len(raw)>262144: raise ValueError()
        reply=json.loads(raw)
        if not isinstance(reply,dict) or type(reply.get('ok')) is not bool: raise ValueError()
        if reply['ok'] and 'result' not in reply: raise ValueError()
        if not reply['ok'] and not isinstance(reply.get('error'),str): raise ValueError()
    except (ValueError,UnicodeError):
        fail('Invalid response from local maintenance service. Refresh status before retrying; inspect broker journal from VM console.')
    if not reply['ok']: fail(reply['error'])
    return reply['result']

SOCKET_UNIT="""[Unit]
Description=PVEUPS local web maintenance socket
[Socket]
ListenStream=/run/pveups-web-broker.sock
SocketMode=0660
SocketUser=root
SocketGroup=pveups-web
Accept=yes
MaxConnections=8
RemoveOnStop=yes
[Install]
WantedBy=sockets.target
"""
BROKER_UNIT="""[Unit]
Description=PVEUPS restricted local maintenance
[Service]
Type=exec
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups-web.py broker
StandardInput=socket
StandardOutput=socket
StandardError=journal
UMask=0077
RuntimeMaxSec=390
PrivateTmp=yes
ProtectHome=yes
"""
WEB_UNIT="""[Unit]
Description=PVEUPS HTTPS lab management
StartLimitIntervalSec=60
StartLimitBurst=5
BindsTo=pveups-firewall.service
Requires=pveups-web-broker.socket
After=network-online.target pveups-firewall.service pveups-web-broker.socket
Wants=network-online.target
[Service]
Type=simple
User=pveups-web
Group=pveups-web
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups-web.py serve
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET
[Install]
WantedBy=multi-user.target
"""

def select_management():
    choices=[]
    for nic in json.loads(cmd(['ip','-j','-4','addr','show','up'])):
        for a in nic.get('addr_info',[]):
            if a.get('scope')=='global':
                choices.append((nic['ifname'],a['local'],a['prefixlen']))
    if not choices: fail('No active management IPv4 address. Configure the VM network first.')
    print('\n===== WEB MANAGEMENT NETWORK =====')
    for i,(nic,a,prefix) in enumerate(choices,1): print(f'  {i}. {nic}: {a}/{prefix}')
    default='1' if len(choices)==1 else ''
    while True:
        v=input('Select MANAGEMENT interface (not UPS VLAN)'+(' [1]' if default else '')+': ').strip() or default
        if v.isdigit() and 1<=int(v)<=len(choices): break
        print('Select a listed interface.')
    nic,a,prefix=choices[int(v)-1]; network=str(ipaddress.IPv4Network(f'{a}/{prefix}',strict=False))
    if network=='0.0.0.0/0': network=a+'/32'
    while True:
        v=input(f'Authorized browser IPv4 or CIDR [{network}]: ').strip() or network
        try:
            allowed=ipaddress.IPv4Network(v,strict=False)
            if allowed.prefixlen==0: raise ValueError()
            break
        except ValueError: print('Enter a specific IPv4 address or CIDR; unrestricted access is forbidden.')
    return {'interface':nic,'bind':a,'clients':str(allowed)}

def install(source):
    c=core(); c.root(); c.vm_only(); c.administrator()
    if WCFG.exists() or WCFG.is_symlink(): fail('Web configuration already exists. Fresh install only; inspect existing deployment.')
    for p in [LIB/'pveups-web.py',Path('/etc/systemd/system/pveups-web.service'),Path('/etc/systemd/system/pveups-web-broker.socket'),Path('/etc/systemd/system/pveups-web-broker@.service')]:
        if p.exists() or p.is_symlink(): fail('Existing unmanaged web files.')
    try: pwd.getpwnam(WEB); fail('Existing unmanaged web account.')
    except KeyError: pass
    s=select_management()
    print('\n===== PREPARING HTTPS MANAGEMENT =====')
    cmd(['useradd','--system','--user-group','--no-create-home','--home-dir','/nonexistent','--shell','/usr/sbin/nologin',WEB])
    c.mkdir_mode(WCFG,0o750); gid=grp.getgrnam(WEB).gr_gid; os.chown(WCFG,0,gid)
    c.put(WCFG/'settings.json',json.dumps(s)+'\n',0o640,gid)
    with tempfile.TemporaryDirectory() as tmp:
        key=Path(tmp)/'key.pem'; cert=Path(tmp)/'cert.pem'
        cmd(['openssl','req','-x509','-newkey','rsa:3072','-sha256','-nodes','-days','365','-subj','/CN=PVEUPS','-addext','subjectAltName=IP:'+s['bind'],'-keyout',str(key),'-out',str(cert)])
        c.put(WCFG/'tls.key',key.read_text(),0o640,gid); c.put(WCFG/'tls.crt',cert.read_text(),0o640,gid)
    password=secrets.token_urlsafe(24); set_password(password)
    c.put(LIB/'pveups-web.py',Path(source).read_text(),0o755)
    for name,content in [('pveups-web.service',WEB_UNIT),('pveups-web-broker.socket',SOCKET_UNIT),('pveups-web-broker@.service',BROKER_UNIT)]:
        c.put(Path('/etc/systemd/system')/name,content)
    write_config(default_config())
    cmd(['systemctl','daemon-reload'])
    print('Applying dedicated VM firewall; normal internet access will be blocked.')
    cmd(['systemctl','enable','--now','pveups-firewall.service'])
    cmd(['systemctl','enable','--now','pveups-web-broker.socket','pveups-web.service'])
    if not active('pveups-web.service'): fail('Web service failed to start; inspect its journal from the VM console.')
    print('\n===== PVEUPS WEB MANAGEMENT READY =====')
    print(f"URL: https://{s['bind']}:{PORT}")
    print('Username: admin')
    print('Initial password: '+password)
    print('TLS '+cmd(['openssl','x509','-in',str(WCFG/'tls.crt'),'-noout','-fingerprint','-sha256']))
    print('Verify the certificate fingerprint before entering credentials. Self-signed lab certificate.')
    print('Save the password securely. Monitoring is stopped; live shutdown is disabled.')

def reset_password():
    c=core(); c.root(); c.vm_only(); c.administrator()
    if not (WCFG/'auth.json').is_file(): fail('Web management is not installed.')
    password=secrets.token_urlsafe(24); set_password(password)
    cmd(['systemctl','restart','pveups-web.service'])
    print('Username: admin\nNew password: '+password)


CSS="""
:root{color-scheme:dark;font:15px system-ui,sans-serif;background:#0b1220;color:#e6edf7}*{box-sizing:border-box}body{margin:0}header{position:sticky;top:0;background:#101b2b;border-bottom:1px solid #2a3b50;padding:16px 5%;display:flex;align-items:center;gap:14px;flex-wrap:wrap}header strong{font-size:23px;color:#9cc9ff}nav{display:flex;gap:12px;flex-wrap:wrap}nav a,a{color:#a6cfff;text-decoration:none}main{max-width:1160px;margin:auto;padding:24px}section{scroll-margin-top:100px;background:#142135;border:1px solid #2d4059;border-radius:12px;padding:20px;margin:18px 0}h1,h2,h3{margin:0 0 12px}h2{font-size:19px}h3{font-size:16px}p{line-height:1.5}.muted,small{color:#aabbd0}.good{color:#75e0aa}.warn{color:#f6c971}.error{border-color:#cf6d73;color:#ffc2c2}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}.tile{padding:16px;background:#192b42;border-radius:9px}.metric{font-size:24px;font-weight:600;margin:8px 0}.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}label{display:block;margin:8px 0;color:#c7d7e9}input,select,textarea{display:block;width:100%;padding:9px;background:#0d1828;color:#eaf2ff;border:1px solid #415875;border-radius:6px;margin:5px 0;font:inherit}input[type=checkbox]{width:auto;display:inline}button:disabled{opacity:.4;cursor:not-allowed}button{background:#2763a8;color:white;border:0;border-radius:6px;padding:9px 14px;cursor:pointer;font-weight:600}button.secondary{background:#304760}button.danger{background:#723b44}form.inline{display:inline-block;margin:4px}details{border-top:1px solid #344962;padding:12px 0}summary{cursor:pointer;color:#c9e1ff;font-weight:600}pre,textarea.script{white-space:pre-wrap;overflow-wrap:anywhere;background:#0a1422;padding:14px;border-radius:6px;max-height:480px;overflow:auto}textarea.script{height:360px;font:12px monospace;white-space:pre}code{color:#a6cfff}.login{max-width:440px;margin:8vh auto}table{width:100%;border-collapse:collapse}td,th{padding:10px;text-align:left;border-bottom:1px solid #31445e}.actions{margin:12px 0}.badge{background:#3b3623;color:#ffdb89;padding:4px 10px;border-radius:6px;font-size:12px}.right{margin-left:auto}@media(max-width:650px){main{padding:12px}header{position:static}section{padding:14px}}
"""
def esc(v):
    return html.escape(str(v),quote=True)

def hidden(k,v):
    return '<input type="hidden" name="'+esc(k)+'" value="'+esc(v)+'">'

def field(k,title,value='',kind='text',required=True,placeholder=''):
    return '<label>'+esc(title)+'<input name="'+esc(k)+'" type="'+esc(kind)+'" value="'+esc(value)+'" placeholder="'+esc(placeholder)+'" '+('required' if required else '')+'></label>'

def select(k,title,values,chosen):
    return '<label>'+esc(title)+'<select name="'+esc(k)+'">'+''.join('<option value="'+esc(v)+'" '+('selected' if v==chosen else '')+'>'+esc(t)+'</option>' for v,t in values)+'</select></label>'

def check(k,title,value=False):
    return '<label><input type="checkbox" name="'+esc(k)+'" value="yes" '+('checked' if value else '')+'> '+esc(title)+'</label>'

def form(csrf,action,inside,button,style='',inline=False,disabled=False):
    return '<form method="post" action="/action" '+('class="inline"' if inline else '')+'>'+hidden('csrf',csrf)+hidden('action',action)+inside+'<button class="'+esc(style)+'" type="submit" '+('disabled' if disabled else '')+'>'+esc(button)+'</button></form>'

def wrap(body,title='PVEUPS',csrf=None):
    nav=''
    if csrf:
        nav='<nav><a href="/">Overview</a><a href="/#ups">UPS</a><a href="/#nodes">Proxmox</a><a href="/#policy">Policies</a><a href="/#events">Events</a><a href="/#system">System</a></nav><div class="right">'+form(csrf,'logout','','Sign out','secondary',True)+'</div>'
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+esc(title)+'</title><style>'+CSS+'</style><script src="/dashboard.js" defer></script></head><body><header><strong>PVEUPS</strong><span class="badge">LAB / DRY RUN</span>'+nav+'</header><main>'+body+'</main></body></html>'

def login_page(error=''):
    msg='<p class="warn">'+esc(error)+'</p>' if error else ''
    return wrap('<section class="login"><h1>Sign in</h1><p class="muted">Restricted local UPS management</p>'+msg+'<form method="post" action="/login">'+field('username','Username','admin')+field('password','Password','','password')+'<button>Sign in</button></form><p><small>Verify the TLS fingerprint shown on the VM console before signing in.</small></p></section>')

def ups_form(csrf,u=None,version='3'):
    u=u or {}; v=u.get('version',version); editing=bool(u)
    fields='<div class="grid">'+field('name','Device name',u.get('name',''))+field('ip','UPS IPv4',u.get('ip',''))+'</div>'
    if editing: fields+='<small>Use the same IP to update this UPS. A different IP creates a new record.</small>'
    fields+=hidden('version',v)
    if v=='3':
        fields+='<div class="grid">'+field('user','SNMP security name','','text',not editing,'Leave blank to retain' if editing else '')+select('auth','Authentication',[('SHA','SHA'),('SHA-256','SHA-256')],u.get('auth','SHA'))+field('authpass','Authentication passphrase','','password',not editing,'Leave blank to retain' if editing else 'Minimum 8 characters')+field('privpass','AES privacy passphrase','','password',not editing,'Leave blank to retain' if editing else 'Minimum 8 characters')+'</div>'
    else: fields+='<p class="warn">SNMP v2c is plaintext. Use a read-only community on an isolated VLAN.</p>'+field('community','Read-only community','','password',not editing,'Leave blank to retain' if editing else '')
    return '<form class="ups-form" method="post" action="/action">'+hidden('csrf',csrf)+hidden('action','save_ups')+fields+'<div class="row"><button type="submit" formaction="/probe" class="secondary">Test connection</button><button type="submit">Save UPS</button></div><pre class="probe-result" hidden></pre></form>'

def node_form(csrf,n=None):
    n=n or {}
    return form(csrf,'save_node','<div class="grid">'+field('name','Node name',n.get('name',''))+field('ip','Proxmox IPv4',n.get('ip',''))+'</div>'+check('local','This physical host runs the PVEUPS VM',n.get('local',False)),'Save node')

def dashboard(csrf,s,msg='',error=False,result=None):
    status=('UPS only' if s.get('mode','ups')=='ups' else 'Cluster dry run') if s['monitor'] else 'Stopped'
    ready=bool(s['ups'] and s['nodes'] and all(n['pinned'] for n in s['nodes']) and (s['external_host'] or any(n['local'] for n in s['nodes'])))
    out='<h1>UPS &amp; cluster overview</h1><p class="muted">Monitor UPS devices independently. Cluster dry-run protection is optional and requires enrolled nodes.</p>'
    if msg: out+='<section '+('class="error"' if error else '')+'><h2>'+('Action failed' if error else 'Result')+'</h2><pre>'+esc(msg)+'</pre></section>'
    if result and isinstance(result,dict) and 'script' in result:
        script=result['script']; a=result['ip']
        out+='<section><h2>Connecting script: '+esc(a)+'</h2><p>Copy the entire block to the trusted Proxmox console, or download the script and run it locally. No private key is included. Save it privately for removal.</p><textarea class="script" readonly>'+esc("bash <<'PVEUPS_HOST_SCRIPT'\n"+script+"PVEUPS_HOST_SCRIPT")+'</textarea>'+form(csrf,'download',hidden('ip',a),'Download .sh','secondary')+'<p>Copy the HOST public key displayed by Proxmox, then pin it below.</p></section>'
    out+='<div class="grid">'+''.join('<div class="tile"><small>'+esc(t)+'</small><div class="metric">'+esc(v)+'</div></div>' for t,v in [('UPS devices',len(s['ups'])),('Proxmox nodes',len(s['nodes'])),('Monitoring',status),('Firewall','Active' if s['firewall'] else 'Inactive')])+'</div>'
    out+='<section><h2>UPS monitoring</h2><p>Independent SNMP monitoring. No Proxmox nodes or SSH requests required.</p>'
    out+=form(csrf,'test_ups_all','','Test UPS connections','secondary',True,not s['ups'])+form(csrf,'start_ups','','Start UPS monitoring','',True,not s['ups'])+form(csrf,'stop','','Stop monitoring','secondary',True,not s['monitor'])
    out+='<div id="live-telemetry" class="grid" aria-live="polite"></div><p id="telemetry-note" class="muted">Live readings load automatically when monitoring is running.</p></section>'
    out+='<section><h2>Proxmox shutdown protection</h2><p class="'+('good' if ready else 'warn')+'">'+('Cluster configuration ready for diagnostics.' if ready else 'Optional — add nodes, pin keys and identify the VM host to enable protection.')+'</p>'
    out+=form(csrf,'test','','Test cluster connections','secondary',True,not ready)+form(csrf,'start','','Start cluster dry-run protection','',True,not ready)
    out+=form(csrf,'simulate',check('confirm','I confirm this sends dry-run requests to all configured nodes.'),'Simulate critical battery','secondary',disabled=not ready)+'</section>'
    out+='<section id="ups"><h2>UPS management</h2>'
    if not s['ups']: out+='<p class="muted">No UPS devices configured.</p>'
    telemetry=s.get('telemetry',{})
    if telemetry.get('at'):
        out+='<p class="muted">Last monitor poll: '+esc(time.strftime('%Y-%m-%d %H:%M:%S UTC',time.gmtime(telemetry['at'])))+' · refresh page for latest data.</p>'
    for u in s['ups']:
        a=u['ip']; reading=telemetry.get('readings',{}).get(a)
        status='No recent reading'
        if reading and s['monitor'] and time.time()-telemetry.get('at',0)<max(25,s['policy']['poll']*3+10): status='Battery '+str(reading['charge'])+'% · Runtime '+str(reading['runtime'])+' min · '+('On battery' if reading['source']==5 else 'Utility' if reading['source']==3 else 'Other source')
        elif s['monitor'] and a in telemetry.get('readings',{}) and time.time()-telemetry.get('at',0)<max(25,s['policy']['poll']*3+10): status='Communication failed'
        out+='<details><summary>'+esc(u['name'])+' · '+esc(a)+' · SNMP '+esc(u['version'])+' · '+esc(status)+'</summary>'+ups_form(csrf,u)+form(csrf,'test_ups',hidden('ip',a),'Test / read battery status','secondary',True)+form(csrf,'remove_ups',hidden('ip',a)+check('confirm','Confirm removal'),'Remove UPS','danger')+'</details>'
    out+='<details open><summary>Add UPS — SNMP v3 (preferred)</summary>'+ups_form(csrf)+'</details><details><summary>Add UPS — SNMP v2c</summary>'+ups_form(csrf,version='2c')+'</details></section>'
    out+='<section id="nodes"><h2>Proxmox management</h2>'
    if not s['nodes']: out+='<p class="muted">No nodes configured.</p>'
    for n in s['nodes']:
        a=n['ip']; out+='<details><summary>'+esc(n['name'])+' · '+esc(a)+' · '+('Host key pinned' if n['pinned'] else 'Awaiting host key')+(' · VM host' if n['local'] else '')+'</summary>'+node_form(csrf,n)
        out+=form(csrf,'enroll',hidden('ip',a),'Generate connecting script','secondary',True)
        out+=form(csrf,'pin',hidden('ip',a)+field('hostkey','HOST Ed25519 public key from trusted console')+(check('confirm','I independently verified a changed host key') if n['pinned'] else ''),'Pin host key')
        out+=form(csrf,'test_node',hidden('ip',a),'Test restricted SSH','secondary',True)
        out+=form(csrf,'remove_node',hidden('ip',a)+check('confirm','I revoked this host enrollment using its saved script --remove'),'Remove node','danger')+'</details>'
    out+='<details open><summary>Add Proxmox node</summary>'+node_form(csrf)+'</details></section>'
    p=s['policy']
    out+='<section id="policy"><h2>Shutdown policy</h2><p>ANY UPS reaching a confirmed critical threshold triggers the entire configured cluster. Actual shutdown is disabled.</p>'+form(csrf,'policy','<div class="grid">'+''.join(field(k,t,p[k],'number') for k,t in [('poll','Poll interval (seconds)'),('charge','Battery threshold (%)'),('runtime','Runtime threshold (minutes)'),('confirm','Consecutive critical readings'),('loss_timeout','Outage communication-loss timeout (0 = disabled)')])+'</div>'+check('external_host','PVEUPS VM is outside the protected cluster',s['external_host']),'Save policy')+'</section>'
    out+='<section id="events"><h2>Logs & incidents</h2><pre>'+esc(s.get('incident','No incident recorded'))+'</pre>'+form(csrf,'logs','','View recent monitoring logs','secondary',True)+'<a href="/">Refresh status</a></section>'
    st=s['settings']
    out+='<section id="system"><h2>System & security</h2><p>Management: '+esc(st['interface'])+' · '+esc(st['bind'])+':8443 · Clients '+esc(st['clients'])+'</p><p>Version 0.3.1 · HTTPS only · Separate web and monitor accounts · Live shutdown disabled.</p>'
    out+=form(csrf,'backup','','Create private VM backup','secondary',True)+form(csrf,'backups','','List private backups','secondary',True)
    out+='<p class="muted">Application updates and backup restoration require trusted console maintenance. No Internet or root shell access is granted through the browser.</p><details><summary>Change administrator password</summary>'+form(csrf,'password',field('current','Current password','','password')+field('new','New password (12+ characters)','','password')+field('repeat','Repeat new password','','password'),'Change password')+'</details></section>'
    return wrap(out,csrf=csrf)

class Sessions:
    def __init__(self):
        self.data={}; self.failures={}; self.lock=threading.Lock()
    def create(self):
        with self.lock:
            now=time.monotonic()
            self.data={k:v for k,v in self.data.items() if now<v[1]}
            if len(self.data)>=64: self.data.pop(next(iter(self.data)))
            token=secrets.token_urlsafe(32); csrf=secrets.token_urlsafe(32)
            self.data[token]=(csrf,now+1800)
            return token,csrf
    def get(self,token):
        with self.lock:
            v=self.data.get(token)
            if not v or time.monotonic()>=v[1]:
                self.data.pop(token,None); return None
            return v[0]
    def remove(self,token):
        with self.lock: self.data.pop(token,None)
    def clear(self):
        with self.lock: self.data.clear()
    def attempt(self,ip):
        # Bound both per-address and global authentication attempts.
        with self.lock:
            now=time.monotonic()
            self.failures={k:[x for x in xs if now-x<60] for k,xs in self.failures.items() if any(now-x<60 for x in xs)}
            if sum(map(len,self.failures.values()))>=20 or len(self.failures.get(ip,[]))>=5: return False
            self.failures.setdefault(ip,[]).append(now); return True

class Server(http.server.ThreadingHTTPServer):
    daemon_threads=True
    request_queue_size=8
    def __init__(self,address,handler,context,config):
        super().__init__(address,handler)
        self.context=context; self.config=config; self.sessions=Sessions()
        self.slots=threading.BoundedSemaphore(8)
    def process_request(self,request,address):
        if not self.slots.acquire(False):
            self.shutdown_request(request); return
        try: super().process_request(request,address)
        except BaseException: self.slots.release(); raise
    def process_request_thread(self,request,address):
        try:
            request.settimeout(15)
            with self.context.wrap_socket(request,server_side=True) as tls:
                self.finish_request(tls,address)
        except (OSError,ssl.SSLError,TimeoutError): pass
        finally:
            self.shutdown_request(request); self.slots.release()
    def verify_request(self,request,address):
        return ipaddress.IPv4Address(address[0]) in ipaddress.IPv4Network(self.config['clients'])

class Handler(http.server.BaseHTTPRequestHandler):
    server_version='PVEUPS'
    sys_version=''
    def log_message(self,*args): pass
    def send(self,body,status=200,cookie=None,attachment=None,content_type=None):
        data=body.encode()
        self.send_response(status)
        self.send_header('Content-Type',content_type or ('text/plain; charset=utf-8' if attachment else 'text/html; charset=utf-8'))
        if attachment: self.send_header('Content-Disposition','attachment; filename="'+attachment+'"')
        self.close_connection=True
        self.send_header('Connection','close')
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('X-Frame-Options','DENY')
        # no-referrer causes browser form POST Origin to become null.
        self.send_header('Referrer-Policy','same-origin')
        self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header('Content-Length',str(len(data)))
        if cookie: self.send_header('Set-Cookie',cookie)
        self.end_headers(); self.wfile.write(data)
    def valid_host(self):
        return self.headers.get('Host')==self.server.config['bind']+':'+str(PORT)
    def token(self):
        try:
            c=http.cookies.SimpleCookie(self.headers.get('Cookie',''))
            return c['pveups_session'].value if 'pveups_session' in c else ''
        except http.cookies.CookieError: return ''
    def cookie(self,token):
        return 'pveups_session='+token+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+('1800' if token else '0')
    def render_dashboard(self,csrf,msg='',error=False,result=None,cookie=None):
        try: self.send(dashboard(csrf,rpc('status'),msg,error,result),cookie=cookie)
        except (ValueError,OSError,KeyError): self.send(wrap('<section class="error"><h2>Management temporarily unavailable</h2><p>Check the VM console or retry. A long operation may be running.</p><a href="/">Retry</a></section>',csrf=csrf),503,cookie=cookie)
    def do_GET(self):
        if not self.valid_host(): return self.send('Invalid Host',400)
        if self.path=='/dashboard.js': return self.send(DASHBOARD_JS,content_type='application/javascript; charset=utf-8')
        csrf=self.server.sessions.get(self.token())
        if self.path=='/telemetry':
            if not csrf: return self.send('Unauthorized',401)
            try: return self.send(json.dumps(rpc('telemetry')),content_type='application/json')
            except (ValueError,OSError): return self.send('Telemetry temporarily unavailable',503)
        if self.path!='/': return self.send('Not found',404)
        if csrf: self.render_dashboard(csrf)
        else: self.send(login_page())
    def do_POST(self):
        # Read only a bounded body before rejecting an otherwise well-framed
        # request, so clients receive a clean 403 rather than a TCP reset.
        if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length',[]))!=1:
            return self.send('Unsupported request framing',400)
        try:
            n=int(self.headers.get('Content-Length','-1'))
            if not 0<=n<=LIMIT: return self.send('Request too large',413)
            raw=self.rfile.read(n)
            if len(raw)!=n: raise ValueError()
        except (ValueError,OSError): return self.send('Invalid request body',400)
        if not self.valid_host() or self.headers.get('Origin')!='https://'+self.server.config['bind']+':'+str(PORT):
            return self.send('Invalid origin',403)
        if self.headers.get('Content-Type','').split(';')[0]!='application/x-www-form-urlencoded':
            return self.send('Unsupported form encoding',415)
        try:
            f=urllib.parse.parse_qs(raw.decode(),keep_blank_values=True,max_num_fields=32,strict_parsing=True)
            if any(len(v)!=1 for v in f.values()): raise ValueError()
            f={k:v[0] for k,v in f.items()}
        except (ValueError,UnicodeError): return self.send('Invalid form',400)
        if self.path=='/login':
            if not self.server.sessions.attempt(self.client_address[0]): return self.send(login_page('Too many attempts. Try again in one minute.'),429)
            valid=check_password(f.get('password',''),auth_record())
            if not valid or f.get('username')!='admin': return self.send(login_page('Incorrect username or password.'),401)
            self.server.sessions.remove(self.token())
            token,csrf=self.server.sessions.create()
            return self.render_dashboard(csrf,cookie=self.cookie(token))
        if self.path not in ('/action','/probe'): return self.send('Not found',404)
        token=self.token(); csrf=self.server.sessions.get(token)
        if not csrf or not hmac.compare_digest(csrf,f.pop('csrf','')): return self.send('Invalid or expired session / CSRF token',403)
        action=f.pop('action','')
        if self.path=='/probe':
            try: return self.send(rpc('probe_ups',f),content_type='text/plain; charset=utf-8')
            except ValueError as e: return self.send(str(e)+'\nNo configuration was saved.',422,content_type='text/plain; charset=utf-8')
            except OSError: return self.send('UPS probe failed. Check network and SNMP settings; no configuration was saved.',422,content_type='text/plain; charset=utf-8')
        if action=='logout':
            self.server.sessions.remove(token); return self.send(login_page(),cookie=self.cookie(''))
        try:
            if action=='download':
                result=rpc('enroll',f)
                name='pveups-enroll-'+str(ipaddress.IPv4Address(result['ip']))+'.sh'
                return self.send(result['script'],attachment=name)
            result=rpc(action,f)
            if action=='password':
                self.server.sessions.clear(); return self.send(login_page('Password updated. Sign in again.'),cookie=self.cookie(''))
            return self.render_dashboard(csrf,result if isinstance(result,str) else '',result=result)
        except (ValueError,OSError,KeyError) as e:
            message=str(e) if isinstance(e,ValueError) else 'Management operation failed or timed out.'
            return self.render_dashboard(csrf,message,True)

DASHBOARD_JS=r"""
'use strict';
const live=document.getElementById('live-telemetry'), note=document.getElementById('telemetry-note');
function text(parent,tag,value,cls){const x=document.createElement(tag);x.textContent=value;if(cls)x.className=cls;parent.appendChild(x);return x;}
async function refresh(){
  if(!live||document.hidden)return;
  try{
    const response=await fetch('/telemetry',{cache:'no-store',credentials:'same-origin'});
    if(!response.ok)throw Error();
    const d=await response.json(),t=d.telemetry||{},age=Date.now()/1000-(t.at||0);
    live.replaceChildren();
    for(const u of d.ups){
      const box=document.createElement('div');box.className='tile';live.appendChild(box);
      text(box,'h3',u.name+' · '+u.ip);
      const r=(t.readings||{})[u.ip], stale=!d.monitor||age>Math.max(25,d.poll*3+10);
      if(stale||!t.at){text(box,'p',d.monitor?'Waiting for fresh data':'Monitoring stopped','warn');continue;}
      if(!r){text(box,'p','Disconnected / SNMP failed','warn');continue;}
      let state=r.battery_status===4?'Battery depleted':r.battery_status===3?'Low battery':r.source===5?'On battery':r.source===3?'Online / utility':'Other power source';
      text(box,'p',state,state==='Online / utility'?'good':'warn');
      text(box,'div',r.charge+'% battery','metric');text(box,'p','Runtime: '+r.runtime+' min');
      const m=(t.metrics||{})[u.ip]||{};
      for(const [k,label,unit] of [['input_voltage','Input',' V'],['output_voltage','Output',' V'],['load','Load','%']])text(box,'small',label+': '+(m[k]==null?'Unavailable':m[k]+unit)+'  ');
    }
    note.textContent=d.monitor?'Automatic refresh every 5 seconds · '+(t.at?'Last poll '+new Date(t.at*1000).toLocaleTimeString():'Waiting for readings'):'Monitoring stopped. Start UPS monitoring above.';
  }catch{note.textContent='Live refresh unavailable; retrying.';}
}
if(live){refresh();setInterval(refresh,5000);}
for(const form of document.querySelectorAll('.ups-form')){
  form.addEventListener('submit',async event=>{
    if(!event.submitter||event.submitter.getAttribute('formaction')!='/probe')return;
    event.preventDefault();
    const output=form.querySelector('.probe-result'),buttons=form.querySelectorAll('button');
    output.hidden=false;output.textContent='Testing read-only SNMP connection…';
    for(const b of buttons)b.disabled=true;
    try{
      const body=new URLSearchParams(new FormData(form));
      const response=await fetch('/probe',{method:'POST',body,credentials:'same-origin'});
      output.textContent=await response.text();
    }catch{output.textContent='Connection test could not complete. No settings saved.';}
    finally{for(const b of buttons)b.disabled=false;}
  });
}
"""

def serve():
    s=settings(); ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(WCFG/'tls.crt',WCFG/'tls.key')
    with Server((s['bind'],PORT),Handler,ctx,s) as server:
        server.serve_forever()

def backup_files():
    b=Path('/var/backups/pveups')
    if b.is_symlink(): fail('Unsafe backup directory.')
    b.mkdir(mode=0o700,exist_ok=True)
    if b.stat().st_uid!=0 or b.stat().st_mode & 0o077: fail('Unsafe backup permissions.')
    return b,sorted(b.glob('pveups-*.tar.gz'))

def backup():
    b,files=backup_files()
    if len(files)>=10: fail('Ten local backups already exist. Archive or remove old backups from the VM console.')
    import tarfile
    name='pveups-'+time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())+'-'+secrets.token_hex(4)+'.tar.gz'
    fd,tmp=tempfile.mkstemp(dir=b,prefix='.backup-')
    try:
        with os.fdopen(fd,'wb') as f:
            with tarfile.open(fileobj=f,mode='w:gz') as archive:
                for p in (core().CFG,WCFG): archive.add(p,arcname=str(p).lstrip('/'))
            f.flush(); os.fsync(f.fileno())
        os.replace(tmp,b/name)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    return 'Private backup created: '+str(b/name)+'\nContains sensitive keys and credentials; root-only access, not encrypted.'

def selftest():
    import unittest
    from unittest.mock import patch
    class Tests(unittest.TestCase):
        def test_password(self):
            rec=password_record('test password 12345')
            self.assertTrue(check_password('test password 12345',rec)); self.assertFalse(check_password('wrong',rec))
            self.assertNotIn('test password',json.dumps(rec))
        def test_sessions(self):
            s=Sessions(); t,c=s.create(); self.assertEqual(s.get(t),c)
            self.assertTrue(all(s.attempt('192.0.2.1') for _ in range(5))); self.assertFalse(s.attempt('192.0.2.1'))
            s.remove(t); self.assertIsNone(s.get(t))
        def test_credential_validation(self):
            self.assertEqual(credential('A pass!$%&*()',8),'A pass!$%&*()')
            for x in (' badpass123 ','pass#word','pass\\word','pass"word'):
                self.assertEqual(credential(x,8),x)
            for x in ('short','a\ninjection','a\tinjection','pässword'):
                with self.assertRaises(ValueError): credential(x,8)
        def test_sanitized(self):
            d=default_config(); d['ups']=[{'ip':'192.0.2.1','name':'A','version':'3','auth':'SHA','user':'SECRET','authpass':'SECRET','privpass':'SECRET'}]
            d['nodes']=[{'ip':'192.0.2.2','name':'B','local':True,'hostkey':'SECRET'}]
            self.assertNotIn('SECRET',json.dumps(sanitized(d)))
        def test_html_escape(self):
            self.assertNotIn('<script>',field('name','<script>','"><script>'))
            self.assertIn('name="csrf"',form('test','start','','Start'))
        def test_no_live_action(self):
            with patch('__main__.core'),patch('__main__.draft',return_value=default_config()):
                with self.assertRaises(ValueError): perform('shutdown-live',{})
        def test_dashboard(self):
            d=sanitized(default_config()); d.update(monitor=False,firewall=True,settings={'bind':'192.0.2.1','interface':'eth0','clients':'192.0.2.0/24'})
            p=dashboard('TOKEN',d,'<script>',True)
            for t in ('UPS management','Proxmox management','Shutdown policy','DRY RUN','TOKEN','Test UPS connections','Start UPS monitoring','Proxmox shutdown protection'):
                self.assertIn(t,p)
            self.assertNotIn('<script>',p)
        def test_https_login_and_csrf(self):
            import http.client
            from unittest.mock import patch
            with tempfile.TemporaryDirectory() as d:
                cert=Path(d)/'cert.pem'; key=Path(d)/'key.pem'
                cmd(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-keyout',str(key),'-out',str(cert)])
                ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert,key)
                s={'bind':'127.0.0.1','clients':'127.0.0.1/32','interface':'lo'}
                record=password_record('test password 12345')
                status=sanitized(default_config()); status.update(monitor=False,firewall=True,settings=s)
                calls=[]
                def fake_rpc(action,fields=None):
                    calls.append(action)
                    return status if action=='status' else 'test action accepted'
                with Server(('127.0.0.1',0),Handler,ctx,s) as server:
                    port=server.server_address[1]; origin='https://127.0.0.1:'+str(port)
                    t=threading.Thread(target=server.serve_forever,daemon=True); t.start()
                    def request(method,path,body=None,cookie=None,source=origin):
                        conn=http.client.HTTPSConnection('127.0.0.1',port,context=ssl._create_unverified_context(),timeout=8)
                        headers={'Host':'127.0.0.1:'+str(port)}
                        if body is not None: headers.update({'Content-Type':'application/x-www-form-urlencoded','Origin':source})
                        if cookie: headers['Cookie']=cookie
                        conn.request(method,path,urllib.parse.urlencode(body) if body is not None else None,headers)
                        response=conn.getresponse(); ans=(response.status,response.read().decode(),response.getheader('Set-Cookie')); self.assertEqual(response.getheader('Referrer-Policy'),'same-origin'); conn.close()
                        return ans
                    try:
                        with patch('__main__.PORT',port),patch('__main__.auth_record',return_value=record),patch('__main__.rpc',side_effect=fake_rpc):
                            self.assertIn('Sign in',request('GET','/')[1])
                            self.assertEqual(request('POST','/action',{'action':'start','csrf':'bad'})[0],403)
                            self.assertEqual(request('POST','/login',{'username':'admin','password':'test password 12345'},source='null')[0],403)
                            self.assertEqual(request('POST','/login',{'username':'admin','password':'wrong'})[0],401)
                            code,body,cookie=request('POST','/login',{'username':'admin','password':'test password 12345'})
                            self.assertEqual(code,200); self.assertIn('UPS &amp; cluster overview',body)
                            self.assertIn('Secure; HttpOnly; SameSite=Strict',cookie)
                            cookie=cookie.split(';')[0]
                            token=cookie.split('=',1)[1]; csrf=server.sessions.get(token)
                            self.assertEqual(request('POST','/action',{'action':'start','csrf':'bad'},cookie)[0],403)
                            self.assertEqual(request('POST','/action',{'action':'start','csrf':csrf},cookie,'https://wrong.example')[0],403)
                            self.assertNotIn('start',calls)
                            self.assertIn('test action accepted',request('POST','/action',{'action':'start','csrf':csrf},cookie)[1])
                            self.assertIn('start',calls)
                            self.assertEqual(request('POST','/action',{'action':'logout','csrf':csrf},cookie)[0],200)
                            self.assertEqual(request('POST','/action',{'action':'start','csrf':csrf},cookie)[0],403)
                    finally: server.shutdown(); t.join(5)
        def test_broker_output_isolation(self):
            # Exercise the actual broker with a socketpair; mock UID/core and
            # operation so this test never needs root or modifies the system.
            import subprocess
            a,b=socket.socketpair()
            program="""
import importlib.util, os, sys, tempfile
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('web',sys.argv[1])
w=importlib.util.module_from_spec(spec); spec.loader.exec_module(w)
class User: pw_uid=os.getuid()
def operation(*args):
    print('unstructured Python output',flush=True)
    import subprocess
    subprocess.run(['/bin/echo','unstructured child output'],check=True)
    return 'saved'
with tempfile.TemporaryFile() as lock:
    from unittest.mock import mock_open
    original_open=open
    def open_test(path,*args,**kwargs):
        if path=='/run/lock/pveups-web-broker.lock': return original_open(lock.fileno(),'a',closefd=False)
        return original_open(path,*args,**kwargs)
    with patch.object(w,'core'),patch.object(w.pwd,'getpwnam',return_value=User()),patch.object(w,'perform',side_effect=operation),patch.object(w,'open',side_effect=open_test,create=True):
        w.broker()
"""
            try:
                with subprocess.Popen([sys.executable,'-c',program,__file__],stdin=b,stdout=b,stderr=subprocess.PIPE) as child:
                    b.close(); a.settimeout(5)
                    a.sendall(b'{"action":"save_ups","fields":{}}\n')
                    with a.makefile('rb') as reader: reply=json.loads(reader.readline())
                    self.assertEqual(reply,{'ok':True,'result':'saved'})
                    _,err=child.communicate(timeout=5)
                    self.assertEqual(child.returncode,0)
                    self.assertIn(b'unstructured child output',err)
            finally: a.close(); b.close()
        def test_ups_only_workflow(self):
            d=default_config(); d['ups']=[{'ip':'192.0.2.1','name':'UPS','version':'2c','community':'secret'}]
            with patch('__main__.core'),patch('__main__.draft',return_value=d),patch('__main__.all_ups',return_value='PASS') as ups,patch('__main__.complete') as cluster,patch('__main__.active',return_value=True),patch('__main__.cmd'),patch('__main__.stop_monitor'),patch('__main__.write_config') as write,patch('__main__.monitor_command') as ssh:
                self.assertEqual(perform('test_ups_all',{}),'PASS')
                with patch('__main__.core') as c:
                    c.return_value.RUN.exists.return_value=False
                    self.assertIn('UPS-only',perform('start_ups',{}))
                self.assertEqual(write.call_args.args[0]['monitor_mode'],'ups')
                cluster.assert_not_called(); ssh.assert_not_called()
        def test_probe_does_not_save(self):
            u={'ip':'192.0.2.1','version':'2c','name':'UPS','community':'secret'}
            with patch('__main__.ups_fields',return_value=u),patch('__main__.active',return_value=True),patch('__main__.cmd') as nft,patch('__main__.monitor_command',return_value='PASS') as read,patch('__main__.sp.run') as cleanup,patch('__main__.save_config') as save:
                self.assertEqual(probe_ups(default_config(),{}),'PASS')
                self.assertIn('90s',nft.call_args.args[0])
                self.assertEqual(read.call_args.args,('web-probe-ups',))
                self.assertEqual(json.loads(read.call_args.kwargs['input_data']),u)
                save.assert_not_called(); cleanup.assert_called_once()
        def test_units(self):
            self.assertIn('User=pveups-web',WEB_UNIT); self.assertIn('NoNewPrivileges=yes',WEB_UNIT)
            self.assertIn('SocketMode=0660',SOCKET_UNIT)
            self.assertNotIn('sudo',WEB_UNIT)
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    if not result.wasSuccessful(): sys.exit(1)

if __name__=='__main__':
    try:
        mode=sys.argv[1]
        if mode=='serve': serve()
        elif mode=='broker': broker()
        elif mode=='install': install(__file__)
        elif mode=='reset-password': reset_password()
        elif mode=='self-test': selftest()
        else: fail('Unknown command.')
    except (ValueError,RuntimeError,KeyError,IndexError,OSError,sp.SubprocessError) as e:
        if 'mode' in locals() and mode=='serve' and isinstance(e,OSError):
            print('PVEUPS web startup: '+type(e).__name__+'; errno='+str(e.errno)+'; '+str(e.strerror or 'TLS or socket initialization failed'),file=sys.stderr)
        else:
            print('PVEUPS web: '+(str(e) if type(e) is ValueError else 'Operation failed; inspect VM service status.'),file=sys.stderr)
        sys.exit(1)
