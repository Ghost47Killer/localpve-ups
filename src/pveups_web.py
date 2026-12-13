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
    return dict(POLICY,ups=[],nodes=[])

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
    # Net-SNMP uses line-oriented config. Do not silently reinterpret ambiguous tokens.
    v=text(v,255)
    if len(v)<minimum: fail('SNMP passphrases require at least '+str(minimum)+' characters.')
    if v!=v.strip() or any(x in v for x in ('#','"',"'",'\\')):
        fail('SNMP credential cannot start/end with whitespace or contain quotes, # or backslash in this lab build.')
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
    if not any(n['local'] for n in d['nodes']) and not d.get('external_host',False):
        fail('Mark the VM-hosting node, or explicitly confirm the VM is outside the protected cluster.')

def stop_monitor():
    cmd(['systemctl','disable','--now','pveups.service'])

def save_config(new):
    c=core(); validate_draft(new)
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

def monitor_command(*args,timeout=360):
    # Diagnostics never run with root privileges. Fixed executable and modes only.
    return cmd(['runuser','-u',core().MON,'--','/usr/bin/python3','-I',str(LIB/'pveups.py'),*args],timeout=timeout)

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

def perform(action,f):
    # Only this closed dispatch is callable by the separate web account.
    c=core(); d=draft()
    if action=='status':
        out=sanitized(d)
        out.update(monitor=active('pveups.service'),firewall=active('pveups-firewall.service'),settings=settings())
        try: out['incident']=monitor_command('incident-status-internal',timeout=10)
        except (sp.SubprocessError,OSError): out['incident']='Unavailable'
        return out
    if action=='save_ups':
        a=addr(f['ip']); v=f['version']; old=next((x for x in d['ups'] if x['ip']==a and x['version']==v),{})
        u={'ip':a,'name':label(f['name']),'version':v}
        if v=='3':
            u.update(auth=f['auth'].upper())
            for k,m in [('user',1),('authpass',8),('privpass',8)]:
                u[k]=credential(f.get(k) or old.get(k,''),m)
        elif v=='2c': u['community']=credential(f.get('community') or old.get('community',''))
        else: fail('Unsupported SNMP version.')
        d['ups']=replace(d['ups'],u); save_config(d)
        return 'UPS saved. Monitoring stopped; test before restarting.'
    if action=='remove_ups':
        a=addr(f['ip']); find(d['ups'],a)
        if f.get('confirm')!='yes': fail('Confirm removal.')
        d['ups']=[u for u in d['ups'] if u['ip']!=a]; save_config(d); return 'UPS removed.'
    if action=='save_node':
        a=addr(f['ip']); old=next((n for n in d['nodes'] if n['ip']==a),{})
        n={'ip':a,'name':label(f['name']),'local':f.get('local')=='yes','hostkey':old.get('hostkey','')}
        d['nodes']=replace(d['nodes'],n); save_config(d)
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
        save_config(d); return 'Policy saved. Monitoring stopped.'
    if action=='test_ups':
        a=addr(f['ip']); find(d['ups'],a)
        return monitor_command('web-test-ups',a,timeout=25)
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
        complete(d)
        if not active('pveups-firewall.service') or c.RUN.exists(): fail('Firewall inactive or unexpected legacy arming marker.')
        cmd(['nft','list','table','inet','pveups_guard'])
        monitor_command('test-internal')
        cmd(['systemctl','enable','--now','pveups.service'])
        return 'Dry-run monitoring started.'
    if action=='stop':
        stop_monitor(); return 'Monitoring stopped and disabled.'
    if action=='logs':
        return cmd(['journalctl','-u','pveups.service','-n','80','--no-pager','-o','short-iso'],timeout=10)[-18000:]
    if action=='password':
        if not check_password(f.get('current',''),auth_record()): fail('Current password is incorrect.')
        if f.get('new')!=f.get('repeat'): fail('New passwords do not match.')
        set_password(f['new']); return 'Password updated. Sign in again.'
    fail('Unknown action.')

def broker():
    c=core(); c.root(); c.vm_only()
    with socket.socket(fileno=os.dup(0)) as conn:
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
        with s.makefile('rb') as f: reply=json.loads(f.readline(262145))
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
    WCFG.mkdir(mode=0o750); gid=grp.getgrnam(WEB).gr_gid; os.chown(WCFG,0,gid)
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

