#!/bin/bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
clear 2>/dev/null || true
mode=${1:-install}
case "$mode" in
  self-test|help|-h|--help) privileged=0 ;;
  install|vm-init|vm-enroll|vm-key|vm-config|vm-test|vm-simulate|vm-start|vm-status|vm-firewall-on|vm-firewall-off|vm-disarm|vm-arm|host-arm|host-disarm|host-setup|host-remove) privileged=1 ;;
  *) echo 'Unknown or internal command; use help.' >&2; exit 2 ;;
esac
if (( privileged )); then
  [[ $EUID != 0 ]] || { echo 'Run as your normal Debian administrator, without sudo before bash.' >&2; exit 1; }
  [[ ! -e /usr/bin/pveversion ]] && /usr/bin/systemd-detect-virt --vm --quiet || { echo 'Use the dedicated Debian VM, not a Proxmox host.' >&2; exit 1; }
  command -v sudo >/dev/null || { echo 'sudo is required; ask your Debian administrator to configure it.' >&2; exit 1; }
  sudo -v
fi
if ! command -v python3 >/dev/null; then
  [[ $mode == install || $mode == vm-init ]] || { echo 'Python 3 required; run install first.' >&2; exit 1; }
  echo '===== INSTALLING BOOTSTRAP DEPENDENCY ====='
  echo '  python3 - Python runtime'
  echo 'Temporary access to Debian package repositories is required.'
  sudo -- /usr/bin/apt-get update
  sudo -- /usr/bin/apt-get install -y --no-install-recommends python3
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cat > "$work/pveups.py" <<'PVEUPS_PYTHON_EOF'
#!/usr/bin/python3
"""PVEUPS lab candidate: live dispatch and live arming are disabled."""
import concurrent.futures as cf
import getpass
import grp
import ipaddress
import inspect
import json
import logging
import os
from pathlib import Path
import pwd
import re
import shlex
import subprocess as sp
import sys
import tempfile
import time

VERSION='0.2.3-lab-admin'
APP=Path('/usr/local/libexec/pveups.py')
CFG=Path('/etc/pveups'); STATE=Path('/var/lib/pveups'); RUN=Path('/run/pveups-live')
MON='pveups-monitor'; HOST='pveups'; HB=Path('/var/lib/pveups-host')
SHELL=Path('/usr/local/libexec/pveups-receiver'); RULE=Path('/etc/sudoers.d/pveups'); MATCH=Path('/etc/ssh/sshd_config.d/00-pveups.conf')
KEYDIR=HB/'.ssh'; AUTHKEY=KEYDIR/'authorized_keys'
ARM=Path('/run/pveups-host-armed'); UNIT=Path('/etc/systemd/system/pveups.service'); FWUNIT=Path('/etc/systemd/system/pveups-firewall.service')
LOG=logging.getLogger('pveups')
OIDS={'battery_status':'2.1','seconds':'2.2','runtime':'2.3','charge':'2.4','source':'4.1'}
PREFIX='.1.3.6.1.2.1.33.1.'
RECEIVER='''#!/bin/sh
# Lab-only root-owned login shell: no executable poweroff path.
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
reject() { /usr/bin/logger -t pveups -- 'Rejected unauthorized SSH request'; printf 'PVEUPS_REJECTED\n'; exit 126; }
[ "$#" -eq 2 ] && [ "$1" = '-c' ] && [ "$2" = 'pveups-receiver' ] || reject
case "${SSH_ORIGINAL_COMMAND-}" in check|shutdown) ;; *) reject;; esac
/usr/bin/sudo -n -l -- /usr/bin/systemctl poweroff >/dev/null 2>&1 || { printf 'PVEUPS_SUDO_DENIED\n'; exit 1; }
if [ "$SSH_ORIGINAL_COMMAND" = check ]; then
    /usr/bin/logger -t pveups -- 'Authenticated dry-run check; sudo policy matched' || exit 1
    printf 'PVEUPS_CHECK_SAFE\n'
else
    /usr/bin/logger -t pveups -- 'Shutdown request received; DRY RUN; poweroff not executed' || exit 1
    printf 'PVEUPS_ACK_DRY_RUN\n'
fi
'''
SERVICE='''[Unit]
Description=PVEUPS isolated UPS monitor (lab)
Wants=network-online.target
BindsTo=pveups-firewall.service
After=network-online.target pveups-firewall.service
[Service]
Type=simple
User=pveups-monitor
Group=pveups-monitor
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups.py monitor
Restart=on-failure
RestartSec=5
UMask=0077
StateDirectory=pveups
StateDirectoryMode=0700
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
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
[Install]
WantedBy=multi-user.target
'''
FW_SERVICE='''[Unit]
Description=PVEUPS dedicated VM network allowlist
After=nftables.service
Before=pveups.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups.py firewall-apply
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
'''

def run(args, **kw):
    return sp.run([str(x) for x in args], check=True, text=True, **kw)
def capture(args, **kw):
    return run(args, stdout=sp.PIPE, stderr=sp.PIPE, **kw).stdout.strip()
def say(s): print(s, flush=True)
def fail(s): raise RuntimeError(s)
def root():
    if os.geteuid()!=0: fail('Run as root (sudo).')
def administrator():
    root()
    try:
        uid=int(os.environ.get('SUDO_UID',''))
        user=pwd.getpwuid(uid)
    except (ValueError,KeyError): fail('Invoke the installer from a normal administrator account.')
    if uid<=0 or user.pw_name!=os.environ.get('SUDO_USER') or user.pw_name in (MON,HOST):
        fail('Invalid invoking administrator.')
    if not Path(user.pw_dir).is_absolute() or user.pw_dir=='/root':
        fail('Administrator must have an absolute non-root home directory.')
    return user

SAVE_ENROLL=r'''
import os, sys, tempfile
from pathlib import Path
directory=Path(sys.argv[1])/'pveups-enrollment'
os.umask(0o077)
directory.mkdir(mode=0o700,exist_ok=True)
if directory.is_symlink() or directory.stat().st_uid!=os.getuid() or directory.stat().st_mode & 0o077:
    raise SystemExit('Enrollment directory must be owned by you, mode 0700, and not a symlink.')
target=directory/sys.argv[2]
data=sys.stdin.read()
if target.is_symlink():
    raise SystemExit('Refusing symlink enrollment file.')
if target.exists():
    if not target.is_file() or target.stat().st_uid!=os.getuid() or target.stat().st_mode & 0o077 or target.read_text()!=data:
        raise SystemExit('Existing enrollment differs or is unsafe; archive it privately before retrying.')
else:
    fd,tmp=tempfile.mkstemp(prefix='.enroll-',dir=directory)
    try:
        with os.fdopen(fd,'w') as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp,0o700)
        os.link(tmp,target)
    finally:
        os.unlink(tmp)
print(target)
'''
def save_enrollment(admin, addr, payload):
    return capture(['runuser','-u',admin.pw_name,'--','/usr/bin/python3','-I','-c',SAVE_ENROLL,admin.pw_dir,'pveups-enroll-'+addr+'.sh'],input=payload)

FORWARD_CONF=Path('/etc/sysctl.d/90-pveups-forwarding.conf')
FORWARD_TEXT='# Managed by PVEUPS; dedicated VM only.\nnet.ipv4.ip_forward = 0\nnet.ipv6.conf.all.forwarding = 0\n'
def disable_forwarding():
    root(); vm_only()
    if FORWARD_CONF.is_symlink() or (FORWARD_CONF.exists() and FORWARD_CONF.read_text()!=FORWARD_TEXT):
        fail('Unmanaged forwarding configuration; inspect before continuing.')
    put(FORWARD_CONF,FORWARD_TEXT)
    run(['sysctl','-p',FORWARD_CONF])
    for name in ('net.ipv4.ip_forward','net.ipv6.conf.all.forwarding'):
        if capture(['sysctl','-n',name])!='0': fail('IP forwarding remains enabled.')

def vm_only():
    if Path('/usr/bin/pveversion').exists(): fail('This command is for the isolated Debian VM, not a PVE host.')
    if capture(['systemd-detect-virt','--vm'])=='none': fail('Expected a virtual machine.')
def host_only():
    if not Path('/usr/bin/pveversion').is_file(): fail('Run on a Proxmox VE host.')
def prompt(s, default=None):
    v=input(s+(f' [{default}]' if default is not None else '')+': ').strip()
    if not v and default is not None: return str(default)
    if not v: fail('Empty input.')
    return v
def yes(s, default=False):
    a=input(s+(' [Y/n]: ' if default else ' [y/N]: ')).strip().lower()
    return a in ('y','yes') or (not a and default)
def ip(s):
    a=ipaddress.IPv4Address(s)
    if a.is_unspecified or a.is_multicast or a.is_loopback or a.is_link_local or int(a)==0xffffffff: fail('Expected a unicast management IPv4 address.')
    return str(a)
def number(s, lo, hi):
    n=int(s)
    if not lo<=n<=hi: fail(f'Expected {lo}–{hi}.')
    return n
def secret(s, minlen=1):
    v=getpass.getpass(s+': ')
    # Conservative Net-SNMP config token syntax; no escaping ambiguities.
    if len(v)<minlen or not re.fullmatch(r'[A-Za-z0-9_@%+=:.,/!$^&*?~-]+',v): fail('Unsupported credential characters/length for this lab build. No spaces, quotes, backslashes or #.')
    return v
def keyline(s):
    a=s.split()
    if len(a)<2 or a[0]!='ssh-ed25519' or not re.fullmatch(r'[A-Za-z0-9+/]+={0,2}',a[1]): fail('Expected an Ed25519 public key.')
    k=' '.join(a[:2]); capture(['ssh-keygen','-lf','/dev/stdin'],input=k+'\n'); return k
def group(): return grp.getgrnam(MON).gr_gid
def put(p, data, mode=0o644, gid=0):
    p=Path(p); p.parent.mkdir(parents=True,exist_ok=True)
    fd,name=tempfile.mkstemp(prefix='.'+p.name+'.',dir=p.parent)
    try:
        with os.fdopen(fd,'w') as f:
            os.fchmod(f.fileno(),mode); os.fchown(f.fileno(),0,gid); f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(name,p)
    finally:
        if os.path.exists(name): os.unlink(name)
def load():
    c=json.loads((CFG/'config.json').read_text()); validate(c); return c
def validate(c):
    if not c['ups'] or not c['nodes']: fail('At least one UPS and one node required.')
    if len(c['ups'])>16 or len(c['nodes'])>32: fail('Lab limit: 16 UPS / 32 nodes.')
    for xs in (c['ups'],c['nodes']):
        ids=[ip(x['ip']) for x in xs]
        if len(set(ids))!=len(ids): fail('Duplicate endpoint.')
    if sum(bool(n['local']) for n in c['nodes'])>1: fail('Only one VM-hosting node allowed.')
    if set(x['ip'] for x in c['ups']) & set(x['ip'] for x in c['nodes']): fail('UPS and host IPs overlap.')
    number(c['poll'],5,60); number(c['charge'],1,100); number(c['runtime'],1,120); number(c['confirm'],2,10)
    number(c['loss_timeout'],0,3600)
    if 0<c['loss_timeout']<30: fail('Loss timeout must be zero or at least 30 s.')
    for u in c['ups']:
        if u['version'] not in ('2c','3'): fail('Invalid SNMP version.')
        if u['version']=='3' and u['auth'] not in ('SHA','SHA-256'): fail('Invalid auth algorithm.')
    return c

def install_dependencies():
    packages=('python3','openssh-client','snmp','nftables')
    say('\n===== INSTALLING REQUIRED DEPENDENCIES =====')
    say('  python3        - application runtime')
    say('  openssh-client - secure Proxmox communication')
    say('  snmp           - UPS monitoring')
    say('  nftables       - VM firewall')
    say('Temporary access to Debian package repositories is required.')
    say('Updating package lists...')
    run(['apt-get','update'])
    say('Installing required packages...')
    run(['apt-get','install','-y','--no-install-recommends',*packages])
    say('Dependencies ready.\n')

def vm_init(source):
    root(); vm_only(); administrator()
    if RUN.exists(): fail('Disarm the VM before installing or updating.')
    if sp.run(['systemctl','is-active','--quiet','pveups-firewall.service']).returncode==0: fail('Disable the PVEUPS firewall for maintenance before reinstalling.')
    if any(p.is_symlink() for p in (CFG,STATE,APP,UNIT,FWUNIT,CFG/'.managed')): fail('Unexpected symlink in managed paths.')
    if not (CFG/'.managed').is_file() and any(p.exists() for p in (APP,UNIT,FWUNIT)): fail('Existing unmanaged application or units; inspect before installing.')
    install_dependencies()
    if not Path('/etc/pveups/.managed').exists():
        if CFG.exists() or STATE.exists(): fail('Existing unmanaged PVEUPS directories; inspect before continuing.')
        try: pwd.getpwnam(MON); fail('Existing unmanaged service account.')
        except KeyError: pass
        run(['useradd','--system','--user-group','--no-create-home','--home-dir',str(STATE),'--shell','/usr/sbin/nologin',MON])
        CFG.mkdir(mode=0o750); os.chown(CFG,0,group())
        (CFG/'keys').mkdir(mode=0o750); os.chown(CFG/'keys',0,group())
        STATE.mkdir(mode=0o700); os.chown(STATE,pwd.getpwnam(MON).pw_uid,group())
        put(CFG/'.managed',VERSION+'\n',0o600)
    else:
        RUN.unlink(missing_ok=True); run(['systemctl','disable','--now','pveups.service'])
    disable_forwarding()
    put(APP,Path(source).read_text(),0o755); put(UNIT,SERVICE); put(FWUNIT,FW_SERVICE)
    put(CFG/'.managed',VERSION+'\n',0o600)
    run(['systemctl','daemon-reload']); say('Installed. Monitoring is not started. Generate enrollment scripts with vm-enroll NODE_IP.')
    return True

def keypath(addr): return CFG/'keys'/ip(addr)
def vm_key(addr):
    root(); vm_only(); addr=ip(addr); p=keypath(addr)
    if not p.exists():
        run(['ssh-keygen','-q','-t','ed25519','-N','','-C','pveups-'+addr,'-f',p]); os.chown(p,pwd.getpwnam(MON).pw_uid,group()); p.chmod(0o400)
    say(capture(['ssh-keygen','-y','-f',p])); say('\nVM source IP for this host:')
    run(['ip','-4','route','get',addr])

def verify_ssh_policy(lines):
    effective=dict(line.split(' ',1) for line in lines if ' ' in line)
    required={'pubkeyauthentication':'yes','kbdinteractiveauthentication':'no','hostbasedauthentication':'no',
              'gssapiauthentication':'no','authorizedkeyscommand':'none','trustedusercakeys':'none',
              'forcecommand':'none','permituserenvironment':'no','strictmodes':'yes','usepam':'yes','permittunnel':'no'}
    for k,v in required.items():
        if effective.get(k)!=v: fail(f'Existing SSH policy incompatible: {k} (requires {v}). No SSH changes will be made.')
    if effective.get('authenticationmethods') not in ('any','publickey'): fail('Existing SSH authentication methods require review.')
    keys=effective.get('authorizedkeysfile','').split()
    if not keys or '.ssh/authorized_keys' not in keys or not set(keys)<= {'.ssh/authorized_keys','.ssh/authorized_keys2'}:
        fail('Existing SSH authorized-key paths are not the expected local per-user paths.')
    if not set(word for line in lines if line.startswith('acceptenv ') for word in line.split()[1:])<= {'LANG','LC_*'}:
        fail('Custom SSH AcceptEnv policy requires review.')

def host_verify(src):
    run(['sshd','-t'])
    verify_ssh_policy(capture(['sshd','-T','-C',f'user={HOST},host={src},addr={src}']).splitlines())
    account=pwd.getpwnam(HOST)
    if account.pw_shell!=str(SHELL) or account.pw_dir!=str(HB) or len(os.getgrouplist(HOST,account.pw_gid))!=1:
        fail('Unexpected account home, shell or supplemental groups.')
    shadow=[line.split(':')[1] for line in Path('/etc/shadow').read_text().splitlines() if line.split(':',1)[0]==HOST]
    if len(shadow)!=1 or not shadow[0].startswith('!'): fail('Local password is not locked.')
    for p in (HB,KEYDIR,AUTHKEY,SHELL,RULE,HB/'.managed'):
        st=p.lstat()
        if p.is_symlink() or st.st_uid!=0 or st.st_mode & 0o022: fail(f'Unsafe ownership or permissions: {p}')
    if not AUTHKEY.read_text().startswith(f'from="{src}",restrict,command="pveups-receiver" ssh-ed25519 '): fail('Unexpected authorized key policy.')
    if len(AUTHKEY.read_text().splitlines())!=1 or (KEYDIR/'authorized_keys2').exists(): fail('Unexpected additional authorized keys.')
    run(['visudo','-c'])
    listing=capture(['sudo','-l','-U',HOST]); say(listing)
    commands=listing.split('may run the following commands',1)
    if len(commands)!=2 or commands[1].split(':',1)[-1].strip()!='(root) NOPASSWD: /usr/bin/systemctl poweroff': fail('Unexpected effective sudo permissions; refusing setup.')
    capture(['sudo','-l','-U',HOST,'--','/usr/bin/systemctl','poweroff'])
    for cmd in (['/usr/bin/systemctl','reboot'],['/usr/bin/systemctl','poweroff','--force'],['/bin/sh'],['/usr/bin/pvecm','expected','1']):
        if sp.run(['sudo','-l','-U',HOST,'--',*cmd],stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode==0: fail('Unexpected sudo authorization.')

def host_setup(src=None, key=None):
    root(); host_only(); os.environ['LC_ALL']='C'
    for c in ('sudo','visudo','sshd','ssh-keygen','systemctl'):
        import shutil
        if not shutil.which(c): fail(f'Missing {c}; install/review manually. No packages installed on Proxmox.')
    run(['sshd','-t']); run(['visudo','-c']); run(['systemctl','is-active','--quiet','ssh.service'])
    src=ip(src or prompt('PVEUPS VM management source IPv4')); key=keyline(key or prompt('Paste VM public key'))
    hostkey=keyline(Path('/etc/ssh/ssh_host_ed25519_key.pub').read_text())
    if (HB/'.managed').is_file() and not MATCH.exists() and not MATCH.is_symlink():
        # A repeated enrollment is accepted only if it is precisely the existing managed installation.
        if (HB/'.managed').read_text().strip()!=src or AUTHKEY.read_text()!=f'from="{src}",restrict,command="pveups-receiver" {key}\n' or SHELL.read_text()!=RECEIVER or RULE.read_text()!='pveups ALL=(root) NOPASSWD: /usr/bin/systemctl poweroff\n':
            fail('Existing enrollment differs; remove using the original saved script before reenrolling.')
        host_verify(src)
        say('Existing matching lab enrollment verified. HOST public key:'); say(hostkey)
        return
    for p in (HB,SHELL,RULE,MATCH):
        if p.exists() or p.is_symlink(): fail(f'Existing {p}; refusing to overwrite. If installed with v0.2.0, remove with that version first.')
    try: pwd.getpwnam(HOST); fail('Existing account; refusing to modify it.')
    except KeyError: pass
    # Preflight checks again after account creation to account for Match User/Group rules.
    if not yes('Create local restricted account and sudo rule (no SSH reload or config edits)?',True): return
    made_user=False; made_home=False
    try:
        ARM.unlink(missing_ok=True); HB.mkdir(mode=0o755); made_home=True; HB.chmod(0o755)
        KEYDIR.mkdir(mode=0o755); KEYDIR.chmod(0o755)
        put(HB/'.managed',src+'\n',0o600)
        put(SHELL,RECEIVER,0o755); run(['useradd','--system','--user-group','--no-create-home','--home-dir',HB,'--shell',SHELL,HOST]); made_user=True
        run(['passwd','-l',HOST]); put(AUTHKEY,f'from="{src}",restrict,command="pveups-receiver" {key}\n',0o644)
        verify_ssh_policy(capture(['sshd','-T','-C',f'user={HOST},host={src},addr={src}']).splitlines())
        put(RULE,'pveups ALL=(root) NOPASSWD: /usr/bin/systemctl poweroff\n',0o440)
        host_verify(src)
    except BaseException:
        for p in (RULE,SHELL,AUTHKEY,HB/'.managed'): p.unlink(missing_ok=True)
        if made_user: sp.run(['userdel',HOST],check=False)
        if made_home:
            if KEYDIR.exists(): KEYDIR.rmdir()
            HB.rmdir()
        raise
    say('LAB RECEIVER: live shutdown requests are rejected. SSH daemon configuration unchanged.\nCopy this HOST public key from the trusted console:'); say(hostkey)

def host_remove():
    root(); host_only()
    if MATCH.exists() or (HB/'authorized_keys').exists(): fail('Old host installation detected; use its original installer to remove it.')
    if not (HB/'.managed').is_file(): fail('No managed host installation.')
    if not yes('Remove dedicated PVEUPS account and rules?',False): return
    ARM.unlink(missing_ok=True); AUTHKEY.unlink(missing_ok=True); RULE.unlink(missing_ok=True)
    run(['visudo','-c']); run(['userdel',HOST]); SHELL.unlink(missing_ok=True); (HB/'.managed').unlink(); KEYDIR.rmdir(); HB.rmdir()

def enrollment_text(target, src, key):
    # Embed only the host-side prerequisites, setup, validation and removal.
    header = '''import os, pwd, re, ipaddress, subprocess as sp, sys, tempfile
from pathlib import Path
HOST='pveups'
HB=Path('/var/lib/pveups-host')
SHELL=Path('/usr/local/libexec/pveups-receiver')
RULE=Path('/etc/sudoers.d/pveups')
MATCH=Path('/etc/ssh/sshd_config.d/00-pveups.conf')
KEYDIR=HB/'.ssh'
AUTHKEY=KEYDIR/'authorized_keys'
ARM=Path('/run/pveups-host-armed')
'''
    header += 'RECEIVER='+repr(RECEIVER)+'\n'
    header += 'TARGET, SOURCE, PUBLIC_KEY = '+repr((target,src,key))+'\n'
    for fn in (run,capture,say,fail,root,host_only,prompt,yes,ip,keyline,put,verify_ssh_policy,host_verify,host_setup,host_remove):
        header += '\n'+inspect.getsource(fn)+'\n'
    header += '''
if __name__=='__main__':
    try:
        root(); host_only()
        if sys.argv[1:]==['--remove']:
            if not (HB/'.managed').is_file() or (HB/'.managed').read_text().strip()!=SOURCE or AUTHKEY.read_text()!=f'from="{SOURCE}",restrict,command="pveups-receiver" {PUBLIC_KEY}\\n':
                fail('Enrollment does not match this script; refusing removal.')
            host_remove()
        elif not sys.argv[1:]:
            addresses=[line.split()[3].split('/')[0] for line in capture(['ip','-4','-o','addr','show']).splitlines() if len(line.split())>=4]
            if TARGET not in addresses: fail('Wrong Proxmox node: target IP not assigned locally.')
            say('PVEUPS lab enrollment: '+TARGET+' from '+SOURCE)
            host_setup(SOURCE,PUBLIC_KEY)
        else: fail('Usage: enrollment script [--remove]')
    except (RuntimeError,ValueError,KeyError,OSError,sp.SubprocessError) as e:
        print('ERROR:',str(e),file=sys.stderr); sys.exit(1)
'''
    return "#!/bin/bash\nset -Eeuo pipefail\numask 077\nexport PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C\nclear 2>/dev/null || true\nif [[ $EUID != 0 ]]; then\n  command -v sudo >/dev/null || { echo 'sudo required; no packages installed'; exit 1; }\n  sudo -v\nfi\ncommand -v python3 >/dev/null || { echo 'Python 3 required; no packages installed'; exit 1; }\nwork=$(mktemp -d)\ntrap 'rm -rf -- \"$work\"' EXIT\ncat > \"$work/enroll.py\" <<'PVEUPS_HOST_PY'\n"+header+"PVEUPS_HOST_PY\nif [[ $EUID == 0 ]]; then\n  /usr/bin/python3 -I \"$work/enroll.py\" \"$@\" </dev/tty\nelse\n  sudo -- /usr/bin/python3 -I \"$work/enroll.py\" \"$@\" </dev/tty\nfi\n"

def vm_enroll(addr):
    root(); vm_only(); admin=administrator(); addr=ip(addr)
    if not (CFG/'.managed').is_file(): fail('Run vm-init first.')
    vm_key(addr)
    route=json.loads(capture(['ip','-j','-4','route','get',addr]))
    if len(route)!=1: fail('Ambiguous route to node.')
    src=ip(route[0].get('prefsrc') or route[0].get('src') or '')
    key=keyline(capture(['ssh-keygen','-y','-f',keypath(addr)]))
    payload=enrollment_text(addr,src,key)
    dest=save_enrollment(admin,addr,payload)
    say('Enrollment script saved: '+dest)
    say('Copy the entire block below to the intended Proxmox console (root or sudo administrator). Save the enrollment file for removal.')
    say("bash <<'PVEUPS_HOST_SCRIPT'\n"+payload+"PVEUPS_HOST_SCRIPT")

def vm_config(enroll=False):
    root(); vm_only()
    if not (CFG/'.managed').exists(): fail('Run vm-init first.')
    if sp.run(['systemctl','is-active','--quiet','pveups-firewall.service']).returncode==0: fail('Disarm and run vm-firewall-off before reconfiguring.')
    RUN.unlink(missing_ok=True); run(['systemctl','stop','pveups.service'])
    if (CFG/'config.json').exists() and not yes('Replace existing configuration? Monitoring will remain stopped.',False): return False
    c={'ups':[],'nodes':[]}
    for i in range(number(prompt('Number of UPS units',1),1,16)):
        a=ip(prompt(f'UPS {i+1} IP')); v=prompt('SNMP version (3 or 2c)','3'); u={'ip':a,'version':v}
        if v=='3':
            u.update(user=secret('SNMP security name'),auth=prompt('Auth algorithm (SHA or SHA-256)','SHA'),authpass=secret('Authentication passphrase',8),privpass=secret('AES privacy passphrase',8))
        elif v=='2c':
            say('WARNING: SNMP v2c is plaintext; use read-only credentials and isolated VLAN.'); u['community']=secret('Read-only community')
        else: fail('Unsupported SNMP version.')
        c['ups'].append(u)
    for i in range(number(prompt('Number of Proxmox nodes',1),1,32)):
        a=ip(prompt(f'Node {i+1} IP'))
        if enroll:
            vm_enroll(a)
            say('Run the generated block on that Proxmox node, then return here with its verified host public key.')
        if not keypath(a).is_file(): fail(f'Generate key first: vm-enroll {a}; run the generated script on that node.')
        c['nodes'].append({'ip':a,'local':yes('Is this the physical node hosting this PVEUPS VM?',i==0 and not c['nodes']), 'hostkey':keyline(prompt('Paste HOST public key (from trusted console)'))})
    c.update(poll=number(prompt('Poll interval seconds',5),5,60),charge=number(prompt('Battery percent threshold',30),1,100),runtime=number(prompt('Runtime minutes threshold',10),1,120),confirm=number(prompt('Consecutive threshold readings',3),2,10),loss_timeout=number(prompt('Shutdown after confirmed outage + communication loss, seconds (0=disabled)',0),0,3600))
    validate(c)
    if not any(n['local'] for n in c['nodes']): say('No hosting node marked: ensure this VM is hosted outside protected nodes.')
    put(CFG/'known_hosts',''.join(n['ip']+' '+n['hostkey']+'\n' for n in c['nodes']),0o640,group())
    put(CFG/'config.json',json.dumps(c,indent=2)+'\n',0o640,group()); (STATE/'incident.json').unlink(missing_ok=True)
    say('Saved; monitor remains stopped and disarmed. ANY UPS critical -> entire cluster.')
    return True

def snmp(u, oids, numeric=True):
    with tempfile.TemporaryDirectory(prefix='pveups-snmp-') as d:
        conf=Path(d)/'snmp.conf'
        if u['version']=='3':
            lines={'defVersion':'3','defSecurityName':u['user'],'defSecurityLevel':'authPriv','defAuthType':u['auth'],'defAuthPassphrase':u['authpass'],'defPrivType':'AES','defPrivPassphrase':u['privpass']}
        else: lines={'defVersion':'2c','defCommunity':u['community']}
        conf.write_text(''.join(k+' '+v+'\n' for k,v in lines.items())); conf.chmod(0o600)
        env={'PATH':'/usr/bin:/bin','LC_ALL':'C','HOME':d,'SNMPCONFPATH':d,'SNMP_PERSISTENT_DIR':d,'MIBS':''}
        result=sp.run(['/usr/bin/snmpget','-v',u['version'],'-Oqve','-t','2','-r','1','udp:'+u['ip']+':161',*oids],text=True,capture_output=True,timeout=8,env=env)
        if result.returncode: fail('SNMP request failed (check credentials, ACL, routing and MIB support).')
        out=result.stdout.strip().splitlines()
        if len(out)!=len(oids) or any('No Such' in x for x in out): fail('Incomplete UPS MIB response.')
        if numeric:
            if not all(re.fullmatch(r'[0-9]+',x.strip()) for x in out): fail('Unexpected non-integer UPS value.')
            return [int(x) for x in out]
        return out

def read_ups(u):
    r=dict(zip(OIDS,snmp(u,[PREFIX+s+'.0' for s in OIDS.values()])))
    return validate_reading(r)
def validate_reading(r):
    if r['battery_status'] not in (1,2,3,4) or r['source'] not in (1,2,3,4,5,6,7) or not 0<=r['charge']<=100 or not 0<=r['runtime']<=10080 or r['seconds']<0: fail('Invalid UPS reading.')
    if r['source']==1: fail('Unknown UPS output source.')
    if r['source']==3 and r['seconds']>0: fail('Inconsistent utility-power reading.')
    return r

def ssh(n, command):
    a=n['ip']; args=['/usr/bin/ssh','-F','/dev/null','-T','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o','StrictHostKeyChecking=yes','-o','GlobalKnownHostsFile=/dev/null','-o',f'UserKnownHostsFile={CFG}/known_hosts','-o','HostKeyAlgorithms=ssh-ed25519','-o','UpdateHostKeys=no','-o','ClearAllForwardings=yes','-o','ConnectTimeout=4','-o','ConnectionAttempts=1','-o','LogLevel=ERROR','-i',str(keypath(a)),HOST+'@'+a,command]
    try:
        p=sp.run(args,text=True,capture_output=True,timeout=8); return p.returncode,p.stdout.strip()
    except (sp.TimeoutExpired,OSError): return 255,''

def parallel(items, fn):
    if not items: return []
    with cf.ThreadPoolExecutor(max_workers=len(items)) as ex:
        return list(ex.map(fn,items))
def check_node(n):
    code,out=ssh(n,'check'); return code==0 and out=='PVEUPS_CHECK_SAFE',out

def vm_test():
    c=load(); errors=0
    for u in c['ups']:
        try:
            r=read_ups(u); say(f"UPS {u['ip']}: {json.dumps(r)}")
            try: say('  Identification: '+repr(snmp(u,[PREFIX+'1.1.0',PREFIX+'1.2.0'],False)))
            except Exception: say('  Optional identification unavailable.')
        except Exception as e: say(f"UPS {u['ip']}: FAIL {e}"); errors+=1
    for n in c['nodes']:
        ok,out=check_node(n); say(f"Node {n['ip']} check: {out or 'NO ACK'}")
        if not ok: errors+=1; continue
        code,reply=ssh(n,'shutdown'); passed=code==0 and reply=='PVEUPS_ACK_DRY_RUN'; say('  shutdown (always dry-run): '+('ACK' if passed else 'FAIL')); errors+=not passed
        for command in ('id','reboot','shutdown --force','pvecm expected 1','shutdown-live',''):
            code,reply=ssh(n,command); passed=code==126 and reply=='PVEUPS_REJECTED'; say(f'  {command or "shell"}: '+('REJECTED' if passed else 'FAIL')); errors+=not passed
    if errors: fail(f'{errors} diagnostic failures; do not arm.')
    say('PASS: all configured UPS readings and restricted SSH checks. The shutdown test request was acknowledged without a poweroff.')

def evaluate(c, history, addr, r, now):
    h=history.setdefault(addr,{'battery_count':0,'threshold_count':0,'last_battery':None,'confirmed':False})
    if r is None:
        h['threshold_count']=0; h['battery_count']=0
        last=h['last_battery']; elapsed=now-last if last is not None else -1
        return bool(c['loss_timeout'] and h['confirmed'] and elapsed>=c['loss_timeout']), 'communication lost during confirmed outage'
    on=r['source']==5
    if not on:
        # Other sources (bypass, booster, reducer, off) do not establish battery outage.
        h.update(battery_count=0,threshold_count=0,last_battery=None,confirmed=False)
        return False,'not on battery'
    h['battery_count']+=1; h['last_battery']=now
    if h['battery_count']>=2: h['confirmed']=True
    if r['battery_status'] in (3,4): return True,'UPS reports low/depleted battery while on battery'
    critical=r['charge']<=c['charge'] or r['runtime']<=c['runtime']
    h['threshold_count']=h['threshold_count']+1 if critical else 0
    return h['threshold_count']>=c['confirm'],'battery charge/runtime threshold'

def dispatch(c,live,send=ssh):
    if live: fail('Live dispatch is disabled in this lab version.')
    def target(n):
        command='shutdown'
        expected={'PVEUPS_ACK_DRY_RUN'}
        for i in range(3):
            rc,out=send(n,command)
            if rc==0 and out in expected: return n['ip'],'ACK',i+1
            if i<2: time.sleep(1)
        return n['ip'],'UNCONFIRMED',3
    results=parallel([n for n in c['nodes'] if not n['local']],target)
    # Hosting node must be last. Remote retries are bounded (~26 sec total, concurrent).
    results+=parallel([n for n in c['nodes'] if n['local']],target)
    return results

def read_state():
    p=STATE/'incident.json'
    if not p.exists(): return {'history':{},'sent':None}
    s=json.loads(p.read_text());
    if not isinstance(s.get('history'),dict) or 'sent' not in s: fail('Invalid incident state; inspect before restarting.')
    return s

def save_state(s):
    p=STATE/'incident.json'; fd,tmp=tempfile.mkstemp(dir=STATE,prefix='.incident-')
    try:
        with os.fdopen(fd,'w') as f: json.dump(s,f); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def monitor():
    c=load(); s=read_state(); LOG.info('PVEUPS %s started; ANY policy; dry run only',VERSION)
    def poll(u):
        try: return u['ip'],read_ups(u)
        except Exception as e: LOG.warning('UPS %s: %s',u['ip'],e); return u['ip'],None
    while True:
        start=time.monotonic(); readings=parallel(c['ups'],poll); now=time.time(); reasons=[]
        for addr,r in readings:
            if r is not None: LOG.info('UPS %s %s',addr,r)
            trip,reason=evaluate(c,s['history'],addr,r,now)
            if trip: reasons.append(addr+' '+reason)
        # Only a complete normal-utility reading set resets an incident latch.
        if all(r is not None and r['source']==3 for _,r in readings): s['sent']=None
        save_state(s)
        mode='dry'
        if reasons and s['sent'] is None:
            LOG.warning('Threshold triggered (%s): %s',mode,'; '.join(reasons))
            results=dispatch(c,False)
            for result in results: LOG.warning('Dispatch %s %s attempts=%s',*result)
            s['sent']={'mode':mode,'results':results,'at':now}; save_state(s)
        time.sleep(max(0,c['poll']-(time.monotonic()-start)))

def firewall_text(c):
    u=', '.join(x['ip'] for x in c['ups']); n=', '.join(x['ip'] for x in c['nodes'])
    return f'''table inet pveups_guard {{
 chain input {{ type filter hook input priority 0; policy drop;
  iifname "lo" accept
  ip protocol udp udp sport 67 udp dport 68 accept
  ip saddr {{ {u} }} udp sport 161 ct state established accept
  ip saddr {{ {n} }} tcp sport 22 ct state established accept
  ip protocol icmp ct state established,related accept
 }}
 chain output {{ type filter hook output priority 0; policy drop;
  oifname "lo" accept
  ip protocol udp udp sport 68 udp dport 67 accept
  ip daddr {{ {u} }} udp dport 161 accept
  ip daddr {{ {n} }} tcp dport 22 accept
  ip daddr {{ {n}, {u} }} icmp type echo-request accept
 }}
 chain forward {{ type filter hook forward priority 0; policy drop; }}
}}
'''
def firewall_apply():
    root(); vm_only(); c=load(); prefix=''
    disable_forwarding()
    if sp.run(['nft','list','table','inet','pveups_guard'],stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode==0: prefix='delete table inet pveups_guard\n'
    text=prefix+firewall_text(c); run(['nft','-c','-f','-'],input=text); run(['nft','-f','-'],input=text)

def admin_as_monitor(args):
    root(); vm_only(); run(['runuser','-u',MON,'--','/usr/bin/python3',APP,*args])
def firewall_on():
    root(); vm_only(); load()
    if not yes('Apply VM-only default-deny firewall (use VM console; blocks inbound SSH and internet)?',False): return False
    run(['systemctl','restart','pveups-firewall.service'])
    run(['systemctl','enable','pveups-firewall.service'])
    say('Firewall enabled. Run vm-test again.')
    return True

def vm_start():
    root(); vm_only(); load()
    if RUN.exists(): fail('Unexpected legacy arming marker; run vm-disarm.')
    run(['systemctl','is-active','--quiet','pveups-firewall.service'])
    run(['nft','list','table','inet','pveups_guard'],stdout=sp.DEVNULL)
    admin_as_monitor(['test-internal'])
    run(['systemctl','enable','--now','pveups.service'])
    say('Dry-run monitoring enabled; existing incident state preserved.')

def workflow(source):
    root(); vm_only(); administrator()
    if not vm_init(source): return
    if not yes('Configure UPS units and enroll Proxmox nodes now?',True): return
    if not vm_config(enroll=True): return
    admin_as_monitor(['test-internal'])
    if firewall_on():
        admin_as_monitor(['test-internal'])
        if yes('Start dry-run monitoring now?',True): vm_start()
    else: say('Monitoring remains stopped; enable the firewall from the VM console before starting.')

def selftest():
    import unittest
    from unittest.mock import patch
    import threading
    class Tests(unittest.TestCase):
        def setUp(self):
            self.c={'charge':30,'runtime':10,'confirm':3,'loss_timeout':0,'nodes':[{'ip':'10.0.0.1','local':True},{'ip':'10.0.0.2','local':False},{'ip':'10.0.0.3','local':False}]}
            self.h={}
        def reading(self,**kw):
            return dict({'source':5,'battery_status':2,'charge':70,'runtime':40,'seconds':30},**kw)
        def tick(self,r,t=100): return evaluate(self.c,self.h,'10.0.0.4',r,t)[0]
        def test_normal_low_charge(self): self.assertFalse(self.tick(self.reading(source=3,charge=1,seconds=0)))
        def test_short_outage(self):
            self.assertFalse(self.tick(self.reading(charge=20))); self.assertFalse(self.tick(self.reading(source=3,seconds=0))); self.assertFalse(self.tick(self.reading(charge=20)))
        def test_charge_threshold(self): self.assertEqual([self.tick(self.reading(charge=30)) for _ in range(3)],[False,False,True])
        def test_runtime_threshold(self): self.assertEqual([self.tick(self.reading(runtime=10)) for _ in range(3)],[False,False,True])
        def test_emergency(self): self.assertTrue(self.tick(self.reading(battery_status=3)))
        def test_depleted_utility(self): self.assertFalse(self.tick(self.reading(source=3,battery_status=4,seconds=0)))
        def test_loss_default(self):
            self.tick(self.reading()); self.tick(self.reading()); self.assertFalse(self.tick(None,10000))
        def test_loss_confirmed(self):
            self.c['loss_timeout']=60; self.tick(self.reading(),100); self.tick(self.reading(),105); self.assertFalse(self.tick(None,164)); self.assertTrue(self.tick(None,165))
        def test_loss_unconfirmed(self):
            self.c['loss_timeout']=60; self.tick(self.reading()); self.assertFalse(self.tick(None,1000))
        def test_loss_resets_threshold(self):
            self.tick(self.reading(charge=30)); self.tick(self.reading(charge=30)); self.tick(None); self.assertFalse(self.tick(self.reading(charge=30)))
        def test_normal_resets_outage(self):
            self.c['loss_timeout']=60; self.tick(self.reading()); self.tick(self.reading()); self.tick(self.reading(source=3,seconds=0)); self.assertFalse(self.tick(None,1000))
        def test_invalid_readings(self):
            for change in ({'charge':101},{'runtime':-1},{'source':1},{'battery_status':0},{'source':3,'seconds':50}):
                with self.assertRaises(RuntimeError): validate_reading(self.reading(**change))
        def test_parallel_local_last(self):
            barrier=threading.Barrier(2); done=[]; lock=threading.Lock()
            def send(n,cmd):
                self.assertEqual(cmd,'shutdown');
                if not n['local']: barrier.wait(2)
                else: self.assertEqual(len(done),2)
                with lock: done.append(n['ip'])
                return 0,'PVEUPS_ACK_DRY_RUN'
            self.assertTrue(all(x[1]=='ACK' for x in dispatch(self.c,False,send))); self.assertEqual(done[-1],'10.0.0.1')
        def test_live_dispatch_disabled(self):
            with self.assertRaises(RuntimeError):
                dispatch(self.c,True,lambda *a: self.fail('SSH must not run'))
        def test_retry_no_ack(self):
            with patch('time.sleep'):
                r=dispatch(self.c,False,lambda n,cmd:(255,''))
            self.assertEqual([x[1:] for x in r],[('UNCONFIRMED',3)]*3)
        def test_admin_identity(self):
            from types import SimpleNamespace
            u=SimpleNamespace(pw_name='admin-test',pw_dir='/home/admin-test')
            with patch('__main__.root'), patch('pwd.getpwuid',return_value=u), patch.dict(os.environ,{'SUDO_UID':'1234','SUDO_USER':'admin-test'},clear=True):
                self.assertEqual(administrator(),u)
                with patch.dict(os.environ,{'SUDO_UID':'0'}):
                    with self.assertRaises(RuntimeError): administrator()
                with patch.dict(os.environ,{'SUDO_USER':'wrong'}):
                    with self.assertRaises(RuntimeError): administrator()
            with patch('__main__.root'), patch.dict(os.environ,{},clear=True):
                with self.assertRaises(RuntimeError): administrator()
        def test_enrollment_save(self):
            with tempfile.TemporaryDirectory() as d:
                args=[sys.executable,'-I','-c',SAVE_ENROLL,d,'pveups-enroll-test.sh']
                path=Path(capture(args,input='test payload'))
                self.assertEqual(path.read_text(),'test payload')
                self.assertEqual(path.stat().st_mode & 0o777,0o700)
                self.assertEqual(path.parent.stat().st_mode & 0o777,0o700)
                self.assertEqual(capture(args,input='test payload'),str(path))
                with self.assertRaises(sp.CalledProcessError): capture(args,input='different')
                self.assertEqual(path.read_text(),'test payload')
                path.unlink(); path.symlink_to(Path(d)/'other')
                with self.assertRaises(sp.CalledProcessError): capture(args,input='test payload')
        def test_dependencies_automatic(self):
            from unittest.mock import call
            with patch('__main__.run') as runner, patch('builtins.input',side_effect=AssertionError('Unexpected dependency prompt')), patch('__main__.say') as output:
                install_dependencies()
                self.assertEqual(runner.call_args_list,[call(['apt-get','update']),call(['apt-get','install','-y','--no-install-recommends','python3','openssh-client','snmp','nftables'])])
                for package in ('python3','openssh-client','snmp','nftables'):
                    self.assertTrue(any(package in str(c) for c in output.call_args_list))
        def test_firewall_dependency(self):
            self.assertIn('BindsTo=pveups-firewall.service',SERVICE)
            self.assertIn('net.ipv4.ip_forward = 0',FORWARD_TEXT)
            self.assertIn('net.ipv6.conf.all.forwarding = 0',FORWARD_TEXT)
        def test_wrong_ack(self):
            with patch('time.sleep'):
                r=dispatch(self.c,False,lambda n,cmd:(0,'PVEUPS_ACK_QUEUED'))
            self.assertTrue(all(x[1]=='UNCONFIRMED' for x in r))
        def test_receiver(self):
            with tempfile.TemporaryDirectory() as d:
                d=Path(d); log=d/'log'; sudo=d/'sudo'; logger=d/'logger'; arm=d/'arm'; shell=d/'receiver'
                sudo.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> '+shlex.quote(str(log))+'\nexit 0\n'); sudo.chmod(0o700)
                logger.write_text('#!/bin/sh\nexit 0\n'); logger.chmod(0o700)
                shell.write_text(RECEIVER.replace('/usr/bin/sudo',str(sudo)).replace('/usr/bin/logger',str(logger)).replace('/run/pveups-host-armed',str(arm))); shell.chmod(0o700)
                run(['/bin/sh','-n',shell]);
                def req(cmd): return sp.run([str(shell),'-c','pveups-receiver'],env=dict(os.environ,SSH_ORIGINAL_COMMAND=cmd),text=True,capture_output=True)
                for cmd in ('id','reboot','shutdown --force','pvecm expected 1','shutdown; id',''):
                    self.assertEqual(req(cmd).returncode,126)
                self.assertFalse(log.exists()); self.assertEqual(req('check').stdout.strip(),'PVEUPS_CHECK_SAFE'); self.assertEqual(req('shutdown-live').returncode,126); arm.touch()
                self.assertEqual(req('shutdown').stdout.strip(),'PVEUPS_ACK_DRY_RUN'); self.assertEqual(req('check').stdout.strip(),'PVEUPS_CHECK_SAFE'); self.assertEqual(req('shutdown-live').returncode,126); self.assertTrue(all('-l' in x for x in log.read_text().splitlines()))
        def test_enrollment_payload(self):
            payload=enrollment_text('10.0.0.1','10.0.0.2','ssh-ed25519 TESTKEY')
            self.assertIn('10.0.0.1',payload); self.assertIn('10.0.0.2',payload); self.assertIn('ssh-ed25519 TESTKEY',payload)
            self.assertIn('sudo -v',payload); self.assertIn('sudo -- /usr/bin/python3 -I',payload)
            self.assertNotIn('def monitor(',payload); self.assertNotIn('def arm_host(',payload); self.assertNotIn('apt-get',payload)
            self.assertNotIn('/usr/bin/sudo -n -- /usr/bin/systemctl poweroff',payload)
            run(['/bin/bash','-n'],input=payload)
            compile(payload.split("<<'PVEUPS_HOST_PY'\n",1)[1].split('\nPVEUPS_HOST_PY',1)[0],'enroll.py','exec')
        def ssh_policy(self):
            return ['pubkeyauthentication yes','kbdinteractiveauthentication no','hostbasedauthentication no','gssapiauthentication no','authorizedkeyscommand none','trustedusercakeys none','forcecommand none','permituserenvironment no','strictmodes yes','usepam yes','permittunnel no','authenticationmethods any','authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2','acceptenv LANG LC_*']
        def test_minimal_ssh_policy(self): verify_ssh_policy(self.ssh_policy())
        def test_minimal_ssh_policy_rejects_alternate_auth(self):
            for entry in ('authorizedkeyscommand /bin/true','trustedusercakeys /etc/ca','gssapiauthentication yes','kbdinteractiveauthentication yes','hostbasedauthentication yes','authorizedkeysfile /etc/ssh/shared_keys','acceptenv PATH'):
                with self.assertRaises(RuntimeError): verify_ssh_policy(self.ssh_policy()+[entry])
        def test_minimal_ssh_policy_rejects_forced_command(self):
            with self.assertRaises(RuntimeError): verify_ssh_policy(self.ssh_policy()+['forcecommand internal-sftp'])
        def test_firewall_targets(self):
            txt=firewall_text(dict(self.c,ups=[{'ip':'10.0.0.4'}])); self.assertIn('policy drop',txt); self.assertIn('udp dport 161',txt); self.assertIn('tcp dport 22',txt); self.assertNotIn('flush ruleset',txt)
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    if not result.wasSuccessful(): sys.exit(1)


def main():
    logging.basicConfig(level=logging.INFO,format='%(asctime)s %(levelname)s %(message)s')
    cmd=sys.argv[1] if len(sys.argv)>1 else 'help'; args=sys.argv[2:]
    if cmd=='self-test': selftest()
    elif cmd=='install': workflow(__file__)
    elif cmd=='vm-init': vm_init(__file__)
    elif cmd=='vm-key': vm_key(args[0])
    elif cmd=='vm-enroll': vm_enroll(args[0])
    elif cmd=='host-setup': fail('Use vm-enroll NODE_IP on the VM and run its generated host script.')
    elif cmd=='host-remove': fail('Use the saved enrollment script --remove on the host.')
    elif cmd=='host-arm': fail('Host arming is disabled in v0.2.3; lab receiver cannot power off.')
    elif cmd=='host-disarm': fail('No arming in v0.2.3; use the enrollment script to remove.')
    elif cmd=='vm-config': vm_config()
    elif cmd=='vm-test': admin_as_monitor(['test-internal'])
    elif cmd=='test-internal': vm_test()
    elif cmd=='incident-status-internal': say('Incident: '+json.dumps(read_state().get('sent')))
    elif cmd=='monitor': monitor()
    elif cmd=='vm-simulate': admin_as_monitor(['simulate-internal'])
    elif cmd=='simulate-internal':
        c=load(); say('Simulated threshold reached; sending the always-dry-run shutdown request (never poweroff).'); results=dispatch(c,False); [say(str(x)) for x in results];
        if any(x[1]!='ACK' for x in results): fail('Simulation failed.')
    elif cmd=='vm-start': vm_start()
    elif cmd=='vm-arm': fail('Live VM arming is intentionally disabled in this minimal-host lab revision pending physical SSH and UPS validation.')
    elif cmd=='vm-disarm': root(); vm_only(); RUN.unlink(missing_ok=True); run(['systemctl','disable','--now','pveups.service']); say('VM disarmed and monitor stopped.')
    elif cmd=='vm-status':
        root(); vm_only(); c=load(); say('Mode: DRY RUN ONLY'); say('UPS: '+', '.join(u['ip'] for u in c['ups'])); say('Nodes: '+', '.join(n['ip'] for n in c['nodes'])); admin_as_monitor(['incident-status-internal']); sp.run(['systemctl','status','pveups.service','pveups-firewall.service','--no-pager'],check=False)
    elif cmd=='vm-firewall-on': firewall_on()
    elif cmd=='vm-firewall-off':
        root(); vm_only(); RUN.unlink(missing_ok=True); run(['systemctl','disable','--now','pveups.service']); run(['systemctl','disable','--now','pveups-firewall.service']);
        if sp.run(['nft','list','table','inet','pveups_guard'],stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode==0: run(['nft','delete','table','inet','pveups_guard'])
        say('Only PVEUPS firewall table removed; monitor stopped.')
    elif cmd=='firewall-apply': firewall_apply()
    else: say('PVEUPS '+VERSION+'\nVM: install | vm-init | vm-enroll NODE_IP | vm-key NODE_IP | vm-config | vm-test | vm-simulate | vm-start | vm-status | vm-firewall-on | vm-firewall-off | vm-arm | vm-disarm\nHost: generated enrollment script [--remove]\nDry run only. All live commands disabled.')
if __name__=='__main__':
    try: main()
    except (RuntimeError,ValueError,KeyError,IndexError,OSError,sp.SubprocessError) as e:
        # Avoid dumping command output (potentially sensitive).
        print('ERROR:',str(e),file=sys.stderr); sys.exit(1)
PVEUPS_PYTHON_EOF
if (( privileged )); then
  sudo -- /usr/bin/python3 -I "$work/pveups.py" "$mode" "${@:2}"
else
  /usr/bin/python3 -I "$work/pveups.py" "$@"
fi
