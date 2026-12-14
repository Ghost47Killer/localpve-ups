#!/bin/bash
# One fresh-install entrypoint for PVEUPS 0.5.4; no intermediate system upgrades.
clear 2>/dev/null || true
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
mode=${1:-install}
if [[ "$mode" == install ]]; then echo 'Archive fixture only. Use pveups-install.sh.' >&2; exit 1; fi
case "$mode" in
  install|--self-test|--build-only) ;;
  --help|-h|help) echo 'Usage: bash pveups-install.sh [install|--self-test|--build-only]'; exit 0 ;;
  *) echo 'Unknown installer action.' >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || exit 2
if [[ "$mode" == install ]]; then
    [[ $EUID != 0 && ! -e /usr/bin/pveversion ]] && systemd-detect-virt --vm --quiet || { echo 'Run as a normal administrator on a fresh dedicated Debian VM, never Proxmox.' >&2; exit 1; }
    sudo -v
    for p in /etc/pveups /etc/pveups-web /var/lib/pveups /usr/local/libexec/pveups.py /usr/local/libexec/pveups-web.py; do
        if sudo test -e "$p" || sudo test -L "$p"; then echo "Existing PVEUPS files: $p. Use the updater instead." >&2; exit 1; fi
    done
    if ! command -v python3 >/dev/null || ! command -v openssl >/dev/null || ! command -v curl >/dev/null || [[ ! -r /etc/ssl/certs/ca-certificates.crt ]]; then
        sudo apt-get update
        sudo apt-get install -y --no-install-recommends python3 openssl curl ca-certificates
    fi
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/source" "$work/build"
source="$work/source"
cat > "$work/pinned-sha256" <<'PVEUPS_SOURCE_HASHES'
f4dd53888fb411ad4bcb082226bb1d24f6774688845d6bdbe357d502aa56313b  archive/pveups-update-v0.5.4.sh
63d1972388516f2f997c9ba4d76f5fca3e95bbe6b281a8bd2acacc70f9f1835e  updates/pveups-local-update-v0.5.4.sh
9149076e7f198279f813e18ed5a4c7105c0035283a2290659f3ceb4f53e31e06  updates/pveups-local-update-v0.5.3.sh
d538153cd0dddf44441f16900610dbc31ce34325a3a90cf2d2e0315d618c1925  updates/pveups-local-update-v0.5.2.sh
63153f53c394aba3dabd0ec43e3d502fd4f2929a8464354534c416aad8f7f6bf  updates/pveups-local-update-v0.5.1.sh
cc4b27140c8c573a88d3cef42259291b63b63686b7f39b598040984e56b0f755  updates/pveups-local-update-v0.5.0.sh
d43b7ae86cf160c7475f157f80c017e101bdf957b3f177559630fc54b0b8c422  updates/pveups-local-update-v0.4.10.sh
5662901ad9e046fcf11aa437a22f50c0ba0fceed0d79628a211b62f927393257  updates/pveups-local-update-v0.4.9.sh
daa6322314577a5fd98dee0f139240b5e8450aaa34573ddd58a3d3ab6dac0eea  updates/pveups-local-update-v0.4.8.sh
9bb2c02a1c10e6f46303fe5c234f23aa287c4c340695923cfae2acf6a20ce39a  updates/pveups-local-update-v0.4.7.sh
2691f32d397f1990b0297a3635638e470b2805506b7ad980fc17b183bbb9645e  updates/pveups-local-update-v0.4.6.sh
9a5de86d36eb05725f00b9f5fce0005d90cc731cd491896b08f851182541df15  updates/pveups-local-update-v0.4.5.sh
76280d013a763dc15c1207f001c565ed3b345f63cd8d2a976d653c73fdc40271  updates/pveups-local-update-v0.4.4.sh
3ad54a22f384d95ee92e7385288e519e44bf197f5e7bcf5a8822af96bfc24c84  updates/pveups-local-update-v0.4.3.sh
e2a61e74e010c6c1ce7a1b66f25334dadb60cb12b9f75a0f1c428a7ba8c37591  updates/pveups-local-update-v0.4.2.sh
7e8d39b39019f9b932b24c3feb0956f769e9f298f247bf1a533bf61bbd8540ee  updates/pveups-local-update-v0.4.1.sh
6674b31b2691d4080ddec86d9c7346b63ab1bba2f3aabeb775a3c57f61351dc9  updates/pveups-local-update-v0.4.0.sh
da176ad44d8b6fddc46b75a083ecf3ab80c3095a52d90aaa07fe81895c8132c2  updates/pveups-local-update-v0.3.5.sh
81da6aa645314e26c1a18f21499b4b2e65a3ecc913ee590d168036b696c47d6a  updates/pveups-local-update-v0.3.4.sh
2b17d63c5396eb989da48348c33f76391b586c6ccd920c2964f776b53f43828c  updates/pveups-local-update-v0.3.3.sh
f340e0859ea8dfb6c9c5f022c84fb26148761e777fdd513faabb083e5320bd69  archive/installers/pveups-installer-v0.3.0.sh
c0484a14afff3b17f3202243646b13328a1cbea64e9682e1f746816af9f99db9  archive/src/pveups_web.py
PVEUPS_SOURCE_HASHES
BASE="https://raw.githubusercontent.com/Ghost47Killer/localpve-ups/0ec0b48144675b36a4c6e318cdedac0b46856601"
echo '===== FETCHING AND VERIFYING V0.5.4 BUILD INPUTS ====='
if [[ "$mode" == --self-test || "$mode" == --build-only ]]; then
    source=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
else
    while read -r digest file; do
        mkdir -p "$source/$(dirname "$file")"
        curl -fSs --proto '=https' --connect-timeout 10 --max-time 120 "$BASE/$file" -o "$source/$file"
    done < "$work/pinned-sha256"
fi
(cd "$source"; sha256sum --strict -c "$work/pinned-sha256")
cat > "$work/build.py" <<'PVEUPS_BUILD_PY'
import json, pathlib, sys, subprocess, tempfile, re
src=pathlib.Path(sys.argv[1]); out=pathlib.Path(sys.argv[2])
def once(s,a,b):
    if s.count(a)!=1: raise RuntimeError('Fresh baseline anchor differs: '+a[:120])
    return s.replace(a,b,1)
def load(v):
    s=(src/('updates/pveups-local-update-v'+v+'.sh')).read_text()
    code=s.split("<<'PVEUPS_LOCAL_UPDATE_PY'\n",1)[1].split('\nPVEUPS_LOCAL_UPDATE_PY\n',1)[0]
    env={'__name__':'fresh_build_'+v}
    exec(compile(code,'migration-'+v,'exec'),env)
    return env
shell=(src/'archive/installers/pveups-installer-v0.3.0.sh').read_text()
c=shell.split("<<'PVEUPS_PYTHON_EOF'\n",1)[1].split('\nPVEUPS_PYTHON_EOF\n',1)[0]+'\n'
w=(src/'archive/src/pveups_web.py').read_text()
# The original local 0.3.2 source is not checked in. Reconstruct its documented
# network-policy extension on the public baseline; never relabel an installed VM.
c=once(c,"VERSION='0.3.0-lab-web'","VERSION='0.3.2-local-lab-web'")
c=once(c,"bind=ip(web['bind']); clients=str(ipaddress.IPv4Network(web['clients']))", """bind=ip(web['bind'])
        nets=[ipaddress.IPv4Network(x.strip(),strict=False) for x in web['clients'].split(',')]
        if not 1<=len(nets)<=16 or any(x.prefixlen==0 for x in nets): fail('Invalid web network policy.')
        clients=str(nets[0]) if len(nets)==1 else '{ '+', '.join(map(str,nets))+' }'""")
anchor="""        out.append(f'oifname "{interface}" ip saddr {bind} ip daddr {clients} tcp sport 8443 ct state established accept')"""
c=once(c,anchor,anchor+"""
        if web.get('ssh_enabled',False) is True:
            inp.append(f'iifname "{interface}" ip saddr {clients} ip daddr {bind} tcp dport 22 ct state new,established accept')
            out.append(f'oifname "{interface}" ip saddr {bind} ip daddr {clients} tcp sport 22 ct state established accept')""")
w=once(w,'Version 0.3.0 ·','Version 0.3.2-local ·')
w=once(w,"    s['clients']=str(ipaddress.IPv4Network(s['clients']))","    s['clients']=normalize_clients(s['clients'])\n    if type(s.get('ssh_enabled',False)) is not bool: raise ValueError('Invalid SSH setting.')\n    s.setdefault('ssh_enabled',False)")
w=once(w,"def settings():",'''def normalize_clients(value):
    nets=[ipaddress.IPv4Network(x.strip(),strict=False) for x in value.split(',')]
    if not 1<=len(nets)<=16 or any(n.prefixlen==0 for n in nets): raise ValueError('Specify 1–16 restricted IPv4 client networks.')
    return ','.join(dict.fromkeys(map(str,nets)))

def settings():''')
w=once(w,"return dict(POLICY,ups=[],nodes=[])","return dict(POLICY,ups=[],nodes=[],monitor_mode='ups',external_host=False)")
# Normalize terminal paste markers and use the same allowlist parser as the web settings.
w=once(w,"    nets=[ipaddress.IPv4Network(x.strip(),strict=False) for x in value.split(',')]","    value=value.replace('\\x1b[200~','').replace('\\x1b[201~','').strip()\n    nets=[ipaddress.IPv4Network(x.strip(),strict=False) for x in value.split(',')]")
w=once(w,'''            allowed=ipaddress.IPv4Network(v,strict=False)
            if allowed.prefixlen==0: raise ValueError()
            break
        except ValueError: print('Enter a specific IPv4 address or CIDR; unrestricted access is forbidden.')
    return {'interface':nic,'bind':a,'clients':str(allowed)}''','''            allowed=normalize_clients(v)
            break
        except ValueError as exc: print('Invalid browser network: '+str(exc))
    print('HTTPS 8443 and SSH 22 will be allowed from: '+allowed)
    print('SSH can be disabled later in Settings > Network.')
    return {'interface':nic,'bind':a,'clients':allowed,'ssh_enabled':True}''')
# Use the same current allowlist in the application and firewall. The web service
# can read settings.json; no root rights or restart are needed for allowlist edits.
w=once(w,"        return ipaddress.IPv4Address(address[0]) in ipaddress.IPv4Network(self.config['clients'])","        try:\n            return any(ipaddress.IPv4Address(address[0]) in ipaddress.IPv4Network(n) for n in (settings() if getattr(self,'live_settings',False) else self.config)['clients'].split(','))\n        except (ValueError,OSError,KeyError,TypeError): return False")
# Preserve the old self-test fixtures, which exercise an isolated HTTPS server
# using its own supplied settings rather than the installed settings file.
w=once(w,"    with Server((s['bind'],PORT),Handler,ctx,s) as server:\n        server.serve_forever()","    with Server((s['bind'],PORT),Handler,ctx,s) as server:\n        server.live_settings=True\n        server.serve_forever()")
w=once(w,"    s=select_management()\n    print(","    s=select_management()\n    cmd(['systemctl','enable','--now','ssh.service'])\n    print(")
w=once(w,"def perform(action,f):",'''def fresh_save_network(action,d,f):
    if not check_password(f.get('current',''),auth_record()): fail('Current password is incorrect.')
    if not active('pveups-firewall.service'): fail('Managed firewall must be active.')
    old=settings(); new=dict(old)
    if action=='save_management':
        if f.get('confirm')!='yes': fail('Confirm console access before changing the browser allowlist.')
        if f.get('management')!=old['interface']+'|'+old['bind']: fail('Changing the management address requires console maintenance.')
        new['clients']=normalize_clients(f.get('clients',''))
    elif action=='save_ssh':
        if f.get('enabled') not in ('yes','no'): fail('Choose a valid SSH setting.')
        new['ssh_enabled']=f['enabled']=='yes'
    else: fail('Invalid network action.')
    if new==old: return 'No changes required.'
    c=core(); gid=grp.getgrnam(WEB).gr_gid
    stop_monitor()
    c.put(WCFG/'settings.json',json.dumps(new)+'\\n',0o640,gid)
    try:
        c.firewall_apply_config(d)
    except Exception:
        c.put(WCFG/'settings.json',json.dumps(old)+'\\n',0o640,gid)
        c.firewall_apply_config(d)
        raise
    return 'Management firewall policy saved. Monitoring stopped; restart UPS-only monitoring when ready.'

def perform(action,f):''')
w=once(w,"    if action=='save_ups':","    if action in ('save_management','save_ssh'): return fresh_save_network(action,d,f)\n    if action=='save_ups':")
network='''    selected=st['interface']+'|'+st['bind']
    choices=[(selected,selected)]
    out+='<section id="network"><h2>Web Management Network</h2>'
    out+=form(csrf,'save_management',select('management','Current management interface',choices,selected)+field('clients','Authorized browser networks',st['clients'])+field('current','Current administrator password','','password')+check('confirm','Apply with console access'),'Apply network settings')
    out+=form(csrf,'save_ssh',select('enabled','SSH access from allowed management networks',[('yes','Enabled'),('no','Disabled')],'yes' if st.get('ssh_enabled',False) else 'no')+field('current','Current administrator password','','password'),'Save SSH access')+'</section>'
'''
anchor='    out+=\'<section id="system">'
w=once(w,anchor,network+anchor)
versions=['0.3.3','0.3.4','0.3.5','0.4.0','0.4.1','0.4.2','0.4.3','0.4.4','0.4.5','0.4.6','0.4.7','0.4.8','0.4.9','0.4.10','0.5.0','0.5.1','0.5.2','0.5.3','0.5.4']
for v in versions:
    print('Preparing v'+v,flush=True)
    c,w=load(v)['prepare'](c,w)
# The fresh-build network screen intentionally keeps address changes on console.
w=w.replace('HTTPS restarts after applying settings. Select an existing interface and retain VM console access; no timed rollback.','Change the browser allowlist here. Management interface/address changes require console maintenance. Retain VM console access.')
w=w.replace('SSH access is independent of the browser allowlist. Linux SSH authentication is unchanged. Disabling SSH may disconnect active sessions.','SSH access is restricted to the configured management interface and client networks. Linux SSH authentication is unchanged. Disabling SSH may disconnect active sessions.')
assert "VERSION='0.5.4-local-lab-web'" in c
assert 'Test shutdown delivery' in w
assert 'save_management' in w and 'save_ssh' in w
for name,source in [('pveups.py',c),('pveups-web.py',w)]:
    compile(source,name,'exec')
    (out/name).write_text(source)
    subprocess.run([sys.executable,'-I',str(out/name),'self-test'],check=True,timeout=120)
# Check genuine fresh-build firewall defaults, not only the historical fixtures.
env={'__name__':'fresh_core'};exec(compile(c,'fresh-core','exec'),env)
policy={'interface':'eth0','bind':'192.0.2.5','clients':'192.0.2.0/24,198.51.100.0/24','ssh_enabled':False}
empty={'ups':[],'nodes':[]}
rules=env['firewall_text'](empty,policy)
assert 'policy drop' in rules and 'probe_ups' in rules and 'tcp dport 22' not in rules
assert 'tcp dport 22' in env['firewall_text'](empty,dict(policy,ssh_enabled=True))
assert '198.51.100.0/24' in rules
try: env['firewall_text'](empty,dict(policy,clients='0.0.0.0/0'))
except (ValueError,RuntimeError): pass
else: raise AssertionError('Unrestricted browser allowlist accepted')
# Exercise the exact generated interactive installer and SSH toggle without
# accessing real networking, services, or configuration.
from unittest.mock import patch, Mock
import ipaddress, contextlib, io
web={'__name__':'fresh_web'};exec(compile(w,'fresh-web','exec'),web)
nic=json.dumps([{'ifname':'ens18','addr_info':[{'scope':'global','local':'192.168.202.12','prefixlen':27}]}])
for supplied,expected in [('192.168.202.0/27','192.168.202.0/27'),('192.168.202.17','192.168.202.17/32'),('','192.168.202.0/27'),('\x1b[200~192.168.202.0/27\x1b[201~','192.168.202.0/27'),('192.168.202.17,198.51.100.0/24','192.168.202.17/32,198.51.100.0/24')]:
    with patch.dict(web,{'cmd':Mock(return_value=nic)}),patch('builtins.input',side_effect=['1',supplied]),contextlib.redirect_stdout(io.StringIO()):
        s=web['select_management']()
    assert s=={'interface':'ens18','bind':'192.168.202.12','clients':expected,'ssh_enabled':True},s
    rules=env['firewall_text'](empty,s)
    assert 'tcp dport 22' in rules and 'tcp sport 22' in rules and 'tcp dport 8443' in rules
    assert 'tcp dport 22' not in env['firewall_text'](empty,dict(s,ssh_enabled=False))
with patch.dict(web,{'cmd':Mock(return_value=nic)}),patch('builtins.input',side_effect=['1','0.0.0.0/0','192.168.202.17']),contextlib.redirect_stdout(io.StringIO()):
    assert web['select_management']()['clients']=='192.168.202.17/32'
server=Mock(config={'clients':'192.168.202.0/27,198.51.100.0/24'},live_settings=False)
assert web['Server'].verify_request(server,None,('192.168.202.17',1234))
assert web['Server'].verify_request(server,None,('198.51.100.3',1234))
assert not web['Server'].verify_request(server,None,('203.0.113.3',1234))
settings_fixture={'interface':'ens18','bind':'192.168.202.12','clients':'192.168.202.17/32','ssh_enabled':True}
fake_core=Mock()
with patch.dict(web,{'settings':Mock(return_value=settings_fixture),'check_password':Mock(return_value=True),'auth_record':Mock(return_value={}), 'active':Mock(return_value=True),'core':Mock(return_value=fake_core),'grp':Mock(),'stop_monitor':Mock()}):
    web['fresh_save_network']('save_ssh',empty,{'current':'test','enabled':'no'})
    saved=json.loads(fake_core.put.call_args.args[1])
    assert saved['ssh_enabled'] is False and saved['clients']==settings_fixture['clients']
    fake_core.firewall_apply_config.assert_called_once_with(empty)
print('PASS: actual installer IPv4/CIDR/default/paste validation, default SSH, restricted firewall, web SSH disable and multiple browser networks.',flush=True)
print('PASS: complete v0.5.4 fresh application prepared; no privileged application operations executed.',flush=True)
PVEUPS_BUILD_PY
echo '===== BUILDING AND TESTING COMPLETE APPLICATION ====='
python3 -I "$work/build.py" "$source" "$work/build"
bash -n "$source/archive/pveups-update-v0.5.4.sh"
bash "$source/archive/pveups-update-v0.5.4.sh" --self-test
if [[ "$mode" == --self-test ]]; then
    echo 'PASS: fresh-install payload verified without sudo.'
    exit 0
fi
if [[ "$mode" == --build-only ]]; then
    dest=$(mktemp -d "$PWD/pveups-build.XXXXXXXX")
    install -m 600 "$work/build/pveups.py" "$work/build/pveups-web.py" "$dest/"
    echo "Build output: $dest"
    exit 0
fi
echo '===== INSTALLING PVEUPS V0.5.4 ====='
sudo -v
if ! sudo test -x /usr/sbin/sshd; then
    sudo apt-get update
    sudo apt-get install -y --no-install-recommends openssh-server
fi
sudo -- /usr/bin/python3 -I "$work/build/pveups.py" install
if [[ ! -e "$HOME/pveups-update.sh" ]]; then
    install -m 700 "$source/archive/pveups-update-v0.5.4.sh" "$HOME/pveups-update.sh"
else
    echo 'Existing user updater retained; compare against the current repository before future upgrades.'
fi
echo '===== INSTALLATION COMPLETE ====='
sudo cat /etc/pveups/.managed
echo 'Future updates: bash ~/pveups-update.sh'
