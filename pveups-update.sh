#!/bin/bash
# PVEUPS release-channel updater. Run as normal Debian VM administrator.
clear 2>/dev/null || true
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
REPO=Ghost47Killer/localpve-ups
MARK=/etc/pveups/.managed
versions=(0.3.2 0.3.3 0.3.4 0.3.5 0.4.0 0.4.1 0.4.2 0.4.3 0.4.4 0.4.5 0.4.6 0.4.7 0.4.8 0.4.9 0.4.10 0.5.0 0.5.1 0.5.2 0.5.3 0.5.4)
die(){ printf 'ERROR: %s\n' "$*" >&2; exit 1; }
index_of(){
    local i
    for i in "${!versions[@]}"; do
        if [[ "${versions[$i]}" == "$1" ]]; then printf '%s\n' "$i"; return 0; fi
    done
    return 1
}
# The verified release may use historical root paths or the organized layout.
migration_entry(){
    local file=$1 manifest=$2
    awk -v f="$file" '
        $2==f || $2=="updates/" f {
            if(length($1)!=64 || $1 ~ /[^0-9a-f]/) exit 2
            print $1, $2; n++
        }
        END {if(n!=1) exit 1}
    ' "$manifest"
}
validate_channel(){
python3 -I - "$1" <<'PY'
import json,re,sys
d=json.load(open(sys.argv[1]))
if set(d)!={'version','commit','run_id','migrations'}: sys.exit('Invalid release channel fields.')
if not isinstance(d['version'],str) or not re.fullmatch(r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)',d['version']): sys.exit('Invalid version.')
if not isinstance(d['commit'],str) or not re.fullmatch(r'[0-9a-f]{40}',d['commit']): sys.exit('Invalid commit.')
if type(d['run_id']) is not int or d['run_id']<=0: sys.exit('Invalid run ID.')
m=d['migrations']
if not isinstance(m,list) or not 1<=len(m)<=100 or any(not isinstance(v,str) or not re.fullmatch(r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)',v) for v in m): sys.exit('Invalid migration list.')
if m!=sorted(set(m),key=lambda v:tuple(map(int,v.split('.')))) or m[-1]!=d['version']: sys.exit('Invalid migration order or target.')
print(d['version']);print(d['commit']);print(d['run_id'])
print(*m,sep='\n')
PY
}
# Keep this guard shared between the self-test and the actual update path.
supports_target(){
    local i
    (( $1 >= 0 && $1 < 100 && $1 < ${#versions[@]} )) || return 1
    for (( i=20; i<=$1; i++ )); do
        [[ ${versions[i]:-} == "1.0.$((i-20))" ]] || return 1
    done
    return 0
}
first_migration(){
    local current=$1 target=$2
    if (( current == target && target >= 20 )); then
        echo "$target"
    else
        echo "$((current+1))"
    fi
}
# A single published production release; legacy flags are compatibility no-ops.
# Never consult a saved per-user channel or select a different code source.
parse_options(){
    maintain=0
    check_only=0
    ui_only=0
    for option in "$@"; do
        case "$option" in
            --production) ;; # Compatibility with existing invocations.
            --maintain-protection) maintain=1 ;;
            --check) check_only=1 ;;
            --ui) ui_only=1 ;;
            --repair) ;;
            *) die 'Usage: pveups-update.sh [--check|--repair|--ui|--maintain-protection]' ;;
        esac
    done
}
if [[ "${1:-}" == --self-test ]]; then
    if (parse_options --development --check) 2>/dev/null; then die "Legacy channel accepted"; fi
    parse_options --check
    [[ $check_only == 1 && $ui_only == 0 ]]
    parse_options --production --ui
    [[ $check_only == 0 && $ui_only == 1 ]]
    parse_options
    [[ $check_only == 0 && $ui_only == 0 ]]
    if (parse_options --unknown) 2>/dev/null; then die 'Unknown option accepted'; fi
    validate_channel <(printf '{"version":"1.0.0","commit":"%040d","run_id":1,"migrations":["0.5.4","1.0.0"]}' 0) >/dev/null
    if validate_channel <(printf '{"version":"1.0.0","commit":"%040d","run_id":1,"migrations":["1.0.0","0.5.4"]}' 0) 2>/dev/null; then die 'Downgrade accepted'; fi
    [[ "$(index_of 0.3.2)" == 0 && "$(index_of 0.5.4)" == 19 ]]
    if index_of 0.6.0; then die 'Unexpected unreleased migration'; fi
    hash=$(printf '%064d' 0)
    file=pveups-local-update-v0.5.4.sh
    [[ "$(migration_entry "$file" <(printf '%s  %s\n' "$hash" "$file"))" == "$hash $file" ]]
    [[ "$(migration_entry "$file" <(printf '%s  updates/%s\n' "$hash" "$file"))" == "$hash updates/$file" ]]
    if migration_entry "$file" <(printf '%s  %s\n%s  updates/%s\n' "$hash" "$file" "$hash" "$file"); then die 'Ambiguous migration accepted'; fi
    [[ $(first_migration 20 20) == 20 ]]
    [[ $(first_migration 21 21) == 21 ]]
    [[ $(first_migration 20 21) == 21 ]]
    [[ $(first_migration 19 21) == 20 ]]
    [[ $(first_migration 19 20) == 20 ]]
    [[ $(first_migration 19 22) == 20 ]]
    [[ $(first_migration 20 22) == 21 ]]
    [[ $(first_migration 21 22) == 22 ]]
    [[ $(first_migration 22 22) == 22 ]]
    versions+=(1.0.0 1.0.1 1.0.2 1.0.4)
    if supports_target 23; then die 'Missing migration anchor accepted'; fi
    versions[23]=1.0.3
    versions+=(1.0.4)
    supports_target 22 || die '1.0.2 migration unexpectedly blocked'
    supports_target 23 || die '1.0.3 migration unexpectedly blocked'
    [[ $(index_of 1.0.4) == 24 && $(first_migration 23 24) == 24 && $(first_migration 24 24) == 24 ]]
    supports_target 24 || die "1.0.4 migration unexpectedly blocked"
    versions+=(1.0.5)
    [[ $(index_of 1.0.5) == 25 && $(first_migration 24 25) == 25 && $(first_migration 25 25) == 25 ]]
    supports_target 25 || die "1.0.5 migration unexpectedly blocked"
    versions[24]=1.0.5
    if supports_target 25; then die 'Missing 1.0.4 anchor accepted'; fi
    versions[24]=1.0.4
    if supports_target 26; then die 'Missing 1.0.6 migration accepted'; fi
    versions+=(1.0.6)
    [[ $(index_of 1.0.6) == 26 && $(first_migration 25 26) == 26 && $(first_migration 26 26) == 26 ]]
    supports_target 26 || die '1.0.6 migration unexpectedly blocked'
    versions[25]=1.0.6
    if supports_target 26; then die 'Missing 1.0.5 anchor accepted'; fi
    versions[25]=1.0.5
    if supports_target 27; then die 'Missing 1.0.7 migration accepted'; fi
    versions+=(1.0.7)
    [[ $(index_of 1.0.7) == 27 && $(first_migration 26 27) == 27 && $(first_migration 27 27) == 27 ]]
    supports_target 27 || die '1.0.7 migration unexpectedly blocked'
    versions[26]=1.0.7
    if supports_target 27; then die 'Missing 1.0.6 anchor accepted'; fi
    versions[26]=1.0.6
    if supports_target 28; then die 'Missing future migration accepted'; fi
    for (( v=8; v<80; v++ )); do
        versions+=("1.0.$v")
        supports_target "$((20+v))" || die 'Compatible future migration unexpectedly blocked'
    done
    [[ $(index_of 1.0.79) == 99 ]]
    versions+=(1.0.80)
    if supports_target 100; then die 'Unbounded migration accepted'; fi
    versions[50]=1.0.31
    if supports_target 99; then die 'Missing intermediate migration accepted'; fi
    [[ $(first_migration 19 23) == 20 ]]
    [[ $(first_migration 22 23) == 23 ]]
    [[ $(first_migration 23 23) == 23 ]]
    validate_channel <(printf '{"version":"1.0.2","commit":"%040d","run_id":1,"migrations":["0.5.4","1.0.0","1.0.1","1.0.2"]}' 0) >/dev/null
    [[ $(first_migration 18 19) == 19 ]]
    [[ $(first_migration 19 19) == 20 ]]
    echo 'PASS: migration order, same-version refresh, unknown-release refusal, old/new manifest paths and ambiguity rejection.'
    exit 0
fi
parse_options "$@"
[[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]] && ! systemd-detect-virt --container --quiet &&
    grep -qx 'VERSION_ID="13"' /etc/os-release && grep -qx 'ID=debian' /etc/os-release ||
    die 'Use a normal administrator on the dedicated Debian 13 VM or PC, never Proxmox or a container.'
for tool in curl python3 sha256sum nft sudo flock timeout getent; do
    command -v "$tool" >/dev/null || die "Missing required tool: $tool"
done
sudo -v
installed=$(sudo cat "$MARK")
if (( maintain )); then
    (( ! check_only && ! ui_only )) || die 'Temporary disarm applies only to an application installation.'
    config_digest=$(sudo sha256sum /etc/pveups/config.json)
    config_digest=${config_digest%% *}
fi

[[ "$installed" =~ ^(0\.[0-9]+\.[0-9]+-local-lab-web|[1-9][0-9]*\.[0-9]+\.[0-9]+)$ ]] || die "Unsupported installed version: $installed"
sudo systemctl is-active --quiet pveups-firewall.service || die 'Managed firewall inactive.'
sudo nft list table inet pveups_guard >/dev/null
WORK=$(mktemp -d)
TAG="pveups-download-$$-$RANDOM"
OPENED=0
close_egress(){
    local chain handles handle failed=0
    [[ "$OPENED" == 1 ]] || return 0
    for chain in input output; do
        handles=$(sudo nft -a list chain inet pveups_guard "$chain" |
          awk -v t="$TAG" 'index($0,"comment \"" t "\""){print $NF}') || return 1
        while read -r handle; do
            [[ -n "$handle" ]] || continue
            sudo nft delete rule inet pveups_guard "$chain" handle "$handle" || failed=1
        done <<< "$handles"
    done
    [[ "$failed" == 0 ]] || return 1
    sudo systemctl stop "$TAG.timer" || return 1
    OPENED=0
}
cleanup(){
    close_egress || echo 'WARNING: Inspect temporary firewall rules from the VM console.' >&2
    rm -rf -- "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
exec 9</usr/local/libexec
flock -n 9 || die 'Another updater is already running.'
# Refuse even malformed or dangling maintenance markers before opening egress.
sudo python3 -I - <<'PYFENCE' || die 'Maintenance recovery or signed-only installation; console channel updater blocked.'
from pathlib import Path
for name in ('.receiver-maintenance.json', '.update-recovery.json', '.update-write-in-progress', '.signed-release.json', '.signed-provision.json'):
    try:
        (Path('/etc/pveups') / name).lstat()
    except FileNotFoundError:
        continue
    else:
        raise SystemExit(1)
PYFENCE
echo "===== PVEUPS UPDATE | Installed: $installed ====="
uid=$(id -u)
dns=$(python3 -I - <<'PYDNS'
import ipaddress
servers=[]
for row in open('/etc/resolv.conf'):
    fields=row.split()
    if len(fields)>1 and fields[0]=='nameserver':
        addr=ipaddress.ip_address(fields[1])
        if addr.version==4 and not addr.is_loopback: servers.append(str(addr))
print(', '.join(dict.fromkeys(servers)))
PYDNS
)
# A root timer reapplies the managed ruleset if the launcher is killed.
sudo systemd-run --quiet --unit="$TAG" --on-active=10min /usr/bin/python3 -I /usr/local/libexec/pveups.py firewall-apply
OPENED=1
if [[ -n "$dns" ]]; then
sudo nft -f - <<EOF
insert rule inet pveups_guard output meta skuid $uid ip daddr { $dns } udp dport 53 accept comment "$TAG"
insert rule inet pveups_guard output meta skuid $uid ip daddr { $dns } tcp dport 53 accept comment "$TAG"
insert rule inet pveups_guard input ip saddr { $dns } udp sport 53 ct state established accept comment "$TAG"
insert rule inet pveups_guard input ip saddr { $dns } tcp sport 53 ct state established accept comment "$TAG"
EOF
fi
api=$(timeout 15 getent ahostsv4 api.github.com | awk '$2=="STREAM"&&!f{print $1;f=1}')
raw=$(timeout 15 getent ahostsv4 raw.githubusercontent.com | awk '$2=="STREAM"&&!f{print $1;f=1}')
[[ -n "$api" && -n "$raw" ]] || die 'GitHub DNS resolution failed.'
sudo nft -f - <<EOF
insert rule inet pveups_guard output meta skuid $uid ip daddr { $api, $raw } tcp dport 443 accept comment "$TAG"
insert rule inet pveups_guard input ip saddr { $api, $raw } tcp sport 443 ct state established accept comment "$TAG"
EOF
CURL=(curl -q -4 --fail --silent --show-error --connect-timeout 10 --max-time 60 --proto '=https' --tlsv1.2 --noproxy '*' --resolve "api.github.com:443:$api" --resolve "raw.githubusercontent.com:443:$raw")
if (( ui_only )); then
    echo '===== VERIFIED UI THEME UPDATE ====='
    [[ $installed == 1.0.5 ]] || die 'Install the full UI-theme-capable v1.0.5 baseline first.'
    "${CURL[@]}" "https://raw.githubusercontent.com/$REPO/main/release-channel.json" -o "$WORK/head.json"
    head=$(python3 -I - "$WORK/head.json" <<'PYUIHEAD'
import json,re,sys
d=json.load(open(sys.argv[1])); sha=d.get("commit","")
if d.get("version")!="1.0.5" or not re.fullmatch(r"[0-9a-f]{40}",sha): sys.exit("Invalid main head.")
print(sha)
PYUIHEAD
)
    "${CURL[@]}" "https://api.github.com/repos/$REPO/actions/workflows/ui-theme.yml/runs?branch=main&event=push&head_sha=$head&per_page=20" -o "$WORK/ui-runs.json"
    python3 -I - "$WORK/ui-runs.json" "$head" <<'PYUICHECK'
import json,sys
runs=[r for r in json.load(open(sys.argv[1])).get("workflow_runs",[])
      if r.get("head_sha")==sys.argv[2] and r.get("head_branch")=="main" and r.get("event")=="push"]
if not runs: sys.exit("No UI check for exact main revision.")
r=max(runs,key=lambda x:x["id"])
if (r.get("status")!="completed" or r.get("conclusion")!="success"
    or r.get("name")!="PVEUPS UI theme checks" or r.get("path")!=".github/workflows/ui-theme.yml"
    or r.get("repository",{}).get("full_name")!="Ghost47Killer/localpve-ups"):
    sys.exit("UI check has not passed for exact main revision.")
PYUICHECK
    "${CURL[@]}" "https://raw.githubusercontent.com/$REPO/$head/ui/theme.sha256" -o "$WORK/ui-theme.sha256"
    "${CURL[@]}" "https://raw.githubusercontent.com/$REPO/$head/ui/theme.json" -o "$WORK/ui-theme.json"
    digest=$(python3 -I - "$WORK/ui-theme.sha256" <<'PYUIHASH'
import re,sys
raw=open(sys.argv[1],"rb").read(256)
m=re.fullmatch(rb"([a-f0-9]{64})  ui/theme\.json\n",raw)
if not m: sys.exit("Invalid UI theme manifest.")
print(m[1].decode())
PYUIHASH
)
    printf '%s  %s\n' "$digest" "$WORK/ui-theme.json" | sha256sum --strict -c -
    close_egress || die 'Cannot verify firewall cleanup; no UI update applied.'
    sudo -- /usr/bin/python3 -I - "$WORK/ui-theme.json" "$digest" "$check_only" <<'PYUIINSTALL'
import hashlib,os,runpy,stat,sys,tempfile
from pathlib import Path
root=Path("/etc/pveups"); directory=Path("/etc/pveups-web")
for name in (".receiver-maintenance.json",".update-recovery.json",".update-write-in-progress",".signed-release.json",".signed-provision.json",".removal"):
    if os.path.lexists(root/name): sys.exit("UI update blocked by maintenance or signed-only installation.")
if (root/".managed").read_text().strip()!="1.0.5": sys.exit("Unexpected installed version.")
runtime=Path("/usr/local/libexec/pveups-web.py")
st=runtime.lstat()
if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o022: sys.exit("Unsafe installed web runtime.")
validator=runpy.run_path(str(runtime)).get("ui_theme_css")
if not callable(validator): sys.exit("Install the verified UI-theme-capable baseline first.")
with open(sys.argv[1],"rb") as f: raw=f.read(4097)
if hashlib.sha256(raw).hexdigest()!=sys.argv[2]: sys.exit("UI theme changed before installation.")
validator(raw)
st=directory.lstat()
if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022: sys.exit("Unsafe web configuration directory.")
target=directory/"ui-theme.json"
if os.path.lexists(target):
    st=target.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o644: sys.exit("Unsafe existing UI theme.")
if sys.argv[3]=="1": print("Verified UI theme; check only."); sys.exit(0)
fd,tmp=tempfile.mkstemp(prefix=".ui-theme-",dir=directory)
try:
    with os.fdopen(fd,"wb") as f:
        os.fchmod(f.fileno(),0o644);f.write(raw);f.flush();os.fsync(f.fileno())
    os.replace(tmp,target)
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
finally:
    if os.path.exists(tmp): os.unlink(tmp)
print("UI theme installed. No service restart, configuration change or backend revision change.")
PYUIINSTALL
    echo "Refresh your browser with Ctrl+F5."
    exit 0
fi

echo '===== CHECKING VERIFIED RELEASE (Production) ====='
"${CURL[@]}" "https://raw.githubusercontent.com/$REPO/main/release-channel.json" -o "$WORK/channel.json"
validate_channel "$WORK/channel.json" >"$WORK/release"
mapfile -t release < "$WORK/release"
# The published list must preserve all known migration anchors. Later approved
# versions can extend it, but may not reorder or remove the trusted prefix.
for i in "${!versions[@]}"; do
    [[ "${release[$((i+3))]:-}" == "${versions[$i]}" ]] || die 'Release channel changed the known migration history.'
done
versions=("${release[@]:3}")
if [[ $installed != *-local-lab-web ]] && ! index_of "$installed" >/dev/null; then
    die 'Installed release is outside the approved channel. Refusing downgrade.'
fi
current=$(index_of "${installed%-local-lab-web}") || die "Unsupported installed version: $installed"
target=$(index_of "${release[0]}") || die 'Unknown channel target.'
commit="${release[1]}"; run="${release[2]}"
"${CURL[@]}" "https://api.github.com/repos/$REPO/actions/runs/$run" -o "$WORK/ci.json"
python3 -I - "$WORK/ci.json" "$commit" "$run" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
if not (d.get('id')==int(sys.argv[3]) and d.get('head_sha')==sys.argv[2] and d.get('conclusion')=='success' and d.get('status')=='completed' and d.get('name') in ('Lab regression checks','PVEUPS regression checks') and d.get('event')=='push' and d.get('head_branch')=='main' and d.get('path')=='.github/workflows/lab-regression.yml' and d.get('repository',{}).get('full_name')=='Ghost47Killer/localpve-ups'):
    sys.exit('Release CI has not passed for this exact commit.')
PY
if (( target >= 27 )); then
    "${CURL[@]}" "https://api.github.com/repos/$REPO/actions/workflows/security.yml/runs?branch=main&event=push&head_sha=$commit&per_page=20" -o "$WORK/security.json"
    python3 -I - "$WORK/security.json" "$commit" "$REPO" <<'PYSEC'
import json,sys
rows=json.load(open(sys.argv[1])).get("workflow_runs",[])
runs=[r for r in rows if r.get("head_sha")==sys.argv[2] and r.get("head_branch")=="main"
      and r.get("event")=="push" and type(r.get("id")) is int and r["id"]>0
      and r.get("name")=="PVEUPS security checks" and r.get("path")==".github/workflows/security.yml"
      and r.get("repository",{}).get("full_name")==sys.argv[3]]
if not runs: sys.exit("No exact-main security receipt.")
latest=max(runs,key=lambda r:r["id"])
if latest.get("status")!="completed" or latest.get("conclusion")!="success":
    sys.exit("Exact-main security check not successful.")
PYSEC
fi
echo "[PASS] Verified release: ${release[0]} ($commit)"
if (( current > target )); then die 'Refusing downgrade.'; fi
if (( current == target && target <= 19 )); then
    close_egress
    echo 'No eligible historical upgrade required. No downgrade performed.'
    exit 0
fi
supports_target "$target" || die 'This launcher does not support the target migration yet.'
if (( target >= 20 )); then
    revpath=/etc/pveups/.revision
    oldrev=unknown
    if sudo test -e "$revpath" || sudo test -L "$revpath"; then
        oldrev=$(sudo python3 -I - "$revpath" <<'PYREV'
import os,re,stat,sys
p=sys.argv[1]; st=os.lstat(p)
if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o022 or st.st_nlink!=1: sys.exit('Unsafe revision marker.')
s=open(p).read().strip()
if not re.fullmatch(r'[a-f0-9]{40}',s): sys.exit('Invalid revision marker.')
print(s)
PYREV
)
    fi
    echo "Installed revision: $oldrev"
    echo "GitHub revision:    $commit"
    if [[ $oldrev != unknown && $oldrev != "$commit" ]]; then
        "${CURL[@]}" "https://api.github.com/repos/$REPO/compare/$oldrev...$commit" -o "$WORK/compare.json"
        python3 -I - "$WORK/compare.json" "$oldrev" <<'PYCMP'
import json,sys
d=json.load(open(sys.argv[1]))
if d.get('status')!='ahead' or d.get('merge_base_commit',{}).get('sha')!=sys.argv[2]: sys.exit('Refusing older or divergent revision.')
PYCMP
    fi
fi
base="https://raw.githubusercontent.com/$REPO/$commit"
"${CURL[@]}" "$base/SHA256SUMS" -o "$WORK/SHA256SUMS"
echo '===== DOWNLOADING AND VERIFYING ====='
first=$(first_migration "$current" "$target")
for (( i=first; i<=target; i++ )); do
    if (( i > 19 )); then
        mkdir -p "$WORK/src" "$WORK/updates"
        for item in src/pveups.py src/pveups-web.py updates/pveups-upgrade.py pveups-update.sh; do
            entry=$(migration_entry "$item" "$WORK/SHA256SUMS") || die "Invalid checksum entry for $item"
            read -r digest path <<< "$entry"
            [[ $path == "$item" ]] || die 'Unexpected payload path.'
            "${CURL[@]}" "$base/$item" -o "$WORK/$item"
            printf '%s  %s\n' "$digest" "$WORK/$item" | sha256sum --strict -c -
        done
        for item in "$WORK/src/"*.py; do python3 -I "$item" self-test; done
        bash -n "$WORK/pveups-update.sh"
        bash "$WORK/pveups-update.sh" --self-test
        python3 -I - "$WORK" "${release[0]}" <<'PYPLAN'
import ast, pathlib, sys
root=pathlib.Path(sys.argv[1])
def constants(file):
    return {n.targets[0].id:n.value.value for n in ast.parse(file.read_text()).body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and isinstance(n.value,ast.Constant)}
c=constants(root/'src/pveups.py'); w=constants(root/'src/pveups-web.py')
if c.get('VERSION')!=sys.argv[2]: sys.exit('Unsupported source version.')
for name,value in [('pveups.service',c['SERVICE']),('pveups-firewall.service',c['FW_SERVICE']),('pveups-web.service',w['WEB_UNIT']),('pveups-web-broker.socket',w['SOCKET_UNIT']),('pveups-web-broker@.service',w['BROKER_UNIT'])]:
    (root/name).write_text(value)
PYPLAN
        break
    fi
    file="pveups-local-update-v${versions[$i]}.sh"
    entry=$(migration_entry "$file" "$WORK/SHA256SUMS") || die "Missing or ambiguous checksum: $file"
    read -r hash remote_path <<< "$entry"
    "${CURL[@]}" "$base/$remote_path" -o "$WORK/$file"
    (
      cd "$WORK"
      printf '%s  %s\n' "$hash" "$file" | sha256sum --strict -c -
      bash -n "$file"
    )
done
echo '===== RESTORING MANAGED FIREWALL ====='
close_egress || die 'Cannot verify firewall cleanup; no update applied.'
compare_managed(){
    local difference=0 item expected actual
    for item in pveups.py pveups-web.py pveups.service pveups-firewall.service pveups-web.service pveups-web-broker.socket pveups-web-broker@.service; do
        case "$item" in
            *.py) expected="$WORK/src/$item"; actual="/usr/local/libexec/$item" ;;
            *) expected="$WORK/$item"; actual="/etc/systemd/system/$item" ;;
        esac
        if ! sudo test -L "$actual" && sudo cmp -s -- "$expected" "$actual"; then
            echo "[MATCH] $actual"
        else
            echo "[DIFF] $actual"
            difference=1
        fi
    done
    return "$difference"
}
if (( target >= 20 )); then
    echo '===== COMPARING MANAGED FILES ====='
    changed=0
    compare_managed || changed=1
    if ! cmp -s "$WORK/pveups-update.sh" "$HOME/pveups-update.sh" || [[ -L "$HOME/pveups-update.sh" ]]; then
        echo '[DIFF] updater launcher'
    else
        echo '[MATCH] updater launcher'
    fi
    if (( check_only )); then echo 'Check only. No application files changed.'; exit 0; fi
    if (( current == target && ! changed )); then first=$((target+1)); fi
elif (( check_only )); then
    echo 'Check only. Historical migrations available; no files changed.'
    exit 0
fi
install_launcher(){
    if ! cmp -s "$WORK/pveups-update.sh" "$HOME/pveups-update.sh" || [[ -L "$HOME/pveups-update.sh" ]]; then
        next=$(mktemp "$HOME/.pveups-update.XXXXXXXX")
        install -m 700 "$WORK/pveups-update.sh" "$next"
        mv -fT -- "$next" "$HOME/pveups-update.sh"
    fi
    cmp -s "$WORK/pveups-update.sh" "$HOME/pveups-update.sh" || die 'Updater verification failed.'
}
maintained=0
echo '===== APPLYING VERIFIED MIGRATIONS ====='
for (( i=first; i<=target; i++ )); do
    if (( i > 19 )); then
        previous=$(sudo cat "$MARK")
        [[ ${previous%-local-lab-web} == "${versions[$((i-1))]}" || ( $previous == "${release[0]}" && $previous == "$installed" ) ]] || die 'Concurrent version change.'
        options=()
        if (( maintain )); then
            [[ $previous != "${release[0]}" ]] || die 'Temporary disarm requires a version upgrade.'
            install_launcher
            options=(--maintain-protection "$commit" "$config_digest")
            maintained=1
        fi
        sudo -- /usr/bin/python3 -I "$WORK/updates/pveups-upgrade.py" "$previous" "${release[0]}" "${options[@]}"
        [[ $(sudo cat "$MARK") == "${release[0]}" ]] || die 'Upgrade version mismatch.'
        break
    fi
    previous="${versions[$((i-1))]}-local-lab-web"
    [[ "$(sudo cat "$MARK")" == "$previous" ]] || die 'Installed version changed unexpectedly.'
    echo "Installing v${versions[$i]}"
    bash "$WORK/pveups-local-update-v${versions[$i]}.sh"
    [[ "$(sudo cat "$MARK")" == "${versions[$i]}-local-lab-web" ]] || die 'Migration did not reach expected version.'
done
if (( target >= 20 )); then
    compare_managed || die 'Post-update managed file verification failed.'
    if (( ! maintained )); then
        install_launcher
        sudo python3 -I - "$commit" <<'PYMARK'
import os,re,sys,tempfile
s=sys.argv[1]
if not re.fullmatch(r'[a-f0-9]{40}',s): sys.exit('Invalid revision.')
fd,p=tempfile.mkstemp(prefix='.revision-',dir='/etc/pveups')
try:
    with os.fdopen(fd,'w') as f:
        f.write(s+'\n'); f.flush(); os.fsync(f.fileno())
    os.replace(p,'/etc/pveups/.revision')
finally:
    if os.path.exists(p): os.unlink(p)
PYMARK
    fi
    echo "[PASS] Managed application files match verified GitHub revision $commit."
    if (( first<=target && ! maintained )); then echo 'Automatic shutdown protection is OFF following migration; verify receivers and re-enable explicitly.'; fi
fi
echo '===== UPDATE COMPLETE ====='
sudo cat "$MARK"
for service in pveups.service pveups-web.service pveups-web-broker.socket pveups-firewall.service; do
    printf '%-32s ' "$service"; systemctl is-active "$service" || true
done
echo 'Sign in again and refresh with Ctrl+F5.'
