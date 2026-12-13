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
if [[ "${1:-}" == --self-test ]]; then
    validate_channel <(printf '{"version":"1.0.0","commit":"%040d","run_id":1,"migrations":["0.5.4","1.0.0"]}' 0) >/dev/null
    if validate_channel <(printf '{"version":"1.0.0","commit":"%040d","run_id":1,"migrations":["1.0.0","0.5.4"]}' 0) 2>/dev/null; then die 'Downgrade accepted'; fi
    [[ "$(index_of 0.3.2)" == 0 && "$(index_of 0.5.4)" == 19 ]]
    if index_of 0.6.0; then die 'Unexpected unreleased migration'; fi
    hash=$(printf '%064d' 0)
    file=pveups-local-update-v0.5.4.sh
    [[ "$(migration_entry "$file" <(printf '%s  %s\n' "$hash" "$file"))" == "$hash $file" ]]
    [[ "$(migration_entry "$file" <(printf '%s  updates/%s\n' "$hash" "$file"))" == "$hash updates/$file" ]]
    if migration_entry "$file" <(printf '%s  %s\n%s  updates/%s\n' "$hash" "$file" "$hash" "$file"); then die 'Ambiguous migration accepted'; fi
    echo 'PASS: migration order, unknown-release refusal, old/new manifest paths and ambiguity rejection.'
    exit 0
fi
[[ $# == 0 ]] || die 'Usage: pveups-update.sh'
[[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]] && systemd-detect-virt --vm --quiet ||
    die 'Use a normal administrator on the dedicated Debian VM, never Proxmox.'
for tool in curl python3 sha256sum nft sudo flock timeout getent; do
    command -v "$tool" >/dev/null || die "Missing required tool: $tool"
done
sudo -v
installed=$(sudo cat "$MARK")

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
echo '===== CHECKING VERIFIED RELEASE ====='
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
python3 - "$WORK/ci.json" "$commit" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
if not (d.get('head_sha')==sys.argv[2] and d.get('conclusion')=='success' and d.get('status')=='completed' and d.get('name') in ('Lab regression checks','PVEUPS regression checks') and d.get('event')=='push' and d.get('head_branch')=='main' and d.get('path')=='.github/workflows/lab-regression.yml' and d.get('repository',{}).get('full_name')=='Ghost47Killer/localpve-ups'):
    sys.exit('Release CI has not passed for this exact commit.')
PY
echo "[PASS] Verified release: ${release[0]} ($commit)"
if (( current >= target )); then
    close_egress
    echo 'No eligible upgrade required. No downgrade performed.'
    exit 0
fi
base="https://raw.githubusercontent.com/$REPO/$commit"
"${CURL[@]}" "$base/SHA256SUMS" -o "$WORK/SHA256SUMS"
echo '===== DOWNLOADING AND VERIFYING ====='
for (( i=current+1; i<=target; i++ )); do
    if (( i > 19 )); then
        mkdir -p "$WORK/src" "$WORK/updates"
        for item in src/pveups.py src/pveups-web.py updates/pveups-upgrade.py; do
            entry=$(migration_entry "$item" "$WORK/SHA256SUMS") || die "Invalid checksum entry for $item"
            read -r digest path <<< "$entry"
            [[ $path == "$item" ]] || die 'Unexpected payload path.'
            "${CURL[@]}" "$base/$item" -o "$WORK/$item"
            printf '%s  %s\n' "$digest" "$WORK/$item" | sha256sum --strict -c -
        done
        for item in "$WORK/src/"*.py; do python3 -I "$item" self-test; done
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
echo '===== APPLYING VERIFIED MIGRATIONS ====='
for (( i=current+1; i<=target; i++ )); do
    if (( i > 19 )); then
        previous=$(sudo cat "$MARK")
        [[ ${previous%-local-lab-web} == "${versions[$((i-1))]}" ]] || die 'Concurrent version change.'
        sudo -- /usr/bin/python3 -I "$WORK/updates/pveups-upgrade.py" "$previous" "${release[0]}"
        [[ $(sudo cat "$MARK") == "${release[0]}" ]] || die 'Upgrade version mismatch.'
        break
    fi
    previous="${versions[$((i-1))]}-local-lab-web"
    [[ "$(sudo cat "$MARK")" == "$previous" ]] || die 'Installed version changed unexpectedly.'
    echo "Installing v${versions[$i]}"
    bash "$WORK/pveups-local-update-v${versions[$i]}.sh"
    [[ "$(sudo cat "$MARK")" == "${versions[$i]}-local-lab-web" ]] || die 'Migration did not reach expected version.'
done
echo '===== UPDATE COMPLETE ====='
sudo cat "$MARK"
for service in pveups.service pveups-web.service pveups-web-broker.socket pveups-firewall.service; do
    printf '%-32s ' "$service"; systemctl is-active "$service" || true
done
echo 'Sign in again and refresh with Ctrl+F5.'
