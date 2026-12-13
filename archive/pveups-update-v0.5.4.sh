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
if [[ "${1:-}" == --self-test ]]; then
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
[[ $EUID != 0 && ! -e /usr/bin/pveversion ]] && systemd-detect-virt --vm --quiet ||
    die 'Use a normal administrator on the dedicated Debian VM, never Proxmox.'
for tool in curl python3 sha256sum nft sudo flock timeout getent; do
    command -v "$tool" >/dev/null || die "Missing required tool: $tool"
done
sudo -v
installed=$(sudo cat "$MARK")
[[ "$installed" == *-local-lab-web ]] || die 'Not a supported local appliance; do not overwrite with a generic installer.'
[[ "$installed" =~ ^0\.[0-9]+\.[0-9]+-local-lab-web$ ]] || die "Unsupported installed version: $installed"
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
    OPENED=0
}
cleanup(){
    close_egress || echo 'WARNING: Inspect temporary firewall rules from the VM console.' >&2
    rm -rf -- "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
exec 9>"$HOME/.pveups-update.lock"
flock -n 9 || die 'Another updater is already running under this account.'
echo "===== PVEUPS UPDATE | Installed: $installed ====="
OPENED=1
sudo nft -f - <<EOF
insert rule inet pveups_guard output meta nfproto ipv4 udp dport 53 accept comment "$TAG"
insert rule inet pveups_guard output meta nfproto ipv4 tcp dport 53 accept comment "$TAG"
insert rule inet pveups_guard input meta nfproto ipv4 udp sport 53 ct state established accept comment "$TAG"
insert rule inet pveups_guard input meta nfproto ipv4 tcp sport 53 ct state established accept comment "$TAG"
EOF
api=$(timeout 15 getent ahostsv4 api.github.com | awk '$2=="STREAM"&&!f{print $1;f=1}')
raw=$(timeout 15 getent ahostsv4 raw.githubusercontent.com | awk '$2=="STREAM"&&!f{print $1;f=1}')
[[ -n "$api" && -n "$raw" ]] || die 'GitHub DNS resolution failed.'
uid=$(id -u)
sudo nft -f - <<EOF
insert rule inet pveups_guard output meta skuid $uid ip daddr { $api, $raw } tcp dport 443 accept comment "$TAG"
insert rule inet pveups_guard input ip saddr { $api, $raw } tcp sport 443 ct state established accept comment "$TAG"
EOF
CURL=(curl -4 --fail --silent --show-error --connect-timeout 10 --max-time 60 --proto '=https' --tlsv1.2 --noproxy '*' --resolve "api.github.com:443:$api" --resolve "raw.githubusercontent.com:443:$raw")
echo '===== CHECKING VERIFIED RELEASE ====='
"${CURL[@]}" "https://raw.githubusercontent.com/$REPO/main/release-channel.json" -o "$WORK/channel.json"
python3 - "$WORK/channel.json" >"$WORK/release" <<'PY'
import json,re,sys
d=json.load(open(sys.argv[1]))
if set(d)!={'version','commit','run_id','migrations'}: sys.exit('Invalid release channel fields.')
if not isinstance(d['version'],str) or not re.fullmatch(r'0\.\d+\.\d+',d['version']): sys.exit('Invalid version.')
if not isinstance(d['commit'],str) or not re.fullmatch(r'[0-9a-f]{40}',d['commit']): sys.exit('Invalid commit.')
if type(d['run_id']) is not int or d['run_id']<=0: sys.exit('Invalid run ID.')
m=d['migrations']
if not isinstance(m,list) or not 1<=len(m)<=100 or any(not isinstance(v,str) or not re.fullmatch(r'0\.\d+\.\d+',v) for v in m): sys.exit('Invalid migration list.')
if m!=sorted(set(m),key=lambda v:tuple(map(int,v.split('.')))) or m[-1]!=d['version']: sys.exit('Invalid migration order or target.')
print(d['version']);print(d['commit']);print(d['run_id'])
print(*m,sep='\n')
PY
mapfile -t release < "$WORK/release"
# The published list must preserve all known migration anchors. Later approved
# versions can extend it, but may not reorder or remove the trusted prefix.
for i in "${!versions[@]}"; do
    [[ "${release[$((i+3))]:-}" == "${versions[$i]}" ]] || die 'Release channel changed the known migration history.'
done
versions=("${release[@]:3}")
current=$(index_of "${installed%-local-lab-web}") || die "Unsupported installed version: $installed"
target=$(index_of "${release[0]}") || die 'Unknown channel target.'
commit="${release[1]}"; run="${release[2]}"
"${CURL[@]}" "https://api.github.com/repos/$REPO/actions/runs/$run" -o "$WORK/ci.json"
python3 - "$WORK/ci.json" "$commit" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
if not (d.get('head_sha')==sys.argv[2] and d.get('conclusion')=='success' and d.get('status')=='completed' and d.get('name')=='Lab regression checks' and d.get('event')=='push'):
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
