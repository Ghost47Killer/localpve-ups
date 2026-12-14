#!/bin/bash
clear 2>/dev/null || true
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
mode=${1:-install}
case "$mode" in
    --self-test|--build-only|install) ;;
    *) echo "Usage: bash pveups-install.sh [install|--self-test|--build-only]" >&2; exit 2 ;;
esac
[[ $# -le 1 ]]
src=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
if [[ $mode == install ]]; then
    [[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]] && systemd-detect-virt --vm --quiet &&
        grep -qx 'VERSION_ID="13"' /etc/os-release && grep -qx 'ID=debian' /etc/os-release ||
        { echo 'Use a normal sudo administrator on a dedicated Debian 13 VM.' >&2; exit 1; }
    sudo -v
    for path in /etc/pveups /etc/pveups-web /var/lib/pveups /usr/local/libexec/pveups{,-web}.py /etc/systemd/system/pveups* /etc/sysctl.d/90-pveups-forwarding.conf; do
        if sudo test -e "$path" || sudo test -L "$path"; then echo "Inspect existing installation at $path. Use the updater."; exit 1; fi
    done
    echo 'Checking installer dependencies'
    if ! command -v curl || ! command -v python3 || ! command -v openssl || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
        sudo apt-get update
        sudo apt-get install -y --no-install-recommends ca-certificates curl python3 openssl
    fi
fi
cat > "$work/pins" <<'PINS'
bea8a6dc2ee698969854ad3fb6fd2188aab8776d2e3cfc1d0d76eb7376eceb30  pveups-update.sh
58303188b4705b6f0194e8c17e209b59677823b47aba0315040fb98c08084851  src/pveups-web.py
f21c8672acd48e2861600ef6295ca4781637d629bbbf8fa9467d7091d1a012bf  src/pveups.py
PINS
if [[ -n ${PVEUPS_COMMIT:-} ]]; then
    [[ $PVEUPS_COMMIT =~ ^[a-f0-9]{40}$ ]]
    src=$work
    mkdir "$work/src"
    while read -r digest file; do
        curl -q -fsS --proto '=https' --max-time 90 --connect-timeout 10 "https://raw.githubusercontent.com/Ghost47Killer/localpve-ups/$PVEUPS_COMMIT/$file" -o "$work/$file"
    done < "$work/pins"
fi
echo 'Verifying canonical release files'
(cd "$src"; sha256sum -c --strict "$work/pins")
for file in pveups.py pveups-web.py; do
    python3 -I "$src/src/$file" self-test
done
bash -n "$src/pveups-update.sh"
bash "$src/pveups-update.sh" --self-test
if [[ $mode == --self-test ]]; then exit 0; fi
if [[ $mode == --build-only ]]; then
    dest=$(mktemp -d "$PWD/pveups-build.XXXXXXXX")
    install -m 600 "$src"/src/pveups{,-web}.py "$dest/"
    echo "Build output: $dest"
    exit 0
fi
echo 'Installing PVEUPS v1.0.0'
sudo -v
if ! sudo test -x /usr/sbin/sshd || ! command -v ip; then
    sudo apt-get update
    sudo apt-get install -y --no-install-recommends openssh-server iproute2
fi
sudo -- /usr/bin/python3 -I "$src/src/pveups.py" install "${SSH_CONNECTION:-}"
if [[ ! -e "$HOME/pveups-update.sh" && ! -L "$HOME/pveups-update.sh" ]]; then
    install -m 700 "$src/pveups-update.sh" "$HOME/pveups-update.sh"
else
    echo 'Existing updater retained. Compare its checksum with the current release before use.'
fi
echo 'Installation complete. Future updates use bash ~/pveups-update.sh'
