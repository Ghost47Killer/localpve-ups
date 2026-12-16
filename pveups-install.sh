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
    [[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]] && ! systemd-detect-virt --container --quiet &&
        grep -qx 'VERSION_ID="13"' /etc/os-release && grep -qx 'ID=debian' /etc/os-release ||
        { echo 'Use a normal sudo administrator on a dedicated Debian 13 VM or physical PC.' >&2; exit 1; }
    if ! systemd-detect-virt --vm --quiet; then
        echo "WARNING: Dedicated physical controller only. Installs a default-deny firewall and disables forwarding."
        read -r -p "Type DEDICATED to confirm this PC has no other role: " confirmation </dev/tty
        [[ $confirmation == DEDICATED ]] || exit 1
    fi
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
3cdb30f7469f913422672af0a993316557b29436db758d968103f5c1d417e9c9  pveups-update.sh
e8dc2b9b010a6024fe23583fea67be9f6069c3b6253db52dbf39e8e38bbbd794  src/pveups-web.py
2e924bf45cc00e95397602164546bcc09a0a8e129d76694b8c6954aa12c6c0a4  src/pveups.py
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
# Install the single production updater. Legacy preference files are ignored.
# Do not silently retain an incompatible launcher or follow a home symlink.
check_update_home(){
    local dest=$1 launcher=$2
    if [[ -L "$dest/pveups-update.sh" || -L "$dest/.pveups-update-channel" ]]; then
        echo 'Unsafe updater launcher or channel preference symlink.' >&2; return 1
    fi
    if [[ -e "$dest/pveups-update.sh" ]] && { [[ ! -f "$dest/pveups-update.sh" ]] || ! cmp -s "$launcher" "$dest/pveups-update.sh"; }; then
        echo 'Existing different updater found. Back it up and remove it before fresh installation.' >&2; return 1
    fi
    if [[ -e "$dest/.pveups-update-channel" && ! -f "$dest/.pveups-update-channel" ]]; then
        echo 'Unsafe updater channel preference.' >&2; return 1
    fi
}
configure_update_home(){
    local dest=$1 launcher=$2
    check_update_home "$dest" "$launcher" || return 1
    if [[ ! -e "$dest/pveups-update.sh" ]]; then
        install -m 700 "$launcher" "$dest/pveups-update.sh"
    else
        chmod 700 "$dest/pveups-update.sh"
    fi
}
if [[ $mode == --self-test ]]; then
    mkdir "$work/test-home"
    configure_update_home "$work/test-home" "$src/pveups-update.sh"
    cmp -s "$src/pveups-update.sh" "$work/test-home/pveups-update.sh"
    [[ ! -e "$work/test-home/.pveups-update-channel" ]]
    configure_update_home "$work/test-home" "$src/pveups-update.sh"
    printf 'stale launcher\n' > "$work/test-home/pveups-update.sh"
    if check_update_home "$work/test-home" "$src/pveups-update.sh"; then
        echo 'FAIL: incompatible launcher accepted.' >&2; exit 1
    fi
    echo 'PASS: single production updater installation, no channel preference and stale launcher refusal.'
    exit 0
fi
if [[ $mode == --build-only ]]; then
    dest=$(mktemp -d "$PWD/pveups-build.XXXXXXXX")
    install -m 600 "$src"/src/pveups{,-web}.py "$dest/"
    echo "Build output: $dest"
    exit 0
fi
check_update_home "$HOME" "$src/pveups-update.sh"
echo 'Installing PVEUPS v1.0.7'
sudo -v
if ! sudo test -x /usr/sbin/sshd || ! command -v ip; then
    sudo apt-get update
    sudo apt-get install -y --no-install-recommends openssh-server iproute2
fi
sudo -- /usr/bin/python3 -I "$src/src/pveups.py" install "${SSH_CONNECTION:-}" "${PVEUPS_COMMIT:-}"
configure_update_home "$HOME" "$src/pveups-update.sh"
echo 'Installation complete. Production updater installed.'
echo 'Future updates use bash ~/pveups-update.sh'
