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
d3389f2d830c8442d33968673534e0c1289c2deae64f193852654af1b76410b8  pveups-update.sh
de1b3fcb0b9682eed7c384ef3edf4c8b8fb2f1a9c89d4502348b41ac58a7e38b  src/pveups-web.py
72670585f072e5df373da386f43c75dc86ab076150873bd6556a339e22cb522d  src/pveups.py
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
# Installing this candidate explicitly opts into verified development updates.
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
    local dest=$1 launcher=$2 next
    check_update_home "$dest" "$launcher" || return 1
    if [[ ! -e "$dest/pveups-update.sh" ]]; then
        install -m 700 "$launcher" "$dest/pveups-update.sh"
    else
        chmod 700 "$dest/pveups-update.sh"
    fi
    next=$(mktemp "$dest/.pveups-channel.XXXXXXXX")
    printf '%s\n' development > "$next"
    mv -fT -- "$next" "$dest/.pveups-update-channel"
}
if [[ $mode == --self-test ]]; then
    mkdir "$work/test-home"
    configure_update_home "$work/test-home" "$src/pveups-update.sh"
    cmp -s "$src/pveups-update.sh" "$work/test-home/pveups-update.sh"
    [[ $(cat "$work/test-home/.pveups-update-channel") == development ]]
    configure_update_home "$work/test-home" "$src/pveups-update.sh"
    printf 'stale launcher\n' > "$work/test-home/pveups-update.sh"
    if check_update_home "$work/test-home" "$src/pveups-update.sh"; then
        echo 'FAIL: incompatible launcher accepted.' >&2; exit 1
    fi
    echo 'PASS: fresh candidate updater installation, default development channel and stale launcher refusal.'
    exit 0
fi
if [[ $mode == --build-only ]]; then
    dest=$(mktemp -d "$PWD/pveups-build.XXXXXXXX")
    install -m 600 "$src"/src/pveups{,-web}.py "$dest/"
    echo "Build output: $dest"
    exit 0
fi
check_update_home "$HOME" "$src/pveups-update.sh"
echo 'Installing PVEUPS v1.0.2'
sudo -v
if ! sudo test -x /usr/sbin/sshd || ! command -v ip; then
    sudo apt-get update
    sudo apt-get install -y --no-install-recommends openssh-server iproute2
fi
sudo -- /usr/bin/python3 -I "$src/src/pveups.py" install "${SSH_CONNECTION:-}"
sudo install -o root -g root -m 700 "$src/pveups-update.sh" /usr/local/libexec/pveups-update.sh
configure_update_home "$HOME" "$src/pveups-update.sh"
echo 'Installation complete. Verified development channel selected.'
echo 'Future updates use bash ~/pveups-update.sh'
