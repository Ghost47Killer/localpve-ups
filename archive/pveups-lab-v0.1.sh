#!/bin/bash
set -Eeuo pipefail
clear 2>/dev/null || true
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
user=pveups-lab
base=/var/lib/pveups-lab-ssh
shell=/usr/local/libexec/pveups-lab-shell
rule=/etc/sudoers.d/pveups-lab
state=/root/pveups-lab
fail(){ printf 'ERROR: %s\n' "$*" >&2; exit 1; }
ask(){ read -r -p "$1" REPLY; [[ -n $REPLY ]] || fail 'Empty input'; }
need(){ command -v "$1" >/dev/null || fail "Missing command: $1"; }
valid_ip(){ local a b c d x; [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1; IFS=. read -r a b c d <<< "$1"; for x in "$a" "$b" "$c" "$d"; do [[ $x == 0 || $x != 0* ]] && ((10#$x <= 255)) || return 1; done; }
keyline(){ local kind data rest; read -r kind data rest <<< "$1"; [[ $kind == ssh-ed25519 && $data =~ ^[A-Za-z0-9+/]+={0,2}$ ]] || fail 'Expected an Ed25519 public key'; printf '%s %s' "$kind" "$data"; }
[[ $EUID == 0 ]] || fail 'Run with sudo or as root.'
case ${1:-} in
vm-prepare)
  [[ ! -x /usr/bin/pveversion ]] || fail 'Run this mode in Debian VM, not Proxmox host.'
  printf 'Installing SSH client and SNMP utilities; temporary package egress required.\n'
  apt-get update
  apt-get install -y --no-install-recommends openssh-client snmp
  install -d -m 0700 "$state"
  if [[ ! -f $state/id_ed25519 ]]; then ssh-keygen -q -t ed25519 -N '' -C pveups-lab -f "$state/id_ed25519"; fi
  ssh-keygen -y -f "$state/id_ed25519" > "$state/id_ed25519.pub"
  printf '\n===== VM PUBLIC KEY (copy to Proxmox) =====\n'; cat "$state/id_ed25519.pub"
  printf '\n===== VM IPv4 addresses =====\n'; ip -br -4 addr
  ;;
host-setup)
  need pveversion; need sudo; need visudo; need sshd; need ssh-keygen
  [[ -x /usr/bin/systemctl && -f /etc/ssh/ssh_host_ed25519_key.pub ]] || fail 'Missing systemctl or Ed25519 SSH host key.'
  sshd -t
  ask 'PVEUPS VM source IPv4 (management interface): '; src=$REPLY; valid_ip "$src" || fail 'Invalid IPv4'
  ask 'Paste VM public key: '; key=$(keyline "$REPLY")
  printf '%s\n' "$key" | ssh-keygen -lf /dev/stdin >/dev/null || fail 'Invalid public key'
  if getent passwd "$user" >/dev/null || [[ -e $base || -e $shell || -e $rule ]]; then
    fail 'Existing lab account or files detected. Inspect or use host-remove for a prior installation; nothing overwritten.'
  fi
  # Conservative preflight for ordinary Debian/Proxmox sshd policy.
  effective=$(sshd -T -C "user=$user,host=$src,addr=$src")
  for setting in 'pubkeyauthentication yes' 'authorizedkeyscommand none' 'trustedusercakeys none' 'forcecommand none' 'strictmodes yes' 'usepam yes'; do
    grep -Fxq "$setting" <<< "$effective" || fail "Custom SSH policy: expected $setting; review manually."
  done
  grep -Eq '^authorizedkeysfile .*([^[:space:]]+ )?\.?ssh/authorized_keys( |$)' <<< "$effective" || fail 'Custom AuthorizedKeysFile; review manually.'
  read -r -p 'Create restricted lab account and shutdown-only sudo rule? [Y/n]: ' ok
  [[ ${ok,,} == '' || ${ok,,} == y || ${ok,,} == yes ]] || exit 0
  install -d -m 0755 /usr/local/libexec
  install -d -m 0755 "$base" "$base/.ssh"
  cat > "$shell" <<'RECEIVER'
#!/bin/sh
# This lab login shell NEVER invokes poweroff. It only lists sudo authorization.
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
if [ "$#" -ne 2 ] || [ "$1" != '-c' ] || [ "$2" != 'pveups-lab-receiver' ] || [ "${SSH_ORIGINAL_COMMAND-}" != 'shutdown' ]; then
  /usr/bin/logger -t pveups-lab -- 'Rejected non-shutdown request' || :
  printf '%s\n' 'PVEUPS_REJECTED'; exit 126
fi
if ! /usr/bin/sudo -n -l -- /usr/bin/systemctl poweroff >/dev/null 2>&1; then
  /usr/bin/logger -t pveups-lab -- 'Shutdown request received; sudo authorization failed' || :
  printf '%s\n' 'PVEUPS_SUDO_DENIED'; exit 1
fi
/usr/bin/logger -t pveups-lab -- 'Shutdown request received; sudo policy matched; dry run only' || exit 1
printf '%s\n' 'PVEUPS_ACK_DRY_RUN'
RECEIVER
  chmod 0755 "$shell"; chown root:root "$shell"
  useradd --system --user-group --no-create-home --home-dir "$base" --shell "$shell" "$user"
  passwd -l "$user" >/dev/null
  printf 'from="%s",restrict,command="pveups-lab-receiver" %s\n' "$src" "$key" > "$base/.ssh/authorized_keys"
  chown -R root:root "$base"; chmod 0644 "$base/.ssh/authorized_keys"
  tmp=$(mktemp /etc/sudoers.d/.pveups-lab.XXXXXX)
  trap 'rm -f -- "$tmp"' EXIT
  printf '%s ALL=(root) NOPASSWD: /usr/bin/systemctl poweroff\n' "$user" > "$tmp"
  chmod 0440 "$tmp"; visudo -cf "$tmp"
  mv -T "$tmp" "$rule"; if ! visudo -c; then rm -f "$rule"; fail 'Combined sudoers invalid; rule removed.'; fi
  printf '\n===== Effective sudo permissions =====\n'; sudo -l -U "$user"
  sudo -l -U "$user" -- /usr/bin/systemctl poweroff >/dev/null || fail 'Poweroff permission missing'
  for denied in '/usr/bin/systemctl reboot' '/usr/bin/systemctl poweroff --force' '/bin/sh' '/usr/bin/pvecm expected 1'; do
    read -r -a argv <<< "$denied"
    if sudo -l -U "$user" -- "${argv[@]}" >/dev/null 2>&1; then rm -f "$rule"; fail "Unexpected sudo permission: $denied; lab rule removed."; fi
  done
  printf '\n===== PROXMOX HOST PUBLIC KEY (copy from trusted console) =====\n'; cat /etc/ssh/ssh_host_ed25519_key.pub
  printf '\nHost configured. Receiver is dry-run only. No SSH daemon restart or cluster change.\n'
  ;;
vm-test)
  need ssh; [[ -f $state/id_ed25519 ]] || fail 'Run vm-prepare first'
  ask 'Proxmox management IPv4: '; host=$REPLY; valid_ip "$host" || fail 'Invalid IPv4'
  printf 'Route to Proxmox: '; ip -4 route get "$host"
  ask 'Paste Proxmox Ed25519 HOST public key from trusted console: '; key=$(keyline "$REPLY")
  printf '%s %s\n' "$host" "$key" > "$state/known_hosts"
  sshcmd=(ssh -F /dev/null -T -o BatchMode=yes -o ConnectTimeout=5 -o ConnectionAttempts=1 -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$state/known_hosts" -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o ClearAllForwardings=yes -o PreferredAuthentications=publickey -i "$state/id_ed25519")
  dst="$user@$host"
  printf '\n===== Shutdown request (DRY RUN) =====\n'
  if out=$(timeout 15 "${sshcmd[@]}" "$dst" shutdown); then printf '%s\n' "$out"; else fail 'SSH or sudo authorization failed; check host log and VM source IP'; fi
  [[ $out == PVEUPS_ACK_DRY_RUN ]] || fail 'Expected exact dry-run acknowledgment'
  for req in 'id' 'reboot' 'shutdown --force' 'pvecm expected 1' ''; do
    rc=0; out=$(timeout 15 "${sshcmd[@]}" "$dst" "$req" 2>&1) || rc=$?
    [[ $rc == 126 && $out == *PVEUPS_REJECTED* ]] || fail "Unexpected result for [$req]: exit $rc: $out"
    printf 'PASS: rejected [%s]\n' "${req:-interactive shell}"
  done
  printf '\nPASS: exact shutdown request acknowledged; other requests denied. Host was NOT powered off.\n'
  ;;
vm-snmp)
  need snmpget; ask 'UPS IPv4: '; ups=$REPLY; valid_ip "$ups" || fail 'Invalid IPv4'
  printf 'Route to UPS: '; ip -4 route get "$ups"
  read -r -p 'SNMP version [3/2c] (default 3): ' ver; ver=${ver:-3}
  # Net-SNMP reads secrets from a private temporary configuration, not process arguments.
  cfg=$(mktemp -d "$state/snmp.XXXXXX"); trap 'rm -rf -- "$cfg"' EXIT
  # Restrict test credential alphabet so Net-SNMP config parsing is unambiguous.
  secret(){ local var=$1 prompt=$2 value; read -r -s -p "$prompt" value; printf '\n' >&2; [[ $value =~ ^[A-Za-z0-9_@%+=:.,!/-]+$ ]] || fail 'Use a lab credential with supported characters (letters, digits, _@%+=:.,!/-).'; printf -v "$var" '%s' "$value"; }
  case $ver in
    3) ask 'SNMPv3 read-only username: '; snuser=$REPLY; [[ $snuser =~ ^[A-Za-z0-9_.-]+$ ]] || fail 'Unsupported username characters'
       read -r -p 'Authentication protocol [SHA/SHA-256] (default SHA-256): ' auth; auth=${auth:-SHA-256}; [[ $auth == SHA || $auth == SHA-256 ]] || fail 'Unsupported auth protocol'
       secret authpass 'Authentication passphrase: '; secret privpass 'AES privacy passphrase: '
       (( ${#authpass} >= 8 && ${#privpass} >= 8 )) || fail 'SNMPv3 passphrases must be at least 8 characters'
       printf 'defVersion 3\ndefSecurityName %s\ndefSecurityLevel authPriv\ndefAuthType %s\ndefPrivType AES\ndefAuthPassphrase %s\ndefPrivPassphrase %s\n' "$snuser" "$auth" "$authpass" "$privpass" > "$cfg/snmp.conf"
       unset authpass privpass;;
    2c) secret community 'Read-only community: '; printf 'defVersion 2c\ndefCommunity %s\n' "$community" > "$cfg/snmp.conf"; unset community;;
    *) fail 'Only v3 authPriv and v2c are supported in this test';;
  esac
  root=.1.3.6.1.2.1.33.1
  names=(Manufacturer Model BatteryStatus SecondsOnBattery RuntimeMinutes ChargePercent OutputSource)
  oids=(1.1.0 1.2.0 2.1.0 2.2.0 2.3.0 2.4.0 4.1.0)
  errors=0
  for i in "${!oids[@]}"; do
    printf '%-20s ' "${names[i]}:"
    if out=$(SNMPCONFPATH="$cfg" snmpget -v "$ver" -t 2 -r 1 -On -Oqv "udp:$ups:161" "$root.${oids[i]}" 2>&1) && [[ $out != *'No Such'* && $out != *'Unknown'* && -n $out ]]; then printf '%s\n' "$out"; else printf 'FAIL: %s\n' "$out"; errors=1; fi
  done
  printf '\nOutputSource: 3=normal, 4=bypass, 5=battery; other values require interpretation.\nBatteryStatus: 2=normal, 3=low, 4=depleted.\nRead-only test; no SNMP SET operations.\n'
  exit "$errors"
  ;;
host-remove)
  need pveversion
  if getent passwd "$user" >/dev/null; then
    [[ $(getent passwd "$user" | cut -d: -f6,7) == "$base:$shell" ]] || fail 'Account is not the expected lab account; refusing cleanup.'
  else fail 'Lab account missing; inspect any leftover files manually.'; fi
  read -r -p 'Remove the dedicated PVEUPS lab account, key and sudo rule? [y/N]: ' ok
  [[ ${ok,,} == y || ${ok,,} == yes ]] || exit 0
  rm -f -- "$rule" "$base/.ssh/authorized_keys"
  userdel "$user"; rm -f -- "$shell"; rmdir "$base/.ssh" "$base" 2>/dev/null || true
  visudo -c; printf 'Lab authorization removed.\n'
  ;;
*) printf 'Usage: %s {vm-prepare|host-setup|vm-test|vm-snmp|host-remove}\n' "$0"; exit 2;;
esac
