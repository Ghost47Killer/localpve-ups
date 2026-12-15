"""Build reviewed v2 host artifacts only. No installation or root execution."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy

ROOT=Path(__file__).resolve().parents[1]
HELPER="/usr/local/libexec/pveups-receiver-v2-root"
STATE="/var/lib/pveups-host-v2"


def render(legacy,commands,protocol):
    def replace_once(text,old,new):
        if text.count(old)!=1:
            raise ValueError("Legacy receiver shape differs; review v2 generator.")
        return text.replace(old,new)
    # Retain check and read-only cluster queries. Remove BOTH legacy power verbs.
    cutoff='elif [ "$SSH_ORIGINAL_COMMAND" = guest-stop-v1 ]; then'
    if legacy.count(cutoff)!=1:
        raise ValueError("Unexpected legacy power branch.")
    shell=legacy.split(cutoff)[0]
    shell=replace_once(shell,'check|capabilities-v1|pveups-poweroff-v1|cluster-capabilities-v1|cluster-info-v1|guest-status-v1|guest-stop-v1)',
                       'check|capabilities-v2|cluster-capabilities-v1|cluster-info-v1|guest-status-v1|pveups-v2\\ *)')
    shell=replace_once(shell,'/usr/bin/sudo -n -l -- /usr/bin/systemctl poweroff','/usr/bin/sudo -n -l -- '+HELPER)
    shell=replace_once(shell,'/usr/bin/sudo -n -l -- /usr/bin/systemd-run --unit=pveups-guest-stop.service --collect --no-block /usr/bin/pvenode stopall --force-stop 0 --timeout 120','/usr/bin/sudo -n -l -- '+HELPER)
    shell=replace_once(shell,'elif [ "$SSH_ORIGINAL_COMMAND" = capabilities-v1 ]; then','elif [ "$SSH_ORIGINAL_COMMAND" = capabilities-v2 ]; then')
    shell=replace_once(shell,"    printf 'PVEUPS_CAP_GRACEFUL_V1\n'","    stamp=$(/usr/bin/date +%s) || exit 1\n    printf 'PVEUPS_CAP_GRACEFUL_V2 %s\\n' \"$stamp\"")
    shell+='''else
    /usr/bin/logger -t pveups -- 'Authorized v2 request; expiry and identity checked by fixed helper' || exit 1
    printf '%s' "$SSH_ORIGINAL_COMMAND" | /usr/bin/sudo -n -- /usr/local/libexec/pveups-receiver-v2-root
fi
'''
    helper="#!/usr/bin/python3 -I\n"+protocol.rstrip()+'''
 
def main():
    import pwd
    import signal
    import sys
    try:
        user=pwd.getpwnam("pveups")
        if (os.geteuid()!=0 or len(sys.argv)!=1 or os.environ.get("SUDO_USER")!="pveups"
                or os.environ.get("SUDO_UID")!=str(user.pw_uid) or user.pw_uid==0):
            raise Refused("Invalid helper caller.")
        signal.alarm(5)
        raw=sys.stdin.buffer.read(161).decode("ascii")
        signal.alarm(0)
        print(execute_request(raw,Path("/var/lib/pveups-host-v2")),flush=True)
    except Exception:
        print("PVEUPS_V2_REFUSED",flush=True)
        sys.exit(1)

if __name__=="__main__":
    main()
'''
    # The empty sudo argument list is intentional; all input is bounded stdin.
    if len(commands)!=6 or commands[0]!="/usr/bin/systemctl poweroff" or not commands[1].startswith("/usr/bin/systemd-run "):
        raise ValueError("Legacy sudo inventory differs.")
    sudo="pveups ALL=(root) NOPASSWD: "+", ".join([HELPER+' ""',*commands[2:]])+"\n"
    compile(helper,"receiver-v2-root","exec")
    return {"pveups-receiver":shell,"pveups-receiver-v2-root":helper,"pveups-v2.sudoers":sudo}


def artifacts():
    c=runpy.run_path(str(ROOT/"src/pveups.py"))
    return render(c["RECEIVER"],c["SUDO_COMMANDS"],(ROOT/"src/pveups_modules/receiver_protocol.py").read_text())


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    args=parser.parse_args()
    args.output.mkdir(mode=0o700,exist_ok=False)
    result=artifacts()
    for name,value in result.items():
        (args.output/name).write_text(value)
        (args.output/name).chmod(0o600)
    (args.output/"SHA256SUMS").write_text("".join(hashlib.sha256(value.encode()).hexdigest()+"  "+name+"\n" for name,value in sorted(result.items())))
    print("Candidate files generated only. Do not install until migration, rollback and real restricted SSH tests pass.")

if __name__=="__main__":
    main()
