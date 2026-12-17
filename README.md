# UPS Control v1.0.10

UPS Control monitors up to 20 network UPS devices and coordinates graceful shutdown for up to 32 standalone or clustered Proxmox VE nodes. Track power history and events, assign redundant feeds with ANY/ALL policies, and set global or per-device thresholds. Manual shutdown requires two confirmations.

**[Current approved production release](release-channel.json)** · [Changelog](CHANGELOG.md)

## Install

Use a dedicated Debian 13 VM or physical PC with a stable management IPv4 address, a sudo administrator, independent console access and temporary internet access. Keep the controller off Proxmox hosts and out of containers. Allow HTTPS on TCP 8443 from trusted browsers, SSH on TCP 22 for administration and enrolled hosts, and access to the UPS monitoring endpoints.

1. Take a snapshot or backup. The installer applies a default-deny firewall and disables forwarding.
2. Run the **[verified fresh installation command](docs/INSTALL.md#fresh-installation--copy-and-paste)** in Bash. It checks the approved main commit, workflow results and SHA-256 before launching the installer.
3. Choose the management interface and trusted sources. Open the printed HTTPS address, verify the certificate fingerprint against the console and sign in as `admin` with the generated password.

<details>
<summary>Copy the verified fresh installation command</summary>

```bash
clear
(
    set -euo pipefail
    umask 077
    [[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]] &&
        ! systemd-detect-virt --container --quiet &&
        grep -qx 'VERSION_ID="13"' /etc/os-release && grep -qx 'ID=debian' /etc/os-release ||
        { echo 'Use a normal administrator on dedicated Debian 13.' >&2; exit 1; }
    sudo -v
    if ! command -v curl >/dev/null || ! command -v python3 >/dev/null ||
       [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
        sudo apt-get update
        sudo apt-get install -y curl ca-certificates python3
    fi
    REPO=Ghost47Killer/localpve-ups
    WORK=$(mktemp -d)
    trap 'rm -rf -- "$WORK"' EXIT
    curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 60 \
        "https://raw.githubusercontent.com/$REPO/main/release-channel.json" -o "$WORK/head.json"
    identity=$(python3 -I - "$WORK/head.json" <<'PY'
import json,re,sys
d=json.load(open(sys.argv[1]))
s=d.get("commit","")
v=d.get("version","")
if not isinstance(v,str) or not re.fullmatch(r"1\.0\.(0|[1-9][0-9]?)",v) or not re.fullmatch(r"[a-f0-9]{40}",s):
    sys.exit("No compatible approved production release")
anchors=([f"0.3.{i}" for i in range(2,6)]+[f"0.4.{i}" for i in range(11)]+
         [f"0.5.{i}" for i in range(5)]+[f"1.0.{i}" for i in range(int(v[4:])+1)])
if len(anchors)>100 or d.get("migrations")!=anchors: sys.exit("Invalid migration history")
if type(d.get("run_id")) is not int or d["run_id"] <= 0: sys.exit("Invalid regression run")
print(s,d["run_id"],v)
PY
)
    read -r PVEUPS_COMMIT run_id target_version <<< "$identity"
    export PVEUPS_COMMIT
    curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 60 \
        "https://api.github.com/repos/$REPO/actions/workflows/lab-regression.yml/runs?branch=main&event=push&head_sha=$PVEUPS_COMMIT&per_page=20" -o "$WORK/ci.json"
    python3 -I - "$WORK/ci.json" "$PVEUPS_COMMIT" "$REPO" "$run_id" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
runs=[r for r in d.get("workflow_runs",[]) if r.get("head_sha")==sys.argv[2]
      and r.get("head_branch")=="main" and r.get("event")=="push"]
if not runs:
    sys.exit("No exact-main regression. Installation stopped.")
r=max(runs,key=lambda r:r["id"])
if not (r.get("id")==int(sys.argv[4]) and r.get("repository",{}).get("full_name")==sys.argv[3]
        and r.get("path")==".github/workflows/lab-regression.yml"
        and r.get("status")=="completed" and r.get("conclusion")=="success"):
    sys.exit("Exact-main regression not successful. Installation stopped.")
PY
    if (( ${target_version##*.} >= 7 )); then
        curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 60 \
            "https://api.github.com/repos/$REPO/actions/workflows/security.yml/runs?branch=main&event=push&head_sha=$PVEUPS_COMMIT&per_page=20" -o "$WORK/security.json"
        python3 -I - "$WORK/security.json" "$PVEUPS_COMMIT" "$REPO" <<'PYSEC'
import json,sys
runs=[r for r in json.load(open(sys.argv[1])).get("workflow_runs",[])
      if r.get("head_sha")==sys.argv[2] and r.get("head_branch")=="main"
      and r.get("event")=="push" and type(r.get("id")) is int and r["id"]>0
      and r.get("name")=="PVEUPS security checks" and r.get("path")==".github/workflows/security.yml"
      and r.get("repository",{}).get("full_name")==sys.argv[3]]
if not runs: sys.exit("No exact-main security receipt.")
r=max(runs,key=lambda r:r["id"])
if r.get("status")!="completed" or r.get("conclusion")!="success": sys.exit("Exact-main security check not successful.")
PYSEC
    fi
    for file in SHA256SUMS pveups-install.sh; do
        curl -q -fsS --proto '=https' --connect-timeout 10 --max-time 120 \
            "https://raw.githubusercontent.com/$REPO/$PVEUPS_COMMIT/$file" -o "$WORK/$file"
    done
    (cd "$WORK"; python3 -I - <<'PY'
import pathlib,re,hashlib
lines=pathlib.Path("SHA256SUMS").read_text().splitlines()
matches=[m.group(1) for line in lines if (m:=re.fullmatch(r"([a-f0-9]{64})  pveups-install\.sh",line))]
if len(matches)!=1 or hashlib.sha256(pathlib.Path("pveups-install.sh").read_bytes()).hexdigest()!=matches[0]:
    raise SystemExit("Installer checksum mismatch")
PY
    )
    bash -n "$WORK/pveups-install.sh"
    bash "$WORK/pveups-install.sh" install </dev/tty
)
```
</details>

## Configure protection

Add and test each UPS. Monitoring normally starts when you save the first device. Enroll each node, independently verify its SSH host key, assign feeds and review cluster membership and shutdown order.

**UPS Control can power off real hosts.** Automatic protection starts off. Complete [site validation](docs/VALIDATION.md) before enabling it. Disarm before changing shutdown settings. Any configured NUT endpoint keeps the entire controller in monitoring-only mode.

[Monitoring and thresholds](docs/UPS-ONLY.md) · [UPS compatibility](docs/UPS-RUNTIME-COMPATIBILITY.md) · [Cluster shutdown](docs/CLUSTER-SHUTDOWN.md) · [Shutdown stages](docs/SHUTDOWN-STAGES.md)

## Update and recover

Back up first. On standard installations open **Update UPS Control → GitHub application update**, review the approved release and authorize with your password. An update may temporarily disarm protection and restore it after safety checks. Verify the installed version and receiver readiness afterward. Standard updates trust GitHub and the maintainers. Signed-only systems require signed staging.

[Dashboard setup, SSH updates and rollback](docs/LOCAL-APPLIANCE.md) · [Password reset](docs/INSTALL.md#reset-the-web-administrator-password) · [Access recovery](docs/INSTALL.md#recovery) · [Node removal](docs/INSTALL.md#remove-and-re-enroll-a-node) · [Receiver migration](docs/RECEIVER-V2-MIGRATION.md) · [Incident recovery](docs/INCIDENT-RECONCILIATION.md) · [Optional services](docs/OPTIONAL-SERVICES.md) · [Security](docs/SECURITY.md)
