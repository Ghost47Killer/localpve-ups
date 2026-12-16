# Updating a PVEUPS controller

## Update from GitHub in the dashboard

**Coming from v1.0.7 or earlier?** If the dashboard updater is unavailable or incorrectly requires the v1.0.5 baseline, use the [PowerShell bootstrap](#one-time-launcher-bootstrap-for-v100v104) once after the fixed release is published. Signed-only installations must stay on the signed procedure. Never remove a trust marker or use a standard update to switch modes.

For standard installations, choose the dashboard or SSH. Both trust GitHub and the repository maintainers. A compromised GitHub release could install privileged code. Neither accepts file uploads or alternate repositories. Back up first, keep independent console access and disable automatic protection before maintenance.

1. On a compatible fixed release, sign in as the normal administrator over SSH or at the trusted VM console. Enable the optional dashboard service once. This also provisions the isolated theme download account and theme service. No download starts during setup.

   `sudo python3 -I /usr/local/libexec/pveups-web.py provision-github-update`

2. Open **Update UPS Control → GitHub application update**. Enter the current dashboard administrator password, select **Check GitHub**, then refresh Settings after the check finishes.
3. Review the exact version and commit. Within ten minutes enter your password again and select **Confirm and update**. The service rechecks the pin, main push regression, history, revision ancestry and file checksums. It closes temporary download access before replacement. An altered release requires a new check.
4. Monitoring may restart. Sign in again, check the version and review receiver readiness. Keep automatic protection off until validation is complete. For failure or interruption inspect `sudo journalctl -u pveups-github-update.service -n 40` privately on the console. Verify the installed files and recovery state before retrying. Never clear a maintenance marker to force a retry.

The dashboard supports newer 1.0.x releases with compatible migration code. It does not write to your SSH home directory. If the home launcher is too old for the next release, follow that version's verified replacement instructions. The v1.0.6 normal update dialog no longer offers a separate theme update. Signed-only installations use the console-staged workflow; no trust marker is removed.

## GitHub-hosted updater over SSH

For ordinary approved updates use the current, verified launcher from the normal VM administrator account.

```bash
clear
bash ~/pveups-update.sh
```

The single Production updater reads the approved release manifest on main. Use the [live channel](../release-channel.json) to check availability. Standard updates trust GitHub and the maintainers. Signed-only installations must use signed staging. Never remove trust markers to run this launcher. `--check` compares without installing; `--repair` uses the normal verified synchronization path. The legacy development flag is rejected and saved preferences are ignored. Same-version code and unit changes are refreshed transactionally; application and launcher bytes are verified after deployment. Configuration and secrets are not synchronized from GitHub. A real migration disables protection and requires explicit re-enablement. A missing/unsafe firewall or configuration requires console recovery. The root-owned revision marker prevents older or divergent revisions once established. Older launchers have fixed version limits. Replace once using the verified bootstrap below; the fixed launcher supports later compatible releases within the 100-entry inventory. A v1 installation ahead of the approved release will refuse to downgrade. Older historical launchers may restrict versions to 0.x; use the direct deployment path below. The updater requires direct IPv4 DNS and GitHub HTTPS. It temporarily permits the invoking UID to use configured DNS servers and two resolved GitHub destinations. A timer reapplies the managed firewall after abnormal termination. Verify cleanup from the console if interrupted. Local DNS proxies that need separate outbound access can require administrator configuration.

The launcher validates ordered version history, a 40-character commit, successful push workflow and checksums from that commit. It closes download access before migration. Historical migrations in [updates](../updates/) remain available for local versions from 0.3.2 through 0.5.4. Upgrade and verify the old appliance at 0.5.4 before moving to the current approved 1.0.x release. Future production releases must include a complete payload and a migration that explicitly supports their incoming versions.

<a id="one-time-launcher-bootstrap-for-v100v104"></a>

## One-time verified launcher bootstrap

The launcher below is fetched from the latest approved production commit and checked against its manifest. Existing controllers with a blocked browser updater must use this trusted path once after the fixed release is published.

Use a maintenance window, take a private VM snapshot, disable automatic protection, and keep independent console access. From a trusted Windows workstation with authorized SSH access and OpenSSH client installed, paste the following into PowerShell. Verify the VM's SSH host key independently before accepting it. The launcher is fetched from an immutable passing application commit resolved from main. Its SHA-256 is checked against that commit's manifest before transfer and again on the controller. This trusts GitHub and repository maintainers, not an independent signature. The managed firewall is not relaxed for this transfer.

```powershell
Clear-Host
& {
    $ErrorActionPreference = 'Stop'
    $repo = 'Ghost47Killer/localpve-ups'
    $head = Invoke-RestMethod "https://raw.githubusercontent.com/$repo/main/release-channel.json"
    $commit = $head.commit
    if ($head.version -cnotmatch '^1\.0\.(0|[1-9][0-9]?)
    $runs = Invoke-RestMethod "https://api.github.com/repos/$repo/actions/workflows/lab-regression.yml/runs?branch=main&event=push&head_sha=$commit&per_page=20"
    $ci = $runs.workflow_runs | Where-Object { $_.head_sha -eq $commit -and $_.head_branch -eq 'main' -and $_.event -eq 'push' } | Sort-Object id -Descending | Select-Object -First 1
    if ($null -eq $ci -or $ci.id -ne $head.run_id -or $ci.conclusion -ne 'success' -or $ci.status -ne 'completed' -or $ci.path -ne '.github/workflows/lab-regression.yml' -or $ci.repository.full_name -ne $repo) { throw 'Exact-main regression not verified.' }
    if ($patch -ge 7) {
        $securityRuns = Invoke-RestMethod "https://api.github.com/repos/$repo/actions/workflows/security.yml/runs?branch=main&event=push&head_sha=$commit&per_page=20"
        $security = $securityRuns.workflow_runs | Where-Object { $_.head_sha -eq $commit -and $_.head_branch -eq 'main' -and $_.event -eq 'push' -and $_.name -eq 'PVEUPS security checks' -and $_.path -eq '.github/workflows/security.yml' -and $_.repository.full_name -eq $repo } | Sort-Object id -Descending | Select-Object -First 1
        if ($null -eq $security -or $security.status -ne 'completed' -or $security.conclusion -ne 'success') { throw 'Exact-main security check not successful.' }
    }
    $manifest = (Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/$repo/$commit/SHA256SUMS").Content
    $pins = @($manifest -split '\r?\n' | Where-Object { $_ -cmatch '^[a-f0-9]{64}  pveups-update\.sh$' })
    if ($pins.Count -ne 1) { throw 'Missing or ambiguous launcher checksum.' }
    $digest = $pins[0].Substring(0,64)
    $target = Read-Host 'VM administrator SSH destination (user@address)'
    if ($target -notmatch '^[a-z_][a-z0-9_-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*$') { throw 'Use user@hostname or user@IPv4.' }
    $work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $file = Join-Path $work 'pveups-update.sh'
        Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/$repo/$commit/pveups-update.sh" -OutFile $file
        if ((Get-FileHash -Algorithm SHA256 $file).Hash.ToLowerInvariant() -ne $digest) { throw 'Launcher checksum mismatch.' }
        $name = '.pveups-bootstrap-' + [Guid]::NewGuid().ToString('N')
        & scp $file "$($target):$name"
        if ($LASTEXITCODE -ne 0) { throw 'SSH transfer failed.' }
        $remote = @'
clear 2>/dev/null || true
set -eu
umask 077
f="$HOME/BOOTNAME"
trap 'rm -f -- "$f"' EXIT
test "$(id -u)" -ne 0
test ! -e /usr/bin/pveversion
test ! -d /etc/pve
if systemd-detect-virt --container --quiet; then echo "Containers are unsupported." >&2; exit 1; fi
grep -qx 'VERSION_ID="13"' /etc/os-release
grep -qx 'ID=debian' /etc/os-release
printf '%s  %s\n' DIGEST "$f" | sha256sum --strict -c -
bash -n "$f"
bash "$f" --self-test
sudo -v
installed=$(sudo cat /etc/pveups/.managed)
if [ "$installed" != '0.5.4-local-lab-web' ]; then
    printf '%s\n' "$installed" | grep -Eq '^1\.0\.(0|[1-9][0-9]?)
if [ -f "$HOME/pveups-update.sh" ] && [ ! -L "$HOME/pveups-update.sh" ]; then
    cp --backup=numbered "$HOME/pveups-update.sh" "$HOME/pveups-update.sh.previous"
fi
chmod 700 "$f"
mv -fT -- "$f" "$HOME/pveups-update.sh"
bash "$HOME/pveups-update.sh"
'@
        $remote = $remote.Replace('BOOTNAME',$name).Replace('DIGEST',$digest).Replace("`r`n","`n")
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($remote))
        & ssh -t $target "printf %s $encoded | base64 -d | bash"
        if ($LASTEXITCODE -ne 0) { throw 'Update stopped; review the VM output.' }
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
```

If the pinned main workflow is pending or failed, the bootstrap refuses to transfer the launcher. After a successful run, repeat the bootstrap. If SSH transfer is unavailable, use a trusted SFTP or console transfer of the exact launcher and verify the same SHA-256 before replacing it. Never disable the firewall to obtain the launcher.

After the first successful update, run the normal updater as the same administrator. Same-version changes, including launcher revisions, synchronize from the newly approved and verified main release pin. Future compatible releases use the published complete migration payload; no new launcher replacement should be required within the current schema family. A passing main revision must be explicitly published before the ordinary updater installs it.

## Direct deployment from v0.5.4 or earlier v1 releases

Use a maintenance window, private snapshot, trusted console and independent host access. Disable protection and finish pending removal first. Keep UPS monitoring available elsewhere during service interruption.

For a managed v0.5.4 appliance, first use the verified launcher-transfer procedure above; the known local marker `0.5.4-local-lab-web` is accepted. Older 0.x appliances must reach the verified v0.5.4 baseline through their ordered historical migrations first.

For an offline transfer instead, resolve the latest approved compatible commit with verified main push CI and obtain its source archive on a trusted workstation. Verify its SHA256SUMS against the same immutable revision and transfer the checkout privately. From the extracted repository, as the normal sudo administrator:

```bash
clear
(
    set -euo pipefail
    [[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]]
    if systemd-detect-virt --container --quiet; then echo "Containers are unsupported." >&2; exit 1; fi
    grep -qx 'VERSION_ID="13"' /etc/os-release
    grep -qx 'ID=debian' /etc/os-release
    sha256sum --strict -c SHA256SUMS
    bash pveups-install.sh --self-test
    previous=$(sudo cat /etc/pveups/.managed)
    target=$(python3 -I - <<'PY'
import ast,pathlib
tree=ast.parse(pathlib.Path("src/pveups.py").read_text())
print(next(n.value.value for n in tree.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="VERSION"))
PY
)
    sudo -- /usr/bin/python3 -I updates/pveups-upgrade.py "$previous" "$target"
    if [[ -f ~/pveups-update.sh && ! -L ~/pveups-update.sh ]]; then
        cp --backup=numbered ~/pveups-update.sh ~/pveups-update.sh.previous
    fi
    install -m 700 pveups-update.sh ~/pveups-update.sh
    sudo cat /etc/pveups/.managed
)
```

Do not use this path to bypass the exact-main CI gate. Check TLS, management network, firewall, SSH, service health, configuration and keys. Migration preserves credentials and assignments, clears receiver verification and turns protection off. Verify receivers and re-enable only after review. Prefer the normal updater, which also records the verified revision and checks ancestry.

## Receiver replacement

Use the [removal and re-enrollment procedure](INSTALL.md#remove-and-re-enroll-a-node). Controller removal works independently of the host. Run the standalone cleanup on the trusted host console even if the original enrollment script is lost. Generate a fresh enrollment, verify the fingerprint and check the receiver before enabling protection.

## Rollback

The updater saves copies of replaced files under a root-only `/var/backups/pveups-pre-*` directory. On ordinary activation failure it restores originals, the previous guard and service settings. Do not assume crash-atomic rollback across power loss or recovery failure. Verify the marker, firewall, web listener, service health, host enrollments and monitoring independently. Restore the pre-update snapshot for an incomplete migration. Reconcile live host enrollments separately before reconnecting an older controller. A configuration backup contains secrets and does not replace the VM snapshot.

## Offline policy export and restore (candidate)

From the matching independently reviewed checkout on the controller console, disable automatic protection and stop the monitor using the normal management controls. Verify no remote shutdown or guest job is outstanding; resolve pending manual/update/incident evidence first. The tool takes the existing install, broker, controller and monitor/manual exclusion locks, never stops services or sends a shutdown request.

- `sudo python3 -I tools/restore-configuration.py export` creates a root-only redacted policy JSON in `/var/backups/pveups`. IP inventory and policy are still private; SNMP credentials, raw receiver pins, enrollment IDs, keys and authorization are excluded.
- `sudo python3 -I tools/restore-configuration.py plan BACKUP_FILENAME` accepts a local browser-created configuration tar.gz or exported policy JSON. Review the digest and scope. A changed endpoint identity, port, enrollment or receiver protocol is refused.
- `sudo python3 -I tools/restore-configuration.py apply BACKUP_FILENAME --digest REVIEW_DIGEST --confirm-disarmed` revalidates the same revision and backup bytes, preserves current credentials and receiver trust, writes a private redacted pre-restore policy snapshot and atomically replaces only config.json with a new disarmed revision/generation. It never restores keys, TLS, user passwords, firewall settings, incident state, historical telemetry or an armed state. Restart monitoring through normal management, verify utility readings and every receiver, review dependencies and explicitly rearm.

This is policy rollback for the same inventory, not bare-metal or full VM disaster recovery. Keep independent encrypted VM backups and reconcile receiver identities and outstanding jobs before restoring a VM snapshot. Never restore old incident state over newer evidence. No live use until the candidate has passed installed acceptance.

The v1.0.6 migration preserves explicit history preferences and defaults missing legacy history to 14 days. Before updating, change any coordinated guest deadline below 100 seconds from the existing management UI and verify disarmed utility operation. The updater refuses incompatible configuration before modifying services. The approved channel is unchanged; draft PR builds are not an authorization for production deployment.

## Owner release preparation (candidate)

After independent acceptance and an explicitly approved merge, obtain the exact **main push** regression receipt through trusted GitHub HTTPS on the signing workstation. Do not use a receipt supplied inside an untrusted bundle. Use a normal account, reviewed checkout, Git object database containing the immutable main commit, and a new private output directory:

```bash
python3 -I tools/prepare-signed-release.py --commit REVIEWED_MAIN_SHA --run-id PASSING_RUN_ID --sequence NEXT_OWNER_SEQUENCE --channel production --ci-record /private/ci-receipt.json --output /private/new-release-bundle
```

The tool reads the immutable Git blobs rather than the working tree, validates the exact-main CI identity and checks every signed payload against the commit's checksum inventory, derives its application version and writes the unsigned manifest. It never accesses a signing key or promotes a channel. Independently review the manifest and use the existing owner-controlled Ed25519 signing procedure on the trusted workstation to create `release-manifest.sig`; transfer only the signed bundle, public key and independently fetched receipt to the controller for console staging. Use the existing browser Update button only after verified staging and disarmed utility preflight. Preserve the production channel until the owner approves release; no signing or staging was performed during development.

The resulting `policy-rollback-*.json` filename is accepted by the same plan/apply workflow. Older candidate rollback files containing full configuration are read only through the policy allowlist; credentials remain current. The review digest also binds the complete current configuration, including any same-revision drift, without printing its contents. Missing legacy history policy defaults to 14 days; explicit zero remains zero.

## Raw retained history export (MS-04)

From the exact matching trusted checkout, `sudo python3 -I tools/export-history.py --ups ADDRESS --start UTC_EPOCH --end UTC_EPOCH --limit 10000` writes a bounded raw CSV page to stdout, and a continuation cursor to stderr. Repeat with `--after CURSOR` and the identical fixed window to get subsequent pages; do not concatenate repeated CSV headers. Each page is independently consistent, not a whole-export snapshot. Retention or later writes may change data between pages. No interpolation or power operations occur. The tool only reads the configured UPS's local database, limits a query to one second, and rejects unsafe database artifacts. Keep exported network/device data private. Full-scale export and concurrent writer acceptance remain pending.

## Scoped monitoring API (MS-04)

Disabled by default. From the trusted matching checkout, `sudo python3 -I tools/monitoring-api-token.py issue --confirm` issues or replaces one random read-only token; only its hash is retained. `revoke --confirm` removes it. Administrator password replacement also invalidates the token. Keep the token private, use verified HTTPS and the existing management IP allowlist. Send `Authorization: Bearer TOKEN` to the exact GET `/api/v1/status` route. This returns bounded per-UPS readings and monitor/firewall/protection authorization status; stale readings are null. It grants no session, broker mutation, raw logs, credentials, manual action or new firewall permission. Global rate limit is one call per five seconds, with at most one API broker request outstanding. No query-string token support. Rotate after restoring a full VM snapshot. Real installed client acceptance is still required.

## Verified fast visual theme updates

The legacy `--ui` command is limited to the v1.0.5 baseline and is not the update path for v1.0.6. Both theme paths require the matching production pin, exact UI workflow success, checksum and bounded schema. A theme-only main push cannot authorize a release.

## Dashboard theme updater

After installing the matching full verified application baseline, temporarily disarm protection and run once on the trusted console: `sudo python3 -I /usr/local/libexec/pveups-web.py provision-ui-update`. This provisions an exclusive locked unprivileged download account, fixed root-owned oneshot unit and public non-secret status receipt; no network opens during provisioning. Re-arm separately if appropriate. Dashboard Update now presents Update UI (authenticated administrator session, CSRF, current revision, fixed production theme endpoint; no repeated password or confirmation) and Update Application (existing independently signed, console-staged full release). UI worker downloads only bounded data, verifies exact main push UI workflow and checksum, validates fixed schema against installed code, removes temporary UID-scoped firewall rules before atomic theme replacement, leaves monitoring and protection unchanged. Temporary nft set elements expire after 90 seconds; fixed stop-post cleanup removes the reserved rules/sets and marks incomplete work failed. No arbitrary URL, downloaded executable, automatic signing, or application trust bypass. Signed-only installation refuses this unsigned appearance-update path. Status and revisions are visible; successful data-only update refreshes the dashboard. Signed application staging requires the trusted console. Installed service, nft, interruption and cleanup acceptance remain required.

## Production update recovery

The interface action is a single authenticated click, with no repeated password or checkbox. It remains limited to verified theme data; full HTML, JavaScript and application changes require the application update path. The theme transaction now writes a private previous-theme snapshot and pending recovery journal before replacement, verifies installed bytes/schema, and restores the previous bytes (or built-in theme) on validation failure. Stop-post recovery retries a pending journal under maintenance locks. If recovery itself fails, further theme updates are refused until the trusted console resolves the journal. No service restart or protection change is required for theme data.

Signed discovery checks the production pin at the current main revision, verifies ancestry and rechecks main after download. The owner signature must match the pinned version, commit and run. Use the trusted workstation and console staging process. Legacy signed identities remain blocked pending owner-controlled trust migration. Never relabel state or remove signed-only fences.

### Combined signed application safety admission (A-06)

The final maintenance preflight and signed-idle check run after durable recovery backup and boot-gate preparation, before publishing the recovery marker or write fence, stopping services or replacing managed files. Refusal preserves the original installation and leaves an inert backup. Existing disarm, signature, maintenance and incident gates remain. See [A-06 audit record](AUDIT-A06-UPDATE-FINAL-ADMISSION.md). This narrows but cannot eliminate the interval between the last power observation and service stop. Ambiguous application interruptions still require trusted-console recovery; no unsafe automatic re-arm or rollback is introduced.

### Single-channel transition

Before merging/publishing this launcher, complete the integrated backend regression and owner-reviewed release acceptance. Publish `release-channel.json` with the exact passing main application commit and push workflow receipt, the next sequential version and the unchanged historical migrations plus its ordered 1.0.x anchors. Do not pin an unmerged PR head, a self-referential publication commit, a failed run or a stale release. Existing v1 controllers can receive the new launcher via the verified bootstrap after publication; the previous saved preference is ignored. Until publication, the updater will safely refuse a v1 downgrade. Signed installations continue to require independently owner-signed staging; changing a channel label does not convert their trust model.

## Encrypted export of private backups (candidate)

The optional console utility encrypts an existing local configuration backup using native age X25519 public-key encryption. It never creates a new plaintext archive or generates a decryption key on the controller. It does not replace the local backup, alter the firewall, restore data, or add a web action. Use it only from a trusted administrator console and reviewed matching checkout after installed acceptance.

1. On an independently secured recovery machine with a trusted age installation, generate an identity using `age-keygen -o recovery.agekey` and obtain its public recipient using `age-keygen -y recovery.agekey`. Protect and independently back up the identity; do not copy it to UPS Control.
2. Provision the Debian `age` package through your trusted administrator maintenance process. Do not disable the appliance firewall to install it. Verify the public recipient independently.
3. Select a private backup filename from the controller. From the reviewed checkout run:

       sudo python3 -I tools/encrypt-backup.py BACKUP_FILENAME --recipient AGE_PUBLIC_RECIPIENT

   The utility writes a separate root-only `.age` file in `/var/backups/pveups`; it never overwrites an existing export. It rejects unsafe paths, links, permissions, input changes and oversized archives.
4. Transfer only the encrypted export through an authorized private transfer method. On the recovery machine, verify decryption using `age --decrypt --identity recovery.agekey --output PRIVATE_OUTPUT ENCRYPTED_FILE` inside a private directory (umask 077). Verify recovery contents without displaying credentials. Keep the identity separately from the backup. Do not export plaintext to shared storage.
5. Keep the original until the encrypted copy and restore procedure have been verified. Removal of the original is a separate operator decision; ordinary local backups and upgrade rollback snapshots are still plaintext. The existing policy restore workflow accepts the original approved private format, not ciphertext. Decryption and any actual restore require a separate, reviewed recovery operation; never restore old incident state or authorization.

This is encrypted configuration export, not complete encrypted VM backup or automatic disaster recovery.
 -or $commit -cnotmatch '^[a-f0-9]{40}
    $runs = Invoke-RestMethod "https://api.github.com/repos/$repo/actions/workflows/lab-regression.yml/runs?branch=main&event=push&head_sha=$commit&per_page=20"
    $ci = $runs.workflow_runs | Where-Object { $_.head_sha -eq $commit -and $_.head_branch -eq 'main' -and $_.event -eq 'push' } | Sort-Object id -Descending | Select-Object -First 1
    if ($null -eq $ci -or $ci.id -ne $head.run_id -or $ci.conclusion -ne 'success' -or $ci.status -ne 'completed' -or $ci.path -ne '.github/workflows/lab-regression.yml' -or $ci.repository.full_name -ne $repo) { throw 'Exact-main regression not verified.' }
    $manifest = (Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/$repo/$commit/SHA256SUMS").Content
    $pins = @($manifest -split '\r?\n' | Where-Object { $_ -cmatch '^[a-f0-9]{64}  pveups-update\.sh$' })
    if ($pins.Count -ne 1) { throw 'Missing or ambiguous launcher checksum.' }
    $digest = $pins[0].Substring(0,64)
    $target = Read-Host 'VM administrator SSH destination (user@address)'
    if ($target -notmatch '^[a-z_][a-z0-9_-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*$') { throw 'Use user@hostname or user@IPv4.' }
    $work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $file = Join-Path $work 'pveups-update.sh'
        Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/$repo/$commit/pveups-update.sh" -OutFile $file
        if ((Get-FileHash -Algorithm SHA256 $file).Hash.ToLowerInvariant() -ne $digest) { throw 'Launcher checksum mismatch.' }
        $name = '.pveups-bootstrap-' + [Guid]::NewGuid().ToString('N')
        & scp $file "$($target):$name"
        if ($LASTEXITCODE -ne 0) { throw 'SSH transfer failed.' }
        $remote = @'
clear 2>/dev/null || true
set -eu
umask 077
f="$HOME/BOOTNAME"
trap 'rm -f -- "$f"' EXIT
test "$(id -u)" -ne 0
test ! -e /usr/bin/pveversion
test ! -d /etc/pve
if systemd-detect-virt --container --quiet; then echo "Containers are unsupported." >&2; exit 1; fi
grep -qx 'VERSION_ID="13"' /etc/os-release
grep -qx 'ID=debian' /etc/os-release
printf '%s  %s\n' DIGEST "$f" | sha256sum --strict -c -
bash -n "$f"
bash "$f" --self-test
sudo -v
case "$(sudo cat /etc/pveups/.managed)" in 0.5.4-local-lab-web|1.0.0|1.0.1|1.0.2|1.0.3|1.0.4|1.0.5|1.0.6|1.0.7) ;; *) echo 'Unexpected installed version.' >&2; exit 1;; esac
if [ -f "$HOME/pveups-update.sh" ] && [ ! -L "$HOME/pveups-update.sh" ]; then
    cp --backup=numbered "$HOME/pveups-update.sh" "$HOME/pveups-update.sh.previous"
fi
chmod 700 "$f"
mv -fT -- "$f" "$HOME/pveups-update.sh"
bash "$HOME/pveups-update.sh"
'@
        $remote = $remote.Replace('BOOTNAME',$name).Replace('DIGEST',$digest).Replace("`r`n","`n")
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($remote))
        & ssh -t $target "printf %s $encoded | base64 -d | bash"
        if ($LASTEXITCODE -ne 0) { throw 'Update stopped; review the VM output.' }
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
```

If the pinned main workflow is pending or failed, the bootstrap refuses to transfer the launcher. After a successful run, repeat the bootstrap. If SSH transfer is unavailable, use a trusted SFTP or console transfer of the exact launcher and verify the same SHA-256 before replacing it. Never disable the firewall to obtain the launcher.

After the first successful update, run the normal updater as the same administrator. Same-version changes, including launcher revisions, synchronize from the newly approved and verified main release pin. A future version beyond v1.0.7 is not supported by this launcher until an appropriate migration-aware launcher is published. A passing main revision must be explicitly published before the ordinary updater installs it.

## Direct deployment from v0.5.4 or earlier v1 releases

Use a maintenance window, private snapshot, trusted console and independent host access. Disable protection and finish pending removal first. Keep UPS monitoring available elsewhere during service interruption.

For a managed v0.5.4 appliance, first use the verified launcher-transfer procedure above; the known local marker `0.5.4-local-lab-web` is accepted. Older 0.x appliances must reach the verified v0.5.4 baseline through their ordered historical migrations first.

For an offline transfer instead, resolve the approved v1.0.7 commit with verified main push CI and obtain its source archive on a trusted workstation. Verify its SHA256SUMS against the same immutable revision and transfer the checkout privately. From the extracted repository, as the normal sudo administrator:

```bash
clear
(
    set -euo pipefail
    [[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]]
    if systemd-detect-virt --container --quiet; then echo "Containers are unsupported." >&2; exit 1; fi
    grep -qx 'VERSION_ID="13"' /etc/os-release
    grep -qx 'ID=debian' /etc/os-release
    sha256sum --strict -c SHA256SUMS
    bash pveups-install.sh --self-test
    previous=$(sudo cat /etc/pveups/.managed)
    sudo -- /usr/bin/python3 -I updates/pveups-upgrade.py "$previous" 1.0.7
    if [[ -f ~/pveups-update.sh && ! -L ~/pveups-update.sh ]]; then
        cp --backup=numbered ~/pveups-update.sh ~/pveups-update.sh.previous
    fi
    install -m 700 pveups-update.sh ~/pveups-update.sh
    sudo cat /etc/pveups/.managed
)
```

Do not use this path to bypass the exact-main CI gate. Check TLS, management network, firewall, SSH, service health, configuration and keys. Migration preserves credentials and assignments, clears receiver verification and turns protection off. Verify receivers and re-enable only after review. Prefer the normal updater, which also records the verified revision and checks ancestry.

## Receiver replacement

Use the [removal and re-enrollment procedure](INSTALL.md#remove-and-re-enroll-a-node). Controller removal works independently of the host. Run the standalone cleanup on the trusted host console even if the original enrollment script is lost. Generate a fresh enrollment, verify the fingerprint and check the receiver before enabling protection.

## Rollback

The updater saves copies of replaced files under a root-only `/var/backups/pveups-pre-*` directory. On ordinary activation failure it restores originals, the previous guard and service settings. Do not assume crash-atomic rollback across power loss or recovery failure. Verify the marker, firewall, web listener, service health, host enrollments and monitoring independently. Restore the pre-update snapshot for an incomplete migration. Reconcile live host enrollments separately before reconnecting an older controller. A configuration backup contains secrets and does not replace the VM snapshot.

## Offline policy export and restore (candidate)

From the matching independently reviewed checkout on the controller console, disable automatic protection and stop the monitor using the normal management controls. Verify no remote shutdown or guest job is outstanding; resolve pending manual/update/incident evidence first. The tool takes the existing install, broker, controller and monitor/manual exclusion locks, never stops services or sends a shutdown request.

- `sudo python3 -I tools/restore-configuration.py export` creates a root-only redacted policy JSON in `/var/backups/pveups`. IP inventory and policy are still private; SNMP credentials, raw receiver pins, enrollment IDs, keys and authorization are excluded.
- `sudo python3 -I tools/restore-configuration.py plan BACKUP_FILENAME` accepts a local browser-created configuration tar.gz or exported policy JSON. Review the digest and scope. A changed endpoint identity, port, enrollment or receiver protocol is refused.
- `sudo python3 -I tools/restore-configuration.py apply BACKUP_FILENAME --digest REVIEW_DIGEST --confirm-disarmed` revalidates the same revision and backup bytes, preserves current credentials and receiver trust, writes a private redacted pre-restore policy snapshot and atomically replaces only config.json with a new disarmed revision/generation. It never restores keys, TLS, user passwords, firewall settings, incident state, historical telemetry or an armed state. Restart monitoring through normal management, verify utility readings and every receiver, review dependencies and explicitly rearm.

This is policy rollback for the same inventory, not bare-metal or full VM disaster recovery. Keep independent encrypted VM backups and reconcile receiver identities and outstanding jobs before restoring a VM snapshot. Never restore old incident state over newer evidence. No live use until the candidate has passed installed acceptance.

The v1.0.6 migration preserves explicit history preferences and defaults missing legacy history to 14 days. Before updating, change any coordinated guest deadline below 100 seconds from the existing management UI and verify disarmed utility operation. The updater refuses incompatible configuration before modifying services. The approved channel is unchanged; draft PR builds are not an authorization for production deployment.

## Owner release preparation (candidate)

After independent acceptance and an explicitly approved merge, obtain the exact **main push** regression receipt through trusted GitHub HTTPS on the signing workstation. Do not use a receipt supplied inside an untrusted bundle. Use a normal account, reviewed checkout, Git object database containing the immutable main commit, and a new private output directory:

```bash
python3 -I tools/prepare-signed-release.py --commit REVIEWED_MAIN_SHA --run-id PASSING_RUN_ID --sequence NEXT_OWNER_SEQUENCE --channel production --ci-record /private/ci-receipt.json --output /private/new-release-bundle
```

The tool reads the immutable Git blobs rather than the working tree, validates the exact-main CI identity and checks every signed payload against the commit's checksum inventory, derives its application version and writes the unsigned manifest. It never accesses a signing key or promotes a channel. Independently review the manifest and use the existing owner-controlled Ed25519 signing procedure on the trusted workstation to create `release-manifest.sig`; transfer only the signed bundle, public key and independently fetched receipt to the controller for console staging. Use the existing browser Update button only after verified staging and disarmed utility preflight. Preserve the production channel until the owner approves release; no signing or staging was performed during development.

The resulting `policy-rollback-*.json` filename is accepted by the same plan/apply workflow. Older candidate rollback files containing full configuration are read only through the policy allowlist; credentials remain current. The review digest also binds the complete current configuration, including any same-revision drift, without printing its contents. Missing legacy history policy defaults to 14 days; explicit zero remains zero.

## Raw retained history export (MS-04)

From the exact matching trusted checkout, `sudo python3 -I tools/export-history.py --ups ADDRESS --start UTC_EPOCH --end UTC_EPOCH --limit 10000` writes a bounded raw CSV page to stdout, and a continuation cursor to stderr. Repeat with `--after CURSOR` and the identical fixed window to get subsequent pages; do not concatenate repeated CSV headers. Each page is independently consistent, not a whole-export snapshot. Retention or later writes may change data between pages. No interpolation or power operations occur. The tool only reads the configured UPS's local database, limits a query to one second, and rejects unsafe database artifacts. Keep exported network/device data private. Full-scale export and concurrent writer acceptance remain pending.

## Scoped monitoring API (MS-04)

Disabled by default. From the trusted matching checkout, `sudo python3 -I tools/monitoring-api-token.py issue --confirm` issues or replaces one random read-only token; only its hash is retained. `revoke --confirm` removes it. Administrator password replacement also invalidates the token. Keep the token private, use verified HTTPS and the existing management IP allowlist. Send `Authorization: Bearer TOKEN` to the exact GET `/api/v1/status` route. This returns bounded per-UPS readings and monitor/firewall/protection authorization status; stale readings are null. It grants no session, broker mutation, raw logs, credentials, manual action or new firewall permission. Global rate limit is one call per five seconds, with at most one API broker request outstanding. No query-string token support. Rotate after restoring a full VM snapshot. Real installed client acceptance is still required.

## Verified fast visual theme updates

The legacy `--ui` command is limited to the v1.0.5 baseline and is not the update path for v1.0.6. Both theme paths require the matching production pin, exact UI workflow success, checksum and bounded schema. A theme-only main push cannot authorize a release.

## Dashboard theme updater

After installing the matching full verified application baseline, temporarily disarm protection and run once on the trusted console: `sudo python3 -I /usr/local/libexec/pveups-web.py provision-ui-update`. This provisions an exclusive locked unprivileged download account, fixed root-owned oneshot unit and public non-secret status receipt; no network opens during provisioning. Re-arm separately if appropriate. Dashboard Update now presents Update UI (authenticated administrator session, CSRF, current revision, fixed production theme endpoint; no repeated password or confirmation) and Update Application (existing independently signed, console-staged full release). UI worker downloads only bounded data, verifies exact main push UI workflow and checksum, validates fixed schema against installed code, removes temporary UID-scoped firewall rules before atomic theme replacement, leaves monitoring and protection unchanged. Temporary nft set elements expire after 90 seconds; fixed stop-post cleanup removes the reserved rules/sets and marks incomplete work failed. No arbitrary URL, downloaded executable, automatic signing, or application trust bypass. Signed-only installation refuses this unsigned appearance-update path. Status and revisions are visible; successful data-only update refreshes the dashboard. Signed application staging requires the trusted console. Installed service, nft, interruption and cleanup acceptance remain required.

## Production update recovery

The interface action is a single authenticated click, with no repeated password or checkbox. It remains limited to verified theme data; full HTML, JavaScript and application changes require the application update path. The theme transaction now writes a private previous-theme snapshot and pending recovery journal before replacement, verifies installed bytes/schema, and restores the previous bytes (or built-in theme) on validation failure. Stop-post recovery retries a pending journal under maintenance locks. If recovery itself fails, further theme updates are refused until the trusted console resolves the journal. No service restart or protection change is required for theme data.

Signed discovery checks the production pin at the current main revision, verifies ancestry and rechecks main after download. The owner signature must match the pinned version, commit and run. Use the trusted workstation and console staging process. Legacy signed identities remain blocked pending owner-controlled trust migration. Never relabel state or remove signed-only fences.

### Combined signed application safety admission (A-06)

The final maintenance preflight and signed-idle check run after durable recovery backup and boot-gate preparation, before publishing the recovery marker or write fence, stopping services or replacing managed files. Refusal preserves the original installation and leaves an inert backup. Existing disarm, signature, maintenance and incident gates remain. See [A-06 audit record](AUDIT-A06-UPDATE-FINAL-ADMISSION.md). This narrows but cannot eliminate the interval between the last power observation and service stop. Ambiguous application interruptions still require trusted-console recovery; no unsafe automatic re-arm or rollback is introduced.

### Single-channel transition

Before merging/publishing this launcher, complete the integrated backend regression and owner-reviewed release acceptance. Publish `release-channel.json` with the exact passing main application commit and push workflow receipt, version 1.0.7 and the unchanged historical migrations plus 1.0.0–1.0.7. Do not pin an unmerged PR head, a self-referential publication commit, a failed run or a stale release. Existing v1 controllers can receive the new launcher via the verified bootstrap after publication; the previous saved preference is ignored. Until publication, the updater will safely refuse a v1 downgrade. Signed installations continue to require independently owner-signed staging; changing a channel label does not convert their trust model.

## Encrypted export of private backups (candidate)

The optional console utility encrypts an existing local configuration backup using native age X25519 public-key encryption. It never creates a new plaintext archive or generates a decryption key on the controller. It does not replace the local backup, alter the firewall, restore data, or add a web action. Use it only from a trusted administrator console and reviewed matching checkout after installed acceptance.

1. On an independently secured recovery machine with a trusted age installation, generate an identity using `age-keygen -o recovery.agekey` and obtain its public recipient using `age-keygen -y recovery.agekey`. Protect and independently back up the identity; do not copy it to UPS Control.
2. Provision the Debian `age` package through your trusted administrator maintenance process. Do not disable the appliance firewall to install it. Verify the public recipient independently.
3. Select a private backup filename from the controller. From the reviewed checkout run:

       sudo python3 -I tools/encrypt-backup.py BACKUP_FILENAME --recipient AGE_PUBLIC_RECIPIENT

   The utility writes a separate root-only `.age` file in `/var/backups/pveups`; it never overwrites an existing export. It rejects unsafe paths, links, permissions, input changes and oversized archives.
4. Transfer only the encrypted export through an authorized private transfer method. On the recovery machine, verify decryption using `age --decrypt --identity recovery.agekey --output PRIVATE_OUTPUT ENCRYPTED_FILE` inside a private directory (umask 077). Verify recovery contents without displaying credentials. Keep the identity separately from the backup. Do not export plaintext to shared storage.
5. Keep the original until the encrypted copy and restore procedure have been verified. Removal of the original is a separate operator decision; ordinary local backups and upgrade rollback snapshots are still plaintext. The existing policy restore workflow accepts the original approved private format, not ciphertext. Decryption and any actual restore require a separate, reviewed recovery operation; never restore old incident state or authorization.

This is encrypted configuration export, not complete encrypted VM backup or automatic disaster recovery.
) { throw 'No compatible approved production revision.' }
    $patch = [int]($head.version.Split('.')[2])
    if ($patch -ge 80) { throw 'Unsupported migration family.' }
    $anchors = @(2..5 | ForEach-Object { "0.3.$_" }) + @(0..10 | ForEach-Object { "0.4.$_" }) + @(0..4 | ForEach-Object { "0.5.$_" }) + @(0..$patch | ForEach-Object { "1.0.$_" })
    if (($head.migrations -join ',') -cne ($anchors -join ',')) { throw 'Invalid migration history.' }
    $runs = Invoke-RestMethod "https://api.github.com/repos/$repo/actions/workflows/lab-regression.yml/runs?branch=main&event=push&head_sha=$commit&per_page=20"
    $ci = $runs.workflow_runs | Where-Object { $_.head_sha -eq $commit -and $_.head_branch -eq 'main' -and $_.event -eq 'push' } | Sort-Object id -Descending | Select-Object -First 1
    if ($null -eq $ci -or $ci.id -ne $head.run_id -or $ci.conclusion -ne 'success' -or $ci.status -ne 'completed' -or $ci.path -ne '.github/workflows/lab-regression.yml' -or $ci.repository.full_name -ne $repo) { throw 'Exact-main regression not verified.' }
    $manifest = (Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/$repo/$commit/SHA256SUMS").Content
    $pins = @($manifest -split '\r?\n' | Where-Object { $_ -cmatch '^[a-f0-9]{64}  pveups-update\.sh$' })
    if ($pins.Count -ne 1) { throw 'Missing or ambiguous launcher checksum.' }
    $digest = $pins[0].Substring(0,64)
    $target = Read-Host 'VM administrator SSH destination (user@address)'
    if ($target -notmatch '^[a-z_][a-z0-9_-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*$') { throw 'Use user@hostname or user@IPv4.' }
    $work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $file = Join-Path $work 'pveups-update.sh'
        Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/$repo/$commit/pveups-update.sh" -OutFile $file
        if ((Get-FileHash -Algorithm SHA256 $file).Hash.ToLowerInvariant() -ne $digest) { throw 'Launcher checksum mismatch.' }
        $name = '.pveups-bootstrap-' + [Guid]::NewGuid().ToString('N')
        & scp $file "$($target):$name"
        if ($LASTEXITCODE -ne 0) { throw 'SSH transfer failed.' }
        $remote = @'
clear 2>/dev/null || true
set -eu
umask 077
f="$HOME/BOOTNAME"
trap 'rm -f -- "$f"' EXIT
test "$(id -u)" -ne 0
test ! -e /usr/bin/pveversion
test ! -d /etc/pve
if systemd-detect-virt --container --quiet; then echo "Containers are unsupported." >&2; exit 1; fi
grep -qx 'VERSION_ID="13"' /etc/os-release
grep -qx 'ID=debian' /etc/os-release
printf '%s  %s\n' DIGEST "$f" | sha256sum --strict -c -
bash -n "$f"
bash "$f" --self-test
sudo -v
case "$(sudo cat /etc/pveups/.managed)" in 0.5.4-local-lab-web|1.0.0|1.0.1|1.0.2|1.0.3|1.0.4|1.0.5|1.0.6|1.0.7) ;; *) echo 'Unexpected installed version.' >&2; exit 1;; esac
if [ -f "$HOME/pveups-update.sh" ] && [ ! -L "$HOME/pveups-update.sh" ]; then
    cp --backup=numbered "$HOME/pveups-update.sh" "$HOME/pveups-update.sh.previous"
fi
chmod 700 "$f"
mv -fT -- "$f" "$HOME/pveups-update.sh"
bash "$HOME/pveups-update.sh"
'@
        $remote = $remote.Replace('BOOTNAME',$name).Replace('DIGEST',$digest).Replace("`r`n","`n")
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($remote))
        & ssh -t $target "printf %s $encoded | base64 -d | bash"
        if ($LASTEXITCODE -ne 0) { throw 'Update stopped; review the VM output.' }
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
```

If the pinned main workflow is pending or failed, the bootstrap refuses to transfer the launcher. After a successful run, repeat the bootstrap. If SSH transfer is unavailable, use a trusted SFTP or console transfer of the exact launcher and verify the same SHA-256 before replacing it. Never disable the firewall to obtain the launcher.

After the first successful update, run the normal updater as the same administrator. Same-version changes, including launcher revisions, synchronize from the newly approved and verified main release pin. A future version beyond v1.0.7 is not supported by this launcher until an appropriate migration-aware launcher is published. A passing main revision must be explicitly published before the ordinary updater installs it.

## Direct deployment from v0.5.4 or earlier v1 releases

Use a maintenance window, private snapshot, trusted console and independent host access. Disable protection and finish pending removal first. Keep UPS monitoring available elsewhere during service interruption.

For a managed v0.5.4 appliance, first use the verified launcher-transfer procedure above; the known local marker `0.5.4-local-lab-web` is accepted. Older 0.x appliances must reach the verified v0.5.4 baseline through their ordered historical migrations first.

For an offline transfer instead, resolve the approved v1.0.7 commit with verified main push CI and obtain its source archive on a trusted workstation. Verify its SHA256SUMS against the same immutable revision and transfer the checkout privately. From the extracted repository, as the normal sudo administrator:

```bash
clear
(
    set -euo pipefail
    [[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]]
    if systemd-detect-virt --container --quiet; then echo "Containers are unsupported." >&2; exit 1; fi
    grep -qx 'VERSION_ID="13"' /etc/os-release
    grep -qx 'ID=debian' /etc/os-release
    sha256sum --strict -c SHA256SUMS
    bash pveups-install.sh --self-test
    previous=$(sudo cat /etc/pveups/.managed)
    sudo -- /usr/bin/python3 -I updates/pveups-upgrade.py "$previous" 1.0.7
    if [[ -f ~/pveups-update.sh && ! -L ~/pveups-update.sh ]]; then
        cp --backup=numbered ~/pveups-update.sh ~/pveups-update.sh.previous
    fi
    install -m 700 pveups-update.sh ~/pveups-update.sh
    sudo cat /etc/pveups/.managed
)
```

Do not use this path to bypass the exact-main CI gate. Check TLS, management network, firewall, SSH, service health, configuration and keys. Migration preserves credentials and assignments, clears receiver verification and turns protection off. Verify receivers and re-enable only after review. Prefer the normal updater, which also records the verified revision and checks ancestry.

## Receiver replacement

Use the [removal and re-enrollment procedure](INSTALL.md#remove-and-re-enroll-a-node). Controller removal works independently of the host. Run the standalone cleanup on the trusted host console even if the original enrollment script is lost. Generate a fresh enrollment, verify the fingerprint and check the receiver before enabling protection.

## Rollback

The updater saves copies of replaced files under a root-only `/var/backups/pveups-pre-*` directory. On ordinary activation failure it restores originals, the previous guard and service settings. Do not assume crash-atomic rollback across power loss or recovery failure. Verify the marker, firewall, web listener, service health, host enrollments and monitoring independently. Restore the pre-update snapshot for an incomplete migration. Reconcile live host enrollments separately before reconnecting an older controller. A configuration backup contains secrets and does not replace the VM snapshot.

## Offline policy export and restore (candidate)

From the matching independently reviewed checkout on the controller console, disable automatic protection and stop the monitor using the normal management controls. Verify no remote shutdown or guest job is outstanding; resolve pending manual/update/incident evidence first. The tool takes the existing install, broker, controller and monitor/manual exclusion locks, never stops services or sends a shutdown request.

- `sudo python3 -I tools/restore-configuration.py export` creates a root-only redacted policy JSON in `/var/backups/pveups`. IP inventory and policy are still private; SNMP credentials, raw receiver pins, enrollment IDs, keys and authorization are excluded.
- `sudo python3 -I tools/restore-configuration.py plan BACKUP_FILENAME` accepts a local browser-created configuration tar.gz or exported policy JSON. Review the digest and scope. A changed endpoint identity, port, enrollment or receiver protocol is refused.
- `sudo python3 -I tools/restore-configuration.py apply BACKUP_FILENAME --digest REVIEW_DIGEST --confirm-disarmed` revalidates the same revision and backup bytes, preserves current credentials and receiver trust, writes a private redacted pre-restore policy snapshot and atomically replaces only config.json with a new disarmed revision/generation. It never restores keys, TLS, user passwords, firewall settings, incident state, historical telemetry or an armed state. Restart monitoring through normal management, verify utility readings and every receiver, review dependencies and explicitly rearm.

This is policy rollback for the same inventory, not bare-metal or full VM disaster recovery. Keep independent encrypted VM backups and reconcile receiver identities and outstanding jobs before restoring a VM snapshot. Never restore old incident state over newer evidence. No live use until the candidate has passed installed acceptance.

The v1.0.6 migration preserves explicit history preferences and defaults missing legacy history to 14 days. Before updating, change any coordinated guest deadline below 100 seconds from the existing management UI and verify disarmed utility operation. The updater refuses incompatible configuration before modifying services. The approved channel is unchanged; draft PR builds are not an authorization for production deployment.

## Owner release preparation (candidate)

After independent acceptance and an explicitly approved merge, obtain the exact **main push** regression receipt through trusted GitHub HTTPS on the signing workstation. Do not use a receipt supplied inside an untrusted bundle. Use a normal account, reviewed checkout, Git object database containing the immutable main commit, and a new private output directory:

```bash
python3 -I tools/prepare-signed-release.py --commit REVIEWED_MAIN_SHA --run-id PASSING_RUN_ID --sequence NEXT_OWNER_SEQUENCE --channel production --ci-record /private/ci-receipt.json --output /private/new-release-bundle
```

The tool reads the immutable Git blobs rather than the working tree, validates the exact-main CI identity and checks every signed payload against the commit's checksum inventory, derives its application version and writes the unsigned manifest. It never accesses a signing key or promotes a channel. Independently review the manifest and use the existing owner-controlled Ed25519 signing procedure on the trusted workstation to create `release-manifest.sig`; transfer only the signed bundle, public key and independently fetched receipt to the controller for console staging. Use the existing browser Update button only after verified staging and disarmed utility preflight. Preserve the production channel until the owner approves release; no signing or staging was performed during development.

The resulting `policy-rollback-*.json` filename is accepted by the same plan/apply workflow. Older candidate rollback files containing full configuration are read only through the policy allowlist; credentials remain current. The review digest also binds the complete current configuration, including any same-revision drift, without printing its contents. Missing legacy history policy defaults to 14 days; explicit zero remains zero.

## Raw retained history export (MS-04)

From the exact matching trusted checkout, `sudo python3 -I tools/export-history.py --ups ADDRESS --start UTC_EPOCH --end UTC_EPOCH --limit 10000` writes a bounded raw CSV page to stdout, and a continuation cursor to stderr. Repeat with `--after CURSOR` and the identical fixed window to get subsequent pages; do not concatenate repeated CSV headers. Each page is independently consistent, not a whole-export snapshot. Retention or later writes may change data between pages. No interpolation or power operations occur. The tool only reads the configured UPS's local database, limits a query to one second, and rejects unsafe database artifacts. Keep exported network/device data private. Full-scale export and concurrent writer acceptance remain pending.

## Scoped monitoring API (MS-04)

Disabled by default. From the trusted matching checkout, `sudo python3 -I tools/monitoring-api-token.py issue --confirm` issues or replaces one random read-only token; only its hash is retained. `revoke --confirm` removes it. Administrator password replacement also invalidates the token. Keep the token private, use verified HTTPS and the existing management IP allowlist. Send `Authorization: Bearer TOKEN` to the exact GET `/api/v1/status` route. This returns bounded per-UPS readings and monitor/firewall/protection authorization status; stale readings are null. It grants no session, broker mutation, raw logs, credentials, manual action or new firewall permission. Global rate limit is one call per five seconds, with at most one API broker request outstanding. No query-string token support. Rotate after restoring a full VM snapshot. Real installed client acceptance is still required.

## Verified fast visual theme updates

The legacy `--ui` command is limited to the v1.0.5 baseline and is not the update path for v1.0.6. Both theme paths require the matching production pin, exact UI workflow success, checksum and bounded schema. A theme-only main push cannot authorize a release.

## Dashboard theme updater

After installing the matching full verified application baseline, temporarily disarm protection and run once on the trusted console: `sudo python3 -I /usr/local/libexec/pveups-web.py provision-ui-update`. This provisions an exclusive locked unprivileged download account, fixed root-owned oneshot unit and public non-secret status receipt; no network opens during provisioning. Re-arm separately if appropriate. Dashboard Update now presents Update UI (authenticated administrator session, CSRF, current revision, fixed production theme endpoint; no repeated password or confirmation) and Update Application (existing independently signed, console-staged full release). UI worker downloads only bounded data, verifies exact main push UI workflow and checksum, validates fixed schema against installed code, removes temporary UID-scoped firewall rules before atomic theme replacement, leaves monitoring and protection unchanged. Temporary nft set elements expire after 90 seconds; fixed stop-post cleanup removes the reserved rules/sets and marks incomplete work failed. No arbitrary URL, downloaded executable, automatic signing, or application trust bypass. Signed-only installation refuses this unsigned appearance-update path. Status and revisions are visible; successful data-only update refreshes the dashboard. Signed application staging requires the trusted console. Installed service, nft, interruption and cleanup acceptance remain required.

## Production update recovery

The interface action is a single authenticated click, with no repeated password or checkbox. It remains limited to verified theme data; full HTML, JavaScript and application changes require the application update path. The theme transaction now writes a private previous-theme snapshot and pending recovery journal before replacement, verifies installed bytes/schema, and restores the previous bytes (or built-in theme) on validation failure. Stop-post recovery retries a pending journal under maintenance locks. If recovery itself fails, further theme updates are refused until the trusted console resolves the journal. No service restart or protection change is required for theme data.

Signed discovery checks the production pin at the current main revision, verifies ancestry and rechecks main after download. The owner signature must match the pinned version, commit and run. Use the trusted workstation and console staging process. Legacy signed identities remain blocked pending owner-controlled trust migration. Never relabel state or remove signed-only fences.

### Combined signed application safety admission (A-06)

The final maintenance preflight and signed-idle check run after durable recovery backup and boot-gate preparation, before publishing the recovery marker or write fence, stopping services or replacing managed files. Refusal preserves the original installation and leaves an inert backup. Existing disarm, signature, maintenance and incident gates remain. See [A-06 audit record](AUDIT-A06-UPDATE-FINAL-ADMISSION.md). This narrows but cannot eliminate the interval between the last power observation and service stop. Ambiguous application interruptions still require trusted-console recovery; no unsafe automatic re-arm or rollback is introduced.

### Single-channel transition

Before merging/publishing this launcher, complete the integrated backend regression and owner-reviewed release acceptance. Publish `release-channel.json` with the exact passing main application commit and push workflow receipt, version 1.0.7 and the unchanged historical migrations plus 1.0.0–1.0.7. Do not pin an unmerged PR head, a self-referential publication commit, a failed run or a stale release. Existing v1 controllers can receive the new launcher via the verified bootstrap after publication; the previous saved preference is ignored. Until publication, the updater will safely refuse a v1 downgrade. Signed installations continue to require independently owner-signed staging; changing a channel label does not convert their trust model.

## Encrypted export of private backups (candidate)

The optional console utility encrypts an existing local configuration backup using native age X25519 public-key encryption. It never creates a new plaintext archive or generates a decryption key on the controller. It does not replace the local backup, alter the firewall, restore data, or add a web action. Use it only from a trusted administrator console and reviewed matching checkout after installed acceptance.

1. On an independently secured recovery machine with a trusted age installation, generate an identity using `age-keygen -o recovery.agekey` and obtain its public recipient using `age-keygen -y recovery.agekey`. Protect and independently back up the identity; do not copy it to UPS Control.
2. Provision the Debian `age` package through your trusted administrator maintenance process. Do not disable the appliance firewall to install it. Verify the public recipient independently.
3. Select a private backup filename from the controller. From the reviewed checkout run:

       sudo python3 -I tools/encrypt-backup.py BACKUP_FILENAME --recipient AGE_PUBLIC_RECIPIENT

   The utility writes a separate root-only `.age` file in `/var/backups/pveups`; it never overwrites an existing export. It rejects unsafe paths, links, permissions, input changes and oversized archives.
4. Transfer only the encrypted export through an authorized private transfer method. On the recovery machine, verify decryption using `age --decrypt --identity recovery.agekey --output PRIVATE_OUTPUT ENCRYPTED_FILE` inside a private directory (umask 077). Verify recovery contents without displaying credentials. Keep the identity separately from the backup. Do not export plaintext to shared storage.
5. Keep the original until the encrypted copy and restore procedure have been verified. Removal of the original is a separate operator decision; ordinary local backups and upgrade rollback snapshots are still plaintext. The existing policy restore workflow accepts the original approved private format, not ciphertext. Decryption and any actual restore require a separate, reviewed recovery operation; never restore old incident state or authorization.

This is encrypted configuration export, not complete encrypted VM backup or automatic disaster recovery.
 || { echo 'Unexpected installed version.' >&2; exit 1; }
fi
if [ -f "$HOME/pveups-update.sh" ] && [ ! -L "$HOME/pveups-update.sh" ]; then
    cp --backup=numbered "$HOME/pveups-update.sh" "$HOME/pveups-update.sh.previous"
fi
chmod 700 "$f"
mv -fT -- "$f" "$HOME/pveups-update.sh"
bash "$HOME/pveups-update.sh"
'@
        $remote = $remote.Replace('BOOTNAME',$name).Replace('DIGEST',$digest).Replace("`r`n","`n")
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($remote))
        & ssh -t $target "printf %s $encoded | base64 -d | bash"
        if ($LASTEXITCODE -ne 0) { throw 'Update stopped; review the VM output.' }
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
```

If the pinned main workflow is pending or failed, the bootstrap refuses to transfer the launcher. After a successful run, repeat the bootstrap. If SSH transfer is unavailable, use a trusted SFTP or console transfer of the exact launcher and verify the same SHA-256 before replacing it. Never disable the firewall to obtain the launcher.

After the first successful update, run the normal updater as the same administrator. Same-version changes, including launcher revisions, synchronize from the newly approved and verified main release pin. A future version beyond v1.0.7 is not supported by this launcher until an appropriate migration-aware launcher is published. A passing main revision must be explicitly published before the ordinary updater installs it.

## Direct deployment from v0.5.4 or earlier v1 releases

Use a maintenance window, private snapshot, trusted console and independent host access. Disable protection and finish pending removal first. Keep UPS monitoring available elsewhere during service interruption.

For a managed v0.5.4 appliance, first use the verified launcher-transfer procedure above; the known local marker `0.5.4-local-lab-web` is accepted. Older 0.x appliances must reach the verified v0.5.4 baseline through their ordered historical migrations first.

For an offline transfer instead, resolve the approved v1.0.7 commit with verified main push CI and obtain its source archive on a trusted workstation. Verify its SHA256SUMS against the same immutable revision and transfer the checkout privately. From the extracted repository, as the normal sudo administrator:

```bash
clear
(
    set -euo pipefail
    [[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]]
    if systemd-detect-virt --container --quiet; then echo "Containers are unsupported." >&2; exit 1; fi
    grep -qx 'VERSION_ID="13"' /etc/os-release
    grep -qx 'ID=debian' /etc/os-release
    sha256sum --strict -c SHA256SUMS
    bash pveups-install.sh --self-test
    previous=$(sudo cat /etc/pveups/.managed)
    sudo -- /usr/bin/python3 -I updates/pveups-upgrade.py "$previous" 1.0.7
    if [[ -f ~/pveups-update.sh && ! -L ~/pveups-update.sh ]]; then
        cp --backup=numbered ~/pveups-update.sh ~/pveups-update.sh.previous
    fi
    install -m 700 pveups-update.sh ~/pveups-update.sh
    sudo cat /etc/pveups/.managed
)
```

Do not use this path to bypass the exact-main CI gate. Check TLS, management network, firewall, SSH, service health, configuration and keys. Migration preserves credentials and assignments, clears receiver verification and turns protection off. Verify receivers and re-enable only after review. Prefer the normal updater, which also records the verified revision and checks ancestry.

## Receiver replacement

Use the [removal and re-enrollment procedure](INSTALL.md#remove-and-re-enroll-a-node). Controller removal works independently of the host. Run the standalone cleanup on the trusted host console even if the original enrollment script is lost. Generate a fresh enrollment, verify the fingerprint and check the receiver before enabling protection.

## Rollback

The updater saves copies of replaced files under a root-only `/var/backups/pveups-pre-*` directory. On ordinary activation failure it restores originals, the previous guard and service settings. Do not assume crash-atomic rollback across power loss or recovery failure. Verify the marker, firewall, web listener, service health, host enrollments and monitoring independently. Restore the pre-update snapshot for an incomplete migration. Reconcile live host enrollments separately before reconnecting an older controller. A configuration backup contains secrets and does not replace the VM snapshot.

## Offline policy export and restore (candidate)

From the matching independently reviewed checkout on the controller console, disable automatic protection and stop the monitor using the normal management controls. Verify no remote shutdown or guest job is outstanding; resolve pending manual/update/incident evidence first. The tool takes the existing install, broker, controller and monitor/manual exclusion locks, never stops services or sends a shutdown request.

- `sudo python3 -I tools/restore-configuration.py export` creates a root-only redacted policy JSON in `/var/backups/pveups`. IP inventory and policy are still private; SNMP credentials, raw receiver pins, enrollment IDs, keys and authorization are excluded.
- `sudo python3 -I tools/restore-configuration.py plan BACKUP_FILENAME` accepts a local browser-created configuration tar.gz or exported policy JSON. Review the digest and scope. A changed endpoint identity, port, enrollment or receiver protocol is refused.
- `sudo python3 -I tools/restore-configuration.py apply BACKUP_FILENAME --digest REVIEW_DIGEST --confirm-disarmed` revalidates the same revision and backup bytes, preserves current credentials and receiver trust, writes a private redacted pre-restore policy snapshot and atomically replaces only config.json with a new disarmed revision/generation. It never restores keys, TLS, user passwords, firewall settings, incident state, historical telemetry or an armed state. Restart monitoring through normal management, verify utility readings and every receiver, review dependencies and explicitly rearm.

This is policy rollback for the same inventory, not bare-metal or full VM disaster recovery. Keep independent encrypted VM backups and reconcile receiver identities and outstanding jobs before restoring a VM snapshot. Never restore old incident state over newer evidence. No live use until the candidate has passed installed acceptance.

The v1.0.6 migration preserves explicit history preferences and defaults missing legacy history to 14 days. Before updating, change any coordinated guest deadline below 100 seconds from the existing management UI and verify disarmed utility operation. The updater refuses incompatible configuration before modifying services. The approved channel is unchanged; draft PR builds are not an authorization for production deployment.

## Owner release preparation (candidate)

After independent acceptance and an explicitly approved merge, obtain the exact **main push** regression receipt through trusted GitHub HTTPS on the signing workstation. Do not use a receipt supplied inside an untrusted bundle. Use a normal account, reviewed checkout, Git object database containing the immutable main commit, and a new private output directory:

```bash
python3 -I tools/prepare-signed-release.py --commit REVIEWED_MAIN_SHA --run-id PASSING_RUN_ID --sequence NEXT_OWNER_SEQUENCE --channel production --ci-record /private/ci-receipt.json --output /private/new-release-bundle
```

The tool reads the immutable Git blobs rather than the working tree, validates the exact-main CI identity and checks every signed payload against the commit's checksum inventory, derives its application version and writes the unsigned manifest. It never accesses a signing key or promotes a channel. Independently review the manifest and use the existing owner-controlled Ed25519 signing procedure on the trusted workstation to create `release-manifest.sig`; transfer only the signed bundle, public key and independently fetched receipt to the controller for console staging. Use the existing browser Update button only after verified staging and disarmed utility preflight. Preserve the production channel until the owner approves release; no signing or staging was performed during development.

The resulting `policy-rollback-*.json` filename is accepted by the same plan/apply workflow. Older candidate rollback files containing full configuration are read only through the policy allowlist; credentials remain current. The review digest also binds the complete current configuration, including any same-revision drift, without printing its contents. Missing legacy history policy defaults to 14 days; explicit zero remains zero.

## Raw retained history export (MS-04)

From the exact matching trusted checkout, `sudo python3 -I tools/export-history.py --ups ADDRESS --start UTC_EPOCH --end UTC_EPOCH --limit 10000` writes a bounded raw CSV page to stdout, and a continuation cursor to stderr. Repeat with `--after CURSOR` and the identical fixed window to get subsequent pages; do not concatenate repeated CSV headers. Each page is independently consistent, not a whole-export snapshot. Retention or later writes may change data between pages. No interpolation or power operations occur. The tool only reads the configured UPS's local database, limits a query to one second, and rejects unsafe database artifacts. Keep exported network/device data private. Full-scale export and concurrent writer acceptance remain pending.

## Scoped monitoring API (MS-04)

Disabled by default. From the trusted matching checkout, `sudo python3 -I tools/monitoring-api-token.py issue --confirm` issues or replaces one random read-only token; only its hash is retained. `revoke --confirm` removes it. Administrator password replacement also invalidates the token. Keep the token private, use verified HTTPS and the existing management IP allowlist. Send `Authorization: Bearer TOKEN` to the exact GET `/api/v1/status` route. This returns bounded per-UPS readings and monitor/firewall/protection authorization status; stale readings are null. It grants no session, broker mutation, raw logs, credentials, manual action or new firewall permission. Global rate limit is one call per five seconds, with at most one API broker request outstanding. No query-string token support. Rotate after restoring a full VM snapshot. Real installed client acceptance is still required.

## Verified fast visual theme updates

The legacy `--ui` command is limited to the v1.0.5 baseline and is not the update path for v1.0.6. Both theme paths require the matching production pin, exact UI workflow success, checksum and bounded schema. A theme-only main push cannot authorize a release.

## Dashboard theme updater

After installing the matching full verified application baseline, temporarily disarm protection and run once on the trusted console: `sudo python3 -I /usr/local/libexec/pveups-web.py provision-ui-update`. This provisions an exclusive locked unprivileged download account, fixed root-owned oneshot unit and public non-secret status receipt; no network opens during provisioning. Re-arm separately if appropriate. Dashboard Update now presents Update UI (authenticated administrator session, CSRF, current revision, fixed production theme endpoint; no repeated password or confirmation) and Update Application (existing independently signed, console-staged full release). UI worker downloads only bounded data, verifies exact main push UI workflow and checksum, validates fixed schema against installed code, removes temporary UID-scoped firewall rules before atomic theme replacement, leaves monitoring and protection unchanged. Temporary nft set elements expire after 90 seconds; fixed stop-post cleanup removes the reserved rules/sets and marks incomplete work failed. No arbitrary URL, downloaded executable, automatic signing, or application trust bypass. Signed-only installation refuses this unsigned appearance-update path. Status and revisions are visible; successful data-only update refreshes the dashboard. Signed application staging requires the trusted console. Installed service, nft, interruption and cleanup acceptance remain required.

## Production update recovery

The interface action is a single authenticated click, with no repeated password or checkbox. It remains limited to verified theme data; full HTML, JavaScript and application changes require the application update path. The theme transaction now writes a private previous-theme snapshot and pending recovery journal before replacement, verifies installed bytes/schema, and restores the previous bytes (or built-in theme) on validation failure. Stop-post recovery retries a pending journal under maintenance locks. If recovery itself fails, further theme updates are refused until the trusted console resolves the journal. No service restart or protection change is required for theme data.

Signed discovery checks the production pin at the current main revision, verifies ancestry and rechecks main after download. The owner signature must match the pinned version, commit and run. Use the trusted workstation and console staging process. Legacy signed identities remain blocked pending owner-controlled trust migration. Never relabel state or remove signed-only fences.

### Combined signed application safety admission (A-06)

The final maintenance preflight and signed-idle check run after durable recovery backup and boot-gate preparation, before publishing the recovery marker or write fence, stopping services or replacing managed files. Refusal preserves the original installation and leaves an inert backup. Existing disarm, signature, maintenance and incident gates remain. See [A-06 audit record](AUDIT-A06-UPDATE-FINAL-ADMISSION.md). This narrows but cannot eliminate the interval between the last power observation and service stop. Ambiguous application interruptions still require trusted-console recovery; no unsafe automatic re-arm or rollback is introduced.

### Single-channel transition

Before merging/publishing this launcher, complete the integrated backend regression and owner-reviewed release acceptance. Publish `release-channel.json` with the exact passing main application commit and push workflow receipt, version 1.0.7 and the unchanged historical migrations plus 1.0.0–1.0.7. Do not pin an unmerged PR head, a self-referential publication commit, a failed run or a stale release. Existing v1 controllers can receive the new launcher via the verified bootstrap after publication; the previous saved preference is ignored. Until publication, the updater will safely refuse a v1 downgrade. Signed installations continue to require independently owner-signed staging; changing a channel label does not convert their trust model.

## Encrypted export of private backups (candidate)

The optional console utility encrypts an existing local configuration backup using native age X25519 public-key encryption. It never creates a new plaintext archive or generates a decryption key on the controller. It does not replace the local backup, alter the firewall, restore data, or add a web action. Use it only from a trusted administrator console and reviewed matching checkout after installed acceptance.

1. On an independently secured recovery machine with a trusted age installation, generate an identity using `age-keygen -o recovery.agekey` and obtain its public recipient using `age-keygen -y recovery.agekey`. Protect and independently back up the identity; do not copy it to UPS Control.
2. Provision the Debian `age` package through your trusted administrator maintenance process. Do not disable the appliance firewall to install it. Verify the public recipient independently.
3. Select a private backup filename from the controller. From the reviewed checkout run:

       sudo python3 -I tools/encrypt-backup.py BACKUP_FILENAME --recipient AGE_PUBLIC_RECIPIENT

   The utility writes a separate root-only `.age` file in `/var/backups/pveups`; it never overwrites an existing export. It rejects unsafe paths, links, permissions, input changes and oversized archives.
4. Transfer only the encrypted export through an authorized private transfer method. On the recovery machine, verify decryption using `age --decrypt --identity recovery.agekey --output PRIVATE_OUTPUT ENCRYPTED_FILE` inside a private directory (umask 077). Verify recovery contents without displaying credentials. Keep the identity separately from the backup. Do not export plaintext to shared storage.
5. Keep the original until the encrypted copy and restore procedure have been verified. Removal of the original is a separate operator decision; ordinary local backups and upgrade rollback snapshots are still plaintext. The existing policy restore workflow accepts the original approved private format, not ciphertext. Decryption and any actual restore require a separate, reviewed recovery operation; never restore old incident state or authorization.

This is encrypted configuration export, not complete encrypted VM backup or automatic disaster recovery.
 -or $commit -cnotmatch '^[a-f0-9]{40}
    $runs = Invoke-RestMethod "https://api.github.com/repos/$repo/actions/workflows/lab-regression.yml/runs?branch=main&event=push&head_sha=$commit&per_page=20"
    $ci = $runs.workflow_runs | Where-Object { $_.head_sha -eq $commit -and $_.head_branch -eq 'main' -and $_.event -eq 'push' } | Sort-Object id -Descending | Select-Object -First 1
    if ($null -eq $ci -or $ci.id -ne $head.run_id -or $ci.conclusion -ne 'success' -or $ci.status -ne 'completed' -or $ci.path -ne '.github/workflows/lab-regression.yml' -or $ci.repository.full_name -ne $repo) { throw 'Exact-main regression not verified.' }
    $manifest = (Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/$repo/$commit/SHA256SUMS").Content
    $pins = @($manifest -split '\r?\n' | Where-Object { $_ -cmatch '^[a-f0-9]{64}  pveups-update\.sh$' })
    if ($pins.Count -ne 1) { throw 'Missing or ambiguous launcher checksum.' }
    $digest = $pins[0].Substring(0,64)
    $target = Read-Host 'VM administrator SSH destination (user@address)'
    if ($target -notmatch '^[a-z_][a-z0-9_-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*$') { throw 'Use user@hostname or user@IPv4.' }
    $work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $file = Join-Path $work 'pveups-update.sh'
        Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/$repo/$commit/pveups-update.sh" -OutFile $file
        if ((Get-FileHash -Algorithm SHA256 $file).Hash.ToLowerInvariant() -ne $digest) { throw 'Launcher checksum mismatch.' }
        $name = '.pveups-bootstrap-' + [Guid]::NewGuid().ToString('N')
        & scp $file "$($target):$name"
        if ($LASTEXITCODE -ne 0) { throw 'SSH transfer failed.' }
        $remote = @'
clear 2>/dev/null || true
set -eu
umask 077
f="$HOME/BOOTNAME"
trap 'rm -f -- "$f"' EXIT
test "$(id -u)" -ne 0
test ! -e /usr/bin/pveversion
test ! -d /etc/pve
if systemd-detect-virt --container --quiet; then echo "Containers are unsupported." >&2; exit 1; fi
grep -qx 'VERSION_ID="13"' /etc/os-release
grep -qx 'ID=debian' /etc/os-release
printf '%s  %s\n' DIGEST "$f" | sha256sum --strict -c -
bash -n "$f"
bash "$f" --self-test
sudo -v
case "$(sudo cat /etc/pveups/.managed)" in 0.5.4-local-lab-web|1.0.0|1.0.1|1.0.2|1.0.3|1.0.4|1.0.5|1.0.6|1.0.7) ;; *) echo 'Unexpected installed version.' >&2; exit 1;; esac
if [ -f "$HOME/pveups-update.sh" ] && [ ! -L "$HOME/pveups-update.sh" ]; then
    cp --backup=numbered "$HOME/pveups-update.sh" "$HOME/pveups-update.sh.previous"
fi
chmod 700 "$f"
mv -fT -- "$f" "$HOME/pveups-update.sh"
bash "$HOME/pveups-update.sh"
'@
        $remote = $remote.Replace('BOOTNAME',$name).Replace('DIGEST',$digest).Replace("`r`n","`n")
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($remote))
        & ssh -t $target "printf %s $encoded | base64 -d | bash"
        if ($LASTEXITCODE -ne 0) { throw 'Update stopped; review the VM output.' }
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
```

If the pinned main workflow is pending or failed, the bootstrap refuses to transfer the launcher. After a successful run, repeat the bootstrap. If SSH transfer is unavailable, use a trusted SFTP or console transfer of the exact launcher and verify the same SHA-256 before replacing it. Never disable the firewall to obtain the launcher.

After the first successful update, run the normal updater as the same administrator. Same-version changes, including launcher revisions, synchronize from the newly approved and verified main release pin. A future version beyond v1.0.7 is not supported by this launcher until an appropriate migration-aware launcher is published. A passing main revision must be explicitly published before the ordinary updater installs it.

## Direct deployment from v0.5.4 or earlier v1 releases

Use a maintenance window, private snapshot, trusted console and independent host access. Disable protection and finish pending removal first. Keep UPS monitoring available elsewhere during service interruption.

For a managed v0.5.4 appliance, first use the verified launcher-transfer procedure above; the known local marker `0.5.4-local-lab-web` is accepted. Older 0.x appliances must reach the verified v0.5.4 baseline through their ordered historical migrations first.

For an offline transfer instead, resolve the approved v1.0.7 commit with verified main push CI and obtain its source archive on a trusted workstation. Verify its SHA256SUMS against the same immutable revision and transfer the checkout privately. From the extracted repository, as the normal sudo administrator:

```bash
clear
(
    set -euo pipefail
    [[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]]
    if systemd-detect-virt --container --quiet; then echo "Containers are unsupported." >&2; exit 1; fi
    grep -qx 'VERSION_ID="13"' /etc/os-release
    grep -qx 'ID=debian' /etc/os-release
    sha256sum --strict -c SHA256SUMS
    bash pveups-install.sh --self-test
    previous=$(sudo cat /etc/pveups/.managed)
    sudo -- /usr/bin/python3 -I updates/pveups-upgrade.py "$previous" 1.0.7
    if [[ -f ~/pveups-update.sh && ! -L ~/pveups-update.sh ]]; then
        cp --backup=numbered ~/pveups-update.sh ~/pveups-update.sh.previous
    fi
    install -m 700 pveups-update.sh ~/pveups-update.sh
    sudo cat /etc/pveups/.managed
)
```

Do not use this path to bypass the exact-main CI gate. Check TLS, management network, firewall, SSH, service health, configuration and keys. Migration preserves credentials and assignments, clears receiver verification and turns protection off. Verify receivers and re-enable only after review. Prefer the normal updater, which also records the verified revision and checks ancestry.

## Receiver replacement

Use the [removal and re-enrollment procedure](INSTALL.md#remove-and-re-enroll-a-node). Controller removal works independently of the host. Run the standalone cleanup on the trusted host console even if the original enrollment script is lost. Generate a fresh enrollment, verify the fingerprint and check the receiver before enabling protection.

## Rollback

The updater saves copies of replaced files under a root-only `/var/backups/pveups-pre-*` directory. On ordinary activation failure it restores originals, the previous guard and service settings. Do not assume crash-atomic rollback across power loss or recovery failure. Verify the marker, firewall, web listener, service health, host enrollments and monitoring independently. Restore the pre-update snapshot for an incomplete migration. Reconcile live host enrollments separately before reconnecting an older controller. A configuration backup contains secrets and does not replace the VM snapshot.

## Offline policy export and restore (candidate)

From the matching independently reviewed checkout on the controller console, disable automatic protection and stop the monitor using the normal management controls. Verify no remote shutdown or guest job is outstanding; resolve pending manual/update/incident evidence first. The tool takes the existing install, broker, controller and monitor/manual exclusion locks, never stops services or sends a shutdown request.

- `sudo python3 -I tools/restore-configuration.py export` creates a root-only redacted policy JSON in `/var/backups/pveups`. IP inventory and policy are still private; SNMP credentials, raw receiver pins, enrollment IDs, keys and authorization are excluded.
- `sudo python3 -I tools/restore-configuration.py plan BACKUP_FILENAME` accepts a local browser-created configuration tar.gz or exported policy JSON. Review the digest and scope. A changed endpoint identity, port, enrollment or receiver protocol is refused.
- `sudo python3 -I tools/restore-configuration.py apply BACKUP_FILENAME --digest REVIEW_DIGEST --confirm-disarmed` revalidates the same revision and backup bytes, preserves current credentials and receiver trust, writes a private redacted pre-restore policy snapshot and atomically replaces only config.json with a new disarmed revision/generation. It never restores keys, TLS, user passwords, firewall settings, incident state, historical telemetry or an armed state. Restart monitoring through normal management, verify utility readings and every receiver, review dependencies and explicitly rearm.

This is policy rollback for the same inventory, not bare-metal or full VM disaster recovery. Keep independent encrypted VM backups and reconcile receiver identities and outstanding jobs before restoring a VM snapshot. Never restore old incident state over newer evidence. No live use until the candidate has passed installed acceptance.

The v1.0.6 migration preserves explicit history preferences and defaults missing legacy history to 14 days. Before updating, change any coordinated guest deadline below 100 seconds from the existing management UI and verify disarmed utility operation. The updater refuses incompatible configuration before modifying services. The approved channel is unchanged; draft PR builds are not an authorization for production deployment.

## Owner release preparation (candidate)

After independent acceptance and an explicitly approved merge, obtain the exact **main push** regression receipt through trusted GitHub HTTPS on the signing workstation. Do not use a receipt supplied inside an untrusted bundle. Use a normal account, reviewed checkout, Git object database containing the immutable main commit, and a new private output directory:

```bash
python3 -I tools/prepare-signed-release.py --commit REVIEWED_MAIN_SHA --run-id PASSING_RUN_ID --sequence NEXT_OWNER_SEQUENCE --channel production --ci-record /private/ci-receipt.json --output /private/new-release-bundle
```

The tool reads the immutable Git blobs rather than the working tree, validates the exact-main CI identity and checks every signed payload against the commit's checksum inventory, derives its application version and writes the unsigned manifest. It never accesses a signing key or promotes a channel. Independently review the manifest and use the existing owner-controlled Ed25519 signing procedure on the trusted workstation to create `release-manifest.sig`; transfer only the signed bundle, public key and independently fetched receipt to the controller for console staging. Use the existing browser Update button only after verified staging and disarmed utility preflight. Preserve the production channel until the owner approves release; no signing or staging was performed during development.

The resulting `policy-rollback-*.json` filename is accepted by the same plan/apply workflow. Older candidate rollback files containing full configuration are read only through the policy allowlist; credentials remain current. The review digest also binds the complete current configuration, including any same-revision drift, without printing its contents. Missing legacy history policy defaults to 14 days; explicit zero remains zero.

## Raw retained history export (MS-04)

From the exact matching trusted checkout, `sudo python3 -I tools/export-history.py --ups ADDRESS --start UTC_EPOCH --end UTC_EPOCH --limit 10000` writes a bounded raw CSV page to stdout, and a continuation cursor to stderr. Repeat with `--after CURSOR` and the identical fixed window to get subsequent pages; do not concatenate repeated CSV headers. Each page is independently consistent, not a whole-export snapshot. Retention or later writes may change data between pages. No interpolation or power operations occur. The tool only reads the configured UPS's local database, limits a query to one second, and rejects unsafe database artifacts. Keep exported network/device data private. Full-scale export and concurrent writer acceptance remain pending.

## Scoped monitoring API (MS-04)

Disabled by default. From the trusted matching checkout, `sudo python3 -I tools/monitoring-api-token.py issue --confirm` issues or replaces one random read-only token; only its hash is retained. `revoke --confirm` removes it. Administrator password replacement also invalidates the token. Keep the token private, use verified HTTPS and the existing management IP allowlist. Send `Authorization: Bearer TOKEN` to the exact GET `/api/v1/status` route. This returns bounded per-UPS readings and monitor/firewall/protection authorization status; stale readings are null. It grants no session, broker mutation, raw logs, credentials, manual action or new firewall permission. Global rate limit is one call per five seconds, with at most one API broker request outstanding. No query-string token support. Rotate after restoring a full VM snapshot. Real installed client acceptance is still required.

## Verified fast visual theme updates

The legacy `--ui` command is limited to the v1.0.5 baseline and is not the update path for v1.0.6. Both theme paths require the matching production pin, exact UI workflow success, checksum and bounded schema. A theme-only main push cannot authorize a release.

## Dashboard theme updater

After installing the matching full verified application baseline, temporarily disarm protection and run once on the trusted console: `sudo python3 -I /usr/local/libexec/pveups-web.py provision-ui-update`. This provisions an exclusive locked unprivileged download account, fixed root-owned oneshot unit and public non-secret status receipt; no network opens during provisioning. Re-arm separately if appropriate. Dashboard Update now presents Update UI (authenticated administrator session, CSRF, current revision, fixed production theme endpoint; no repeated password or confirmation) and Update Application (existing independently signed, console-staged full release). UI worker downloads only bounded data, verifies exact main push UI workflow and checksum, validates fixed schema against installed code, removes temporary UID-scoped firewall rules before atomic theme replacement, leaves monitoring and protection unchanged. Temporary nft set elements expire after 90 seconds; fixed stop-post cleanup removes the reserved rules/sets and marks incomplete work failed. No arbitrary URL, downloaded executable, automatic signing, or application trust bypass. Signed-only installation refuses this unsigned appearance-update path. Status and revisions are visible; successful data-only update refreshes the dashboard. Signed application staging requires the trusted console. Installed service, nft, interruption and cleanup acceptance remain required.

## Production update recovery

The interface action is a single authenticated click, with no repeated password or checkbox. It remains limited to verified theme data; full HTML, JavaScript and application changes require the application update path. The theme transaction now writes a private previous-theme snapshot and pending recovery journal before replacement, verifies installed bytes/schema, and restores the previous bytes (or built-in theme) on validation failure. Stop-post recovery retries a pending journal under maintenance locks. If recovery itself fails, further theme updates are refused until the trusted console resolves the journal. No service restart or protection change is required for theme data.

Signed discovery checks the production pin at the current main revision, verifies ancestry and rechecks main after download. The owner signature must match the pinned version, commit and run. Use the trusted workstation and console staging process. Legacy signed identities remain blocked pending owner-controlled trust migration. Never relabel state or remove signed-only fences.

### Combined signed application safety admission (A-06)

The final maintenance preflight and signed-idle check run after durable recovery backup and boot-gate preparation, before publishing the recovery marker or write fence, stopping services or replacing managed files. Refusal preserves the original installation and leaves an inert backup. Existing disarm, signature, maintenance and incident gates remain. See [A-06 audit record](AUDIT-A06-UPDATE-FINAL-ADMISSION.md). This narrows but cannot eliminate the interval between the last power observation and service stop. Ambiguous application interruptions still require trusted-console recovery; no unsafe automatic re-arm or rollback is introduced.

### Single-channel transition

Before merging/publishing this launcher, complete the integrated backend regression and owner-reviewed release acceptance. Publish `release-channel.json` with the exact passing main application commit and push workflow receipt, version 1.0.7 and the unchanged historical migrations plus 1.0.0–1.0.7. Do not pin an unmerged PR head, a self-referential publication commit, a failed run or a stale release. Existing v1 controllers can receive the new launcher via the verified bootstrap after publication; the previous saved preference is ignored. Until publication, the updater will safely refuse a v1 downgrade. Signed installations continue to require independently owner-signed staging; changing a channel label does not convert their trust model.

## Encrypted export of private backups (candidate)

The optional console utility encrypts an existing local configuration backup using native age X25519 public-key encryption. It never creates a new plaintext archive or generates a decryption key on the controller. It does not replace the local backup, alter the firewall, restore data, or add a web action. Use it only from a trusted administrator console and reviewed matching checkout after installed acceptance.

1. On an independently secured recovery machine with a trusted age installation, generate an identity using `age-keygen -o recovery.agekey` and obtain its public recipient using `age-keygen -y recovery.agekey`. Protect and independently back up the identity; do not copy it to UPS Control.
2. Provision the Debian `age` package through your trusted administrator maintenance process. Do not disable the appliance firewall to install it. Verify the public recipient independently.
3. Select a private backup filename from the controller. From the reviewed checkout run:

       sudo python3 -I tools/encrypt-backup.py BACKUP_FILENAME --recipient AGE_PUBLIC_RECIPIENT

   The utility writes a separate root-only `.age` file in `/var/backups/pveups`; it never overwrites an existing export. It rejects unsafe paths, links, permissions, input changes and oversized archives.
4. Transfer only the encrypted export through an authorized private transfer method. On the recovery machine, verify decryption using `age --decrypt --identity recovery.agekey --output PRIVATE_OUTPUT ENCRYPTED_FILE` inside a private directory (umask 077). Verify recovery contents without displaying credentials. Keep the identity separately from the backup. Do not export plaintext to shared storage.
5. Keep the original until the encrypted copy and restore procedure have been verified. Removal of the original is a separate operator decision; ordinary local backups and upgrade rollback snapshots are still plaintext. The existing policy restore workflow accepts the original approved private format, not ciphertext. Decryption and any actual restore require a separate, reviewed recovery operation; never restore old incident state or authorization.

This is encrypted configuration export, not complete encrypted VM backup or automatic disaster recovery.
) { throw 'No compatible approved production revision.' }
    $patch = [int]($head.version.Split('.')[2])
    if ($patch -ge 80) { throw 'Unsupported migration family.' }
    $anchors = @(2..5 | ForEach-Object { "0.3.$_" }) + @(0..10 | ForEach-Object { "0.4.$_" }) + @(0..4 | ForEach-Object { "0.5.$_" }) + @(0..$patch | ForEach-Object { "1.0.$_" })
    if (($head.migrations -join ',') -cne ($anchors -join ',')) { throw 'Invalid migration history.' }
    $runs = Invoke-RestMethod "https://api.github.com/repos/$repo/actions/workflows/lab-regression.yml/runs?branch=main&event=push&head_sha=$commit&per_page=20"
    $ci = $runs.workflow_runs | Where-Object { $_.head_sha -eq $commit -and $_.head_branch -eq 'main' -and $_.event -eq 'push' } | Sort-Object id -Descending | Select-Object -First 1
    if ($null -eq $ci -or $ci.id -ne $head.run_id -or $ci.conclusion -ne 'success' -or $ci.status -ne 'completed' -or $ci.path -ne '.github/workflows/lab-regression.yml' -or $ci.repository.full_name -ne $repo) { throw 'Exact-main regression not verified.' }
    $manifest = (Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/$repo/$commit/SHA256SUMS").Content
    $pins = @($manifest -split '\r?\n' | Where-Object { $_ -cmatch '^[a-f0-9]{64}  pveups-update\.sh$' })
    if ($pins.Count -ne 1) { throw 'Missing or ambiguous launcher checksum.' }
    $digest = $pins[0].Substring(0,64)
    $target = Read-Host 'VM administrator SSH destination (user@address)'
    if ($target -notmatch '^[a-z_][a-z0-9_-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*$') { throw 'Use user@hostname or user@IPv4.' }
    $work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $file = Join-Path $work 'pveups-update.sh'
        Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/$repo/$commit/pveups-update.sh" -OutFile $file
        if ((Get-FileHash -Algorithm SHA256 $file).Hash.ToLowerInvariant() -ne $digest) { throw 'Launcher checksum mismatch.' }
        $name = '.pveups-bootstrap-' + [Guid]::NewGuid().ToString('N')
        & scp $file "$($target):$name"
        if ($LASTEXITCODE -ne 0) { throw 'SSH transfer failed.' }
        $remote = @'
clear 2>/dev/null || true
set -eu
umask 077
f="$HOME/BOOTNAME"
trap 'rm -f -- "$f"' EXIT
test "$(id -u)" -ne 0
test ! -e /usr/bin/pveversion
test ! -d /etc/pve
if systemd-detect-virt --container --quiet; then echo "Containers are unsupported." >&2; exit 1; fi
grep -qx 'VERSION_ID="13"' /etc/os-release
grep -qx 'ID=debian' /etc/os-release
printf '%s  %s\n' DIGEST "$f" | sha256sum --strict -c -
bash -n "$f"
bash "$f" --self-test
sudo -v
case "$(sudo cat /etc/pveups/.managed)" in 0.5.4-local-lab-web|1.0.0|1.0.1|1.0.2|1.0.3|1.0.4|1.0.5|1.0.6|1.0.7) ;; *) echo 'Unexpected installed version.' >&2; exit 1;; esac
if [ -f "$HOME/pveups-update.sh" ] && [ ! -L "$HOME/pveups-update.sh" ]; then
    cp --backup=numbered "$HOME/pveups-update.sh" "$HOME/pveups-update.sh.previous"
fi
chmod 700 "$f"
mv -fT -- "$f" "$HOME/pveups-update.sh"
bash "$HOME/pveups-update.sh"
'@
        $remote = $remote.Replace('BOOTNAME',$name).Replace('DIGEST',$digest).Replace("`r`n","`n")
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($remote))
        & ssh -t $target "printf %s $encoded | base64 -d | bash"
        if ($LASTEXITCODE -ne 0) { throw 'Update stopped; review the VM output.' }
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
```

If the pinned main workflow is pending or failed, the bootstrap refuses to transfer the launcher. After a successful run, repeat the bootstrap. If SSH transfer is unavailable, use a trusted SFTP or console transfer of the exact launcher and verify the same SHA-256 before replacing it. Never disable the firewall to obtain the launcher.

After the first successful update, run the normal updater as the same administrator. Same-version changes, including launcher revisions, synchronize from the newly approved and verified main release pin. A future version beyond v1.0.7 is not supported by this launcher until an appropriate migration-aware launcher is published. A passing main revision must be explicitly published before the ordinary updater installs it.

## Direct deployment from v0.5.4 or earlier v1 releases

Use a maintenance window, private snapshot, trusted console and independent host access. Disable protection and finish pending removal first. Keep UPS monitoring available elsewhere during service interruption.

For a managed v0.5.4 appliance, first use the verified launcher-transfer procedure above; the known local marker `0.5.4-local-lab-web` is accepted. Older 0.x appliances must reach the verified v0.5.4 baseline through their ordered historical migrations first.

For an offline transfer instead, resolve the approved v1.0.7 commit with verified main push CI and obtain its source archive on a trusted workstation. Verify its SHA256SUMS against the same immutable revision and transfer the checkout privately. From the extracted repository, as the normal sudo administrator:

```bash
clear
(
    set -euo pipefail
    [[ $EUID != 0 && ! -e /usr/bin/pveversion && ! -d /etc/pve ]]
    if systemd-detect-virt --container --quiet; then echo "Containers are unsupported." >&2; exit 1; fi
    grep -qx 'VERSION_ID="13"' /etc/os-release
    grep -qx 'ID=debian' /etc/os-release
    sha256sum --strict -c SHA256SUMS
    bash pveups-install.sh --self-test
    previous=$(sudo cat /etc/pveups/.managed)
    sudo -- /usr/bin/python3 -I updates/pveups-upgrade.py "$previous" 1.0.7
    if [[ -f ~/pveups-update.sh && ! -L ~/pveups-update.sh ]]; then
        cp --backup=numbered ~/pveups-update.sh ~/pveups-update.sh.previous
    fi
    install -m 700 pveups-update.sh ~/pveups-update.sh
    sudo cat /etc/pveups/.managed
)
```

Do not use this path to bypass the exact-main CI gate. Check TLS, management network, firewall, SSH, service health, configuration and keys. Migration preserves credentials and assignments, clears receiver verification and turns protection off. Verify receivers and re-enable only after review. Prefer the normal updater, which also records the verified revision and checks ancestry.

## Receiver replacement

Use the [removal and re-enrollment procedure](INSTALL.md#remove-and-re-enroll-a-node). Controller removal works independently of the host. Run the standalone cleanup on the trusted host console even if the original enrollment script is lost. Generate a fresh enrollment, verify the fingerprint and check the receiver before enabling protection.

## Rollback

The updater saves copies of replaced files under a root-only `/var/backups/pveups-pre-*` directory. On ordinary activation failure it restores originals, the previous guard and service settings. Do not assume crash-atomic rollback across power loss or recovery failure. Verify the marker, firewall, web listener, service health, host enrollments and monitoring independently. Restore the pre-update snapshot for an incomplete migration. Reconcile live host enrollments separately before reconnecting an older controller. A configuration backup contains secrets and does not replace the VM snapshot.

## Offline policy export and restore (candidate)

From the matching independently reviewed checkout on the controller console, disable automatic protection and stop the monitor using the normal management controls. Verify no remote shutdown or guest job is outstanding; resolve pending manual/update/incident evidence first. The tool takes the existing install, broker, controller and monitor/manual exclusion locks, never stops services or sends a shutdown request.

- `sudo python3 -I tools/restore-configuration.py export` creates a root-only redacted policy JSON in `/var/backups/pveups`. IP inventory and policy are still private; SNMP credentials, raw receiver pins, enrollment IDs, keys and authorization are excluded.
- `sudo python3 -I tools/restore-configuration.py plan BACKUP_FILENAME` accepts a local browser-created configuration tar.gz or exported policy JSON. Review the digest and scope. A changed endpoint identity, port, enrollment or receiver protocol is refused.
- `sudo python3 -I tools/restore-configuration.py apply BACKUP_FILENAME --digest REVIEW_DIGEST --confirm-disarmed` revalidates the same revision and backup bytes, preserves current credentials and receiver trust, writes a private redacted pre-restore policy snapshot and atomically replaces only config.json with a new disarmed revision/generation. It never restores keys, TLS, user passwords, firewall settings, incident state, historical telemetry or an armed state. Restart monitoring through normal management, verify utility readings and every receiver, review dependencies and explicitly rearm.

This is policy rollback for the same inventory, not bare-metal or full VM disaster recovery. Keep independent encrypted VM backups and reconcile receiver identities and outstanding jobs before restoring a VM snapshot. Never restore old incident state over newer evidence. No live use until the candidate has passed installed acceptance.

The v1.0.6 migration preserves explicit history preferences and defaults missing legacy history to 14 days. Before updating, change any coordinated guest deadline below 100 seconds from the existing management UI and verify disarmed utility operation. The updater refuses incompatible configuration before modifying services. The approved channel is unchanged; draft PR builds are not an authorization for production deployment.

## Owner release preparation (candidate)

After independent acceptance and an explicitly approved merge, obtain the exact **main push** regression receipt through trusted GitHub HTTPS on the signing workstation. Do not use a receipt supplied inside an untrusted bundle. Use a normal account, reviewed checkout, Git object database containing the immutable main commit, and a new private output directory:

```bash
python3 -I tools/prepare-signed-release.py --commit REVIEWED_MAIN_SHA --run-id PASSING_RUN_ID --sequence NEXT_OWNER_SEQUENCE --channel production --ci-record /private/ci-receipt.json --output /private/new-release-bundle
```

The tool reads the immutable Git blobs rather than the working tree, validates the exact-main CI identity and checks every signed payload against the commit's checksum inventory, derives its application version and writes the unsigned manifest. It never accesses a signing key or promotes a channel. Independently review the manifest and use the existing owner-controlled Ed25519 signing procedure on the trusted workstation to create `release-manifest.sig`; transfer only the signed bundle, public key and independently fetched receipt to the controller for console staging. Use the existing browser Update button only after verified staging and disarmed utility preflight. Preserve the production channel until the owner approves release; no signing or staging was performed during development.

The resulting `policy-rollback-*.json` filename is accepted by the same plan/apply workflow. Older candidate rollback files containing full configuration are read only through the policy allowlist; credentials remain current. The review digest also binds the complete current configuration, including any same-revision drift, without printing its contents. Missing legacy history policy defaults to 14 days; explicit zero remains zero.

## Raw retained history export (MS-04)

From the exact matching trusted checkout, `sudo python3 -I tools/export-history.py --ups ADDRESS --start UTC_EPOCH --end UTC_EPOCH --limit 10000` writes a bounded raw CSV page to stdout, and a continuation cursor to stderr. Repeat with `--after CURSOR` and the identical fixed window to get subsequent pages; do not concatenate repeated CSV headers. Each page is independently consistent, not a whole-export snapshot. Retention or later writes may change data between pages. No interpolation or power operations occur. The tool only reads the configured UPS's local database, limits a query to one second, and rejects unsafe database artifacts. Keep exported network/device data private. Full-scale export and concurrent writer acceptance remain pending.

## Scoped monitoring API (MS-04)

Disabled by default. From the trusted matching checkout, `sudo python3 -I tools/monitoring-api-token.py issue --confirm` issues or replaces one random read-only token; only its hash is retained. `revoke --confirm` removes it. Administrator password replacement also invalidates the token. Keep the token private, use verified HTTPS and the existing management IP allowlist. Send `Authorization: Bearer TOKEN` to the exact GET `/api/v1/status` route. This returns bounded per-UPS readings and monitor/firewall/protection authorization status; stale readings are null. It grants no session, broker mutation, raw logs, credentials, manual action or new firewall permission. Global rate limit is one call per five seconds, with at most one API broker request outstanding. No query-string token support. Rotate after restoring a full VM snapshot. Real installed client acceptance is still required.

## Verified fast visual theme updates

The legacy `--ui` command is limited to the v1.0.5 baseline and is not the update path for v1.0.6. Both theme paths require the matching production pin, exact UI workflow success, checksum and bounded schema. A theme-only main push cannot authorize a release.

## Dashboard theme updater

After installing the matching full verified application baseline, temporarily disarm protection and run once on the trusted console: `sudo python3 -I /usr/local/libexec/pveups-web.py provision-ui-update`. This provisions an exclusive locked unprivileged download account, fixed root-owned oneshot unit and public non-secret status receipt; no network opens during provisioning. Re-arm separately if appropriate. Dashboard Update now presents Update UI (authenticated administrator session, CSRF, current revision, fixed production theme endpoint; no repeated password or confirmation) and Update Application (existing independently signed, console-staged full release). UI worker downloads only bounded data, verifies exact main push UI workflow and checksum, validates fixed schema against installed code, removes temporary UID-scoped firewall rules before atomic theme replacement, leaves monitoring and protection unchanged. Temporary nft set elements expire after 90 seconds; fixed stop-post cleanup removes the reserved rules/sets and marks incomplete work failed. No arbitrary URL, downloaded executable, automatic signing, or application trust bypass. Signed-only installation refuses this unsigned appearance-update path. Status and revisions are visible; successful data-only update refreshes the dashboard. Signed application staging requires the trusted console. Installed service, nft, interruption and cleanup acceptance remain required.

## Production update recovery

The interface action is a single authenticated click, with no repeated password or checkbox. It remains limited to verified theme data; full HTML, JavaScript and application changes require the application update path. The theme transaction now writes a private previous-theme snapshot and pending recovery journal before replacement, verifies installed bytes/schema, and restores the previous bytes (or built-in theme) on validation failure. Stop-post recovery retries a pending journal under maintenance locks. If recovery itself fails, further theme updates are refused until the trusted console resolves the journal. No service restart or protection change is required for theme data.

Signed discovery checks the production pin at the current main revision, verifies ancestry and rechecks main after download. The owner signature must match the pinned version, commit and run. Use the trusted workstation and console staging process. Legacy signed identities remain blocked pending owner-controlled trust migration. Never relabel state or remove signed-only fences.

### Combined signed application safety admission (A-06)

The final maintenance preflight and signed-idle check run after durable recovery backup and boot-gate preparation, before publishing the recovery marker or write fence, stopping services or replacing managed files. Refusal preserves the original installation and leaves an inert backup. Existing disarm, signature, maintenance and incident gates remain. See [A-06 audit record](AUDIT-A06-UPDATE-FINAL-ADMISSION.md). This narrows but cannot eliminate the interval between the last power observation and service stop. Ambiguous application interruptions still require trusted-console recovery; no unsafe automatic re-arm or rollback is introduced.

### Single-channel transition

Before merging/publishing this launcher, complete the integrated backend regression and owner-reviewed release acceptance. Publish `release-channel.json` with the exact passing main application commit and push workflow receipt, version 1.0.7 and the unchanged historical migrations plus 1.0.0–1.0.7. Do not pin an unmerged PR head, a self-referential publication commit, a failed run or a stale release. Existing v1 controllers can receive the new launcher via the verified bootstrap after publication; the previous saved preference is ignored. Until publication, the updater will safely refuse a v1 downgrade. Signed installations continue to require independently owner-signed staging; changing a channel label does not convert their trust model.

## Encrypted export of private backups (candidate)

The optional console utility encrypts an existing local configuration backup using native age X25519 public-key encryption. It never creates a new plaintext archive or generates a decryption key on the controller. It does not replace the local backup, alter the firewall, restore data, or add a web action. Use it only from a trusted administrator console and reviewed matching checkout after installed acceptance.

1. On an independently secured recovery machine with a trusted age installation, generate an identity using `age-keygen -o recovery.agekey` and obtain its public recipient using `age-keygen -y recovery.agekey`. Protect and independently back up the identity; do not copy it to UPS Control.
2. Provision the Debian `age` package through your trusted administrator maintenance process. Do not disable the appliance firewall to install it. Verify the public recipient independently.
3. Select a private backup filename from the controller. From the reviewed checkout run:

       sudo python3 -I tools/encrypt-backup.py BACKUP_FILENAME --recipient AGE_PUBLIC_RECIPIENT

   The utility writes a separate root-only `.age` file in `/var/backups/pveups`; it never overwrites an existing export. It rejects unsafe paths, links, permissions, input changes and oversized archives.
4. Transfer only the encrypted export through an authorized private transfer method. On the recovery machine, verify decryption using `age --decrypt --identity recovery.agekey --output PRIVATE_OUTPUT ENCRYPTED_FILE` inside a private directory (umask 077). Verify recovery contents without displaying credentials. Keep the identity separately from the backup. Do not export plaintext to shared storage.
5. Keep the original until the encrypted copy and restore procedure have been verified. Removal of the original is a separate operator decision; ordinary local backups and upgrade rollback snapshots are still plaintext. The existing policy restore workflow accepts the original approved private format, not ciphertext. Decryption and any actual restore require a separate, reviewed recovery operation; never restore old incident state or authorization.

This is encrypted configuration export, not complete encrypted VM backup or automatic disaster recovery.
