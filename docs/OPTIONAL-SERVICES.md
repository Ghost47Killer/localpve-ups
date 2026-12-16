# Optional services — development candidate

**Development only.** These procedures apply to v1.0.3 on main. The approved production channel remains v0.5.4. Complete exact-head regression, independent security review and disposable Debian 13 VM acceptance first.

## Security boundary

- The existing restricted SSH receiver, pinned host keys, UID-scoped SNMP/SSH rules and default-deny firewall stay unchanged.
- Notifications use their own `pveups-notify` account and fixed AF_UNIX datagram ingress. Only kernel-verified monitor/root peers can submit events; explicit tests require root. There is no browser-to-external-network path.
- Egress is a root-owned, closed IPv4/port inventory: HTTPS 443, SMTPS 465, STARTTLS 587. No DNS or redirects are used by the sender. Certificate hostname verification remains mandatory; a changed address requires trusted console reconfiguration.
- An unknown or malformed optional egress policy disables optional rules, not core UPS rules. Protected UPS, Proxmox and management IPs are excluded.
- Notification ingress is best-effort. Once queued, jobs survive service restart. A transport disconnect after transmission is uncertain and not blindly replayed. Terminal deduplication history is bounded. No guarantee of email receipt or physical shutdown.
- The maintenance browser button cannot choose a URL, executable, public key or arbitrary version. It authorizes one previously staged owner-signed candidate. No production signing key is provided.

## Provision notifications

After installing a reviewed release that contains the optional-service changes, use its **matching reviewed checkout**. The provisioner requires the installed core bytes to match that checkout. Run from a normal sudo administrator, not a Proxmox host or container. Disable automatic shutdown protection before maintenance.

Create a private JSON file (mode 0600) outside the repository. Example using documentation-only addresses and placeholder hostnames:

```json
[
  {
    "id": "mail",
    "enabled": true,
    "minimum": "warning",
    "type": "email",
    "address": "192.0.2.50",
    "hostname": "smtp.example.test",
    "port": 587,
    "mode": "starttls",
    "sender": "ups@example.test",
    "recipients": ["admin@example.test"],
    "username": "",
    "password": ""
  },
  {
    "id": "webhook",
    "enabled": true,
    "minimum": "critical",
    "type": "webhook",
    "address": "192.0.2.51",
    "hostname": "notify.example.test",
    "port": 443,
    "path": "/events",
    "token": ""
  }
]
```

Replace placeholders with your own approved endpoint details. Never commit credentials. SMTP mode `tls` requires port 465; mode `starttls` requires 587. Use a certificate trusted by Debian's CA store. No insecure TLS bypass exists.

```sh
sudo python3 -I tools/provision-optional.py notifications /absolute/path/to/private-notifications.json
```

In Settings, inspect the **Notifications** panel and submit a password-confirmed test. This test bypasses severity filtering for enabled destinations only. Submission confirms local socket ingress, not successful remote delivery. Refresh the retained queue counters and verify actual receipt independently.

Disable without deleting the private configuration or queue:

```sh
sudo python3 -I tools/provision-optional.py disable-notifications
```

Both commands require disarmed protection and shared maintenance locks. A failed reconfiguration revokes optional egress where the managed firewall can be reapplied; inspect the console if firewall application itself fails. If a provisioning operation was interrupted, inspect the account, managed marker, units and files before retrying. Do not delete state to hide a failure.

## Provision signed browser maintenance

The release owner must independently control an Ed25519 signing key. Only the public PEM belongs on the controller. Do not store the private key in the repository, browser, notification config, or controller. Establish the installed version, commit and owner-approved baseline sequence through trusted console review.

```sh
sudo python3 -I tools/provision-optional.py browser-update /absolute/path/to/owner-public.pem --channel development --sequence OWNER_APPROVED_SEQUENCE
```

The sequence argument is a placeholder, not a suggested baseline. The provisioner refuses existing trust state; key rotation/reset needs a separate reviewed procedure. It does not generate a key or fetch releases.

The owner signs the **exact bytes** of `release-manifest.json` using Ed25519. The closed schema includes schema=1, channel, version, exact commit, successful regression run ID, increasing sequence, and SHA-256 hashes for these four payload paths:

- `src/pveups.py`
- `src/pveups-web.py`
- `updates/pveups-upgrade.py`
- `pveups-update.sh`

A raw 64-byte signature is stored as `release-manifest.sig`. Prepare the manifest and signature on the owner's trusted machine. Verify the exact main regression independently through GitHub HTTPS; a CI JSON file bundled by an untrusted package is not sufficient. The trusted console operator supplies the independently obtained root-owned receipt, commit and run ID. The candidate is copied into private root staging before signature/hash verification.

```sh
sudo python3 -I /usr/local/libexec/pveups-browser-update.py stage /absolute/path/to/candidate /absolute/path/to/trusted-ci.json EXACT_COMMIT RUN_ID
```

The browser button becomes available only when staging succeeds. It requires the current administrator password, exact candidate, fresh configuration revision, explicit confirmation, disarmed protection, managed firewall and fresh utility readings. It consumes a two-minute authorization and starts only the fixed systemd service. The service revalidates the candidate before executing the signed migration.

A failed/interrupted operation is latched for console inspection. Do not reset sequence, revision, operation records or trust anchors to force a retry. A successful install must update version, commit and sequence consistently.

## Acceptance still required

- Fresh install/migration/disable/reconfigure and service restart on a disposable VM.
- Actual certificate-validated SMTP and webhook delivery, wrong-cert rejection, timeout and partial-delivery cases.
- nftables packet tests proving the sender cannot reach other destinations, including after firewall regeneration.
- Exact installed-source and signed-package validation, update service lock contention, crash/power-loss recovery.
- Optional service removal and rollback lifecycle; current disable preserves configuration and queue.
- Receiver-side request expiration, duplicate request handling and full absolute deadlines remain separate safety work.
- Physical non-HA Proxmox cluster shutdown and independent Codex review.

No ntfy, HA, Ceph or automatic production promotion is part of this milestone.

## Optional asynchronous manual worker

After exact-head review and disposable VM validation, from the matching checkout with protection disarmed:

```sh
sudo python3 -I tools/provision-optional.py manual-worker
```

This provisions a fixed oneshot unit without starting it. A double-confirmed browser request then queues a two-minute, configuration-revision-bound authorization; the worker consumes it once and runs the existing restricted dispatcher independently of the HTTP request. The existing sync path remains on installations without the unit. Inspect Dashboard and Testing history; a completed worker does not prove physical poweroff. Never clear an interrupted/uncertain job to force retry before independently verifying the hosts. Live lifecycle and removal testing are still required.

## Candidate signed update interruption recovery

Signed replacement now writes a root-private checksummed rollback plan before the first service stop, installs persistent boot gates for monitor/web/broker/manual worker while files are inconsistent, verifies the exact before/after managed inventory, and records explicit durable phases. A mixed installation is never automatically replayed. From an independently reviewed matching recovery-capable checkout, a normal administrator can run `sudo python3 -I updates/pveups-upgrade.py --recover` after inspecting the VM console. The command rejects unexpected file/metadata drift, unsafe paths and damaged backup contents; otherwise it restores the exact pre-update files, firewall and previous monitor state, or finalizes an already committed activation without downgrading it. The signed sequence and revision markers are included in the same rollback plan. A terminal receipt stays in the private backup. Do not delete the recovery marker or boot gates manually. Signed installations refuse the unsigned channel updater. This is candidate implementation, not installed-system acceptance; interruption before publication of the recovery plan may require separate inspection of the browser operation record, and representative boot/firewall/service interruption tests are still required.

### Pre-plan interruption and compatibility
The new recovery-aware bootstrap records previous signed identity and managed inventory hashes before consuming authorization. A trusted sudo administrator can use `sudo python3 -I updates/browser-update.py abort-preplan` from the reviewed checkout only if no recovery/write fence exists and all original managed bytes, permissions and signed identity match. This consumes any matching outstanding authorization without replay. Legacy operation records lacking these hashes are intentionally refused. New bootstrap refuses migrations lacking recovery protocol 1. Receiver maintenance, archival and optional provisioning respect interrupted-update fences; terminal rolled-back/aborted records no longer block offline review. Updating or restoring a runtime invalidates only pending-index readiness stamps so older writers cannot silently invalidate indexed reconciliation. Actual installed bootstrap compatibility and privileged recovery remain acceptance gates.

### Boot-time firewall guard
The signed transaction provisions a separate fixed root-owned firewall pre-start guard before the write fence can be set. On a restart while that fence exists, the guard attempts to atomically replace only the managed nftables table with loopback-only input/output and drop-forwarding policy, then refuses the normal firewall service start. This deliberately removes remote access; use the hypervisor console for recovery. A kernel/nft failure is a failed safety check, not evidence the network is restricted. Existing active firewall rules are not changed by installing the inert guard. The verified recovery path restores the previous managed rules and services after all managed bytes are coherent. Actual reboot/nft and console-recovery testing remains mandatory.

### Upgrade an existing trusted bootstrap (candidate)

Before staging a recovery-protocol-1 candidate, an administrator with the exact reviewed second-audit installed core/bootstrap (or matching current core) can update only the independently provisioned bootstrap using the reviewed checkout:

    sudo python3 -I tools/provision-optional.py upgrade-browser-bootstrap --confirm-reviewed-bootstrap

The command requires existing disarmed configuration, no maintenance fence or unresolved browser authorization, inactive fixed update service, exact existing verifier/unit, and valid existing public trust anchor and signed identity. It accepts only the pinned second-audit bootstrap digest or exact current bytes, and replaces only that file atomically. It does not change the signing key, channel, sequence, revision, candidate, verifier or unit. Interruption leaves old or new complete bytes; the same command is idempotent. Unknown legacy variants or unresolved operation records are refused for independent review; do not force-reset trust state. No key rotation is implemented here. Test this on the disposable baseline before allowing staged updates.

### Interrupted initial signing-trust provisioning

The candidate now persists a private `.signed-provision.json` plan before writing trust files. It binds exact installed version/commit, owner sequence/channel, public-key bytes and fixed bootstrap/verifier/unit hashes. Both update paths refuse an incomplete plan. If interrupted, leave all files intact, keep protection disarmed, and rerun the original `browser-update` provisioning command with **the same reviewed checkout, public key, channel and sequence**, adding `--resume`. Only absent files are installed; changed files or unexpected staging contents require trusted-console investigation. The plan clears only after exact readback and effective unit verification. Existing completed trust cannot be reset using this option. No private key is stored, no update is staged, no service is started. Installed crash and restart acceptance is still required.

### Remove the optional manual worker

From the trusted matching checkout, with automatic protection disarmed and no readiness override or unresolved manual job, run `sudo python3 -I tools/provision-optional.py remove-manual-worker`. The operation takes the existing maintenance/broker locks, refuses active/queued or overridden units, removes only the exact reviewed fixed unit, and verifies the daemon no longer loads it. It never stops a running shutdown, deletes job or delivery evidence, or resets authorization. An interrupted daemon reload may be resumed by repeating the command. Provisioning also requires idle state and verifies the effective unit. After removal the existing double-confirmed synchronous manual shutdown flow remains available. Real installed systemd acceptance remains mandatory; do not clear jobs manually to force removal.

### Remove notification runtime (retain private state)

Use `sudo python3 -I tools/provision-optional.py remove-notifications` from the exact matching reviewed checkout with protection disarmed. It validates known runtime artifacts and effective units, revokes the sender's egress, stops ingress then sender, and removes only reviewed executable/unit files. The private configuration, dedicated account, managed marker and durable queue remain for recovery. Repeating after an interruption is supported when remaining files match. Re-provision using the original `notifications` command and reviewed endpoint file; old queued events retain their original destination generation. No credential or evidence deletion is implicit. If egress revocation or effective unit checks fail, inspect the console. Live service and firewall acceptance remains outstanding.

### Dual-signed public trust rotation

The owner creates a JSON rotation manifest with exactly `schema` (1), `kind` (`pveups-ed25519-rotation`), `channel`, installed `version` and `commit`, `previous_sequence`, strictly greater `sequence`, and SHA-256 hashes of the exact old/new public PEM bytes (`old_key_sha256`, `new_key_sha256`). Sign the exact manifest independently with both private keys using raw Ed25519 signatures; private keys remain off the controller. Run from a matching reviewed checkout: `sudo python3 -I tools/rotate-signing-key.py --manifest MANIFEST --old-public-key OLD_PEM --new-public-key NEW_PEM --old-signature OLD_SIG --new-signature NEW_SIG --confirm-reviewed-rotation`. Disarm and resolve queued manual/update operations first. Both installed verifier/bootstrap and effective maintenance unit must match. A durable existing updater fence blocks both update paths until the key and monotonically advanced signed identity agree. Repeat the exact command with `--resume` after interruption. Prior staged releases cannot be reused; restage under the new key and higher sequence. No lost-key bypass or automatic trust reset exists. Installed interruption and key lifecycle acceptance remain required.

### Published signed application candidates (candidate discovery)

The fixed publication contract is the separate `signed-releases` branch, with only `development/release-manifest.json`, `development/release-manifest.sig` (or the corresponding `production/` pair). The owner publishes the exact offline-signed manifest and raw signature; no private key is committed. The downloader resolves the publication branch to an immutable commit, verifies the signature against the previously provisioned public key, checks channel, increasing sequence, version and ancestry from installed release to candidate to main, independently checks the signed CI run and latest exact push regression, then retrieves only the four signed payloads from the immutable source commit. It does not execute them. A trusted network-enabled workstation can use `python3 -I updates/fetch-published-release.py --installed-identity /path/to/installed-signed-identity.json --public-key /path/to/owner-public.pem --output /new/private/candidate`. Use the exact installed signed identity (not a guessed sequence); the CLI refuses root and does not install. The output includes the independently fetched CI receipt for the existing trusted console staging process. No publication branch, signing key, signed release or automatic application activation is created by this code. The next tranche must wire the injectable downloader to a restricted dashboard staging service and preserve independent signed authorization. The existing Update Application button still installs only a verified staged release.
