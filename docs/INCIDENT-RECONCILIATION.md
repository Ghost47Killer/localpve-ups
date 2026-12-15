# Incident evidence reconciliation (candidate)

Use a reviewed checkout matching the installed candidate on the dedicated Debian controller. The original delivery outcome is immutable evidence; an administrator can separately record that they inspected the host and independently established that no remote guest or power job remains. Do not interpret an ACK or a receipt as application-verified physical poweroff.

From a normal sudo administrator account:

    sudo python3 -I tools/reconcile-incident-evidence.py status
    sudo python3 -I tools/reconcile-incident-evidence.py inspect FILE

Use the exact evidence filename and digest shown. Inspect the correct host console, receiver ledger, guest state, queued systemd jobs and physical power state. Disarm protection and clear outstanding authorizations/maintenance. If UPS monitoring is configured, every feed must report fresh utility. Then:

    sudo python3 -I tools/reconcile-incident-evidence.py resolve FILE DIGEST --reason "Independent console review details" --confirm-host-console

The original record is preserved. Root owns the separate receipt, bound to the exact filename and canonical content. Changed evidence requires a new review. A receipt is not a remote attestation or permission to send a shutdown. For an explicitly reviewed current target latch (including a manual operation without UPS monitoring), append --release-target when creating the receipt. This requires the current enrolled identity and does not arm automatic protection or erase planner latches. Automatic releases without measured utility are refused. Never use a stale receipt or misrepresent host observations. If a receipt already exists with a different disposition, stop and seek console review.

Status reports evidence files/bytes, available disk/inodes and a low-capacity warning. Do not delete incident files, locks or receipts. Automatic deletion is disabled. Offline archive export/compaction and bounded capacity management remain pending. If storage cannot durably record intent, no new power command may be dispatched. This workflow is not production-approved until independent validation.

Review individual operation/target records, never the mutable aggregate incident.json. Existing current-target release receipt stays tied to that exact content, including an identical superseded archive. Historical records with no retained identity remain blocked for independent console review.

New dispatch admission checks available filesystem headroom: 4 MiB plus 256 KiB per target and, where reported, 64 plus 8 free inodes per target. If insufficient, automatic dispatch is deferred and logged; manual dispatch is refused. No evidence is evicted. This is a preflight heuristic, not a guaranteed reservation. Restore capacity promptly; no automatic shutdown protection is possible without durable intent.
