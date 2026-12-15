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

## Offline export and compaction

H-04 offline archive lifecycle: actual console tool tools/archive-incident-evidence.py plan/export/compact. Requires disarmed configuration, exclusive controller/broker/update/manual/monitor locks; administrator stops monitoring separately, tool never stops services. Protects all current target, latest manual, current/recent incident and nested scope references. Only whole terminal clean operation groups at least 7 days old eligible; uncertain/interrupted/latched evidence remains local even with receipt. Bounded 256 files/64 MiB export to separate root-owned private filesystem, exact raw SHA256 manifest, fsync publication and readback verification. Explicit compact requires matching digest and backup confirmation, rechecks whole-group eligibility and byte hashes, writes durable root-owned index before removing eligible local copies. Supports interruption after partial compaction using index; no automatic deletion. Maintenance validates root archive index, external storage need not stay mounted; archive availability/backup is operator responsibility. Owner locks, receipts and unresolved evidence remain retained, storage exhaustion still requires administrator action. No live execution; independent review of crash recovery and archive policy required. H-04 implemented awaiting validation, with conservative retention of unresolved evidence; H-03 remains in progress pending coordinator edge review.

Use a reviewed matching installed candidate. Disarm protection, independently check utility power and host console state, stop the monitor using existing management controls, and ensure no operations are pending. Prepare a separate mounted backup filesystem with a dedicated root-owned mode 0700 archive directory and secure root-owned parent directories. Do not point the tool at controller state/config storage.

    sudo python3 -I tools/archive-incident-evidence.py plan
    sudo python3 -I tools/archive-incident-evidence.py export /mnt/incident-backup

Review the exported archive path, digest and contents; make a separate verified backup copy. Then explicitly authorize compaction:

    sudo python3 -I tools/archive-incident-evidence.py compact /mnt/incident-backup/incident-archive-DIGEST DIGEST --confirm-verified-backup

Use the exact path and digest from export. If interrupted, rerun with the same archive and digest; do not remove the archive index. Only eligible resolved local evidence is compacted. Incomplete staging directories may remain for review. Maintain and independently verify offline backups; the controller retains a root-owned digest index, not the complete exported bytes. Never delete current target records, recent history, unresolved records, receipts or lock files. Restart monitoring deliberately after maintenance; automatic protection remains disarmed until separately authorized. This candidate has not passed physical acceptance.

Archive batch raw payload is bounded to 64 MiB and 256 files in memory; compaction rechecks only the reviewed group identities. A restored snapshot that refers to compacted evidence is refused by maintenance review. Preserve the matching archive/index and independently reconcile before proceeding.

## Candidate ownership lifecycle and startup memory

Offline compaction now checks references even for already compacted groups, requires verified inactive ownership inodes, retains all unresolved/active records, publishes the verified archive index before local deletion and reclaims terminal ownership files only after evidence members are removed. Restart reconciliation streams one journal/incident at a time. Directory traversal remains proportional to unarchived historical inventory; a durable bounded active/unresolved index and large-inventory soak are still required before M-09 can close. Do not remove ownership files manually.

## Candidate pending-operation startup index

A private, fsynced index per operation mode is populated before target reservation or journal creation and cleared only after durable completion. Initial migration scans legacy histories once under the relevant admission lock; subsequent restart reconciliation reads pending identities and bounded recent state, without reopening every historical journal. Interrupted operations are classified conservatively; their historical evidence and per-target reservations remain authoritative and are not deleted by index cleanup. Archive compaction refuses pending identities. Index corruption and more than 4096 pending entries fail closed for offline review. The regression exercises 3000 historical records and checks that a subsequent startup reads only pending evidence. Legacy per-address import scans, long-duration soak, and deployed inode-exhaustion behavior still require measurement.

## Current implementation status supersedes historical pending notes
Archive compaction's digest/operation identity collision has been corrected in 52161b4. Terminal ownership reclamation and the pending-operation startup index are implemented in 88f45fd and 999d18f; the historical reference above to an unimplemented index is superseded. Actual scale/soak, restored-state reconciliation and independent H-04/M-09 acceptance are still required. Original independently tested H-01/H-02/H-03 are not reopened merely by the older narrative; repeat their scenarios at the new head.
