"""Stage a new v2 enrollment on a fully retired Proxmox receiver.

The stage CLI never publishes a key. The activation function is reserved
for a matching controller-fence workflow and offline rehearsal.
Trusted host console, matching reviewed checkout and disarmed controller only.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import sys

ROOT = Path(__file__).resolve().parents[1]
STATE = Path("/var/lib/pveups-host-v2")


def stage(c, verify, pre, archive, migration, generated, protocol, account,
          new, helper=Path("/usr/local/libexec/pveups-receiver-v2-root")):
    digest = lambda raw: hashlib.sha256(raw).hexdigest()
    if (not isinstance(new, dict) or set(new) != {"source", "target", "host_pin", "key_pin", "public_key", "enrollment"}
            or not re.fullmatch(r"[0-9a-f]{32}", new["enrollment"])
            or not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}", new["public_key"])):
        raise ValueError("Invalid fresh enrollment identity.")
    if any(c["ip"](new[k]) != new[k] for k in ("source", "target")) or new["source"] == new["target"]:
        raise ValueError("Invalid enrollment addresses.")
    for k in ("host_pin", "key_pin"):
        if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", new[k]):
            raise ValueError("Invalid enrollment fingerprint.")
    auth = f'from="{new["source"]}",restrict,command="pveups-receiver" {new["public_key"]}\n'.encode()
    verify["check_key"](auth, new["source"], new["key_pin"], pre["fingerprint"])
    with migration["maintenance_lock"](), archive["locked"](STATE, 0):
        require_generation_idle()
        reject_host_history(archive,new)
        read = pre["regular_bytes"]
        exact = verify["exact_file"]
        run = lambda args: verify["checked"](verify["local_runner"], args)
        retirement = archive["private_bytes"](STATE / "retirement.json", 0)
        old = json.loads(retirement)
        identity = old["identity"]
        key = old["key"].encode("ascii")
        if (set(old) != {"schema", "identity", "key", "key_sha256", "phase"}
                or old["schema"] != 1 or old["phase"] != "retired"
                or set(identity) != {"source", "target", "host_pin", "key_pin"}
                or digest(key) != old["key_sha256"]
                or any(new[k] != identity[k] for k in ("source", "target", "host_pin"))
                or new["key_pin"] == identity["key_pin"]):
            raise ValueError("Retirement mismatch or reused controller key.")
        verify["check_key"](key, identity["source"], identity["key_pin"], pre["fingerprint"])
        privilege = archive["private_bytes"](STATE / "privilege-removal.json", 0)
        if json.loads(privilege) != dict(schema=1, identity=identity, phase="removed",
                retirement_sha256=digest(retirement),
                artifacts={str(c["RULE"]): digest(generated["pveups-v2.sudoers"].encode()),
                           str(helper): digest(generated["pveups-receiver-v2-root"].encode())}):
            raise ValueError("Completed privilege removal required.")
        removal = archive["private_bytes"](STATE / "account-removal.json", 0)
        previous = json.loads(removal)
        if (set(previous) != {"schema", "identity", "phase", "retirement_sha256",
                             "privilege_sha256", "shell_sha256", "uid", "gid"}
                or previous["schema"] != 1 or previous["phase"] != "removed"
                or previous["identity"] != identity
                or previous["retirement_sha256"] != digest(retirement)
                or previous["privilege_sha256"] != digest(privilege)
                or previous["shell_sha256"] != digest(generated["pveups-receiver"].encode())
                or any(type(previous[k]) is not int or not 0 < previous[k] < 1000 for k in ("uid", "gid"))):
            raise ValueError("Completed matching account removal required.")
        # Missing ledger is ambiguous (never used versus lost); no automatic reset.
        ledger_path = STATE / "requests.json"
        def ledger_digest():
            raw = archive["private_bytes"](ledger_path, 0, protocol["MAX_STATE"])
            records, retired = protocol["read_ledger_state"](ledger_path, 0)
            summary = protocol["ledger_summary"](records, retired)
            if summary["unresolved"] or summary["full"] or summary["retired_remaining"] == 0:
                raise ValueError("Receiver ledger requires independent reconciliation.")
            return digest(raw)
        binding = dict(schema=1, enrollment=new, account_removal_sha256=digest(removal),
                       ledger_sha256=ledger_digest(), uid=previous["uid"], gid=previous["gid"])
        artifacts = [(c["SHELL"], 0o755, generated["pveups-receiver"]),
                     (helper, 0o755, generated["pveups-receiver-v2-root"]),
                     (c["RULE"], 0o440, generated["pveups-v2.sudoers"])]
        plan_path = STATE / "reenrollment-stage.json"
        def guard():
            addresses = run(["/usr/sbin/ip", "-4", "-o", "addr", "show"])
            if new["target"] not in {line.split()[3].split("/")[0]
                    for line in addresses.splitlines() if len(line.split()) >= 4}:
                raise ValueError("Target address not assigned here.")
            if pre["fingerprint"](read(Path("/etc/ssh/ssh_host_ed25519_key.pub"), 0).decode()) != new["host_pin"]:
                raise ValueError("Host fingerprint differs.")
            for path in (c["AUTHKEY"], c["MATCH"], c["ARM"], Path("/etc/sudoers.d/pveups-v2")):
                verify["absent"](path)
            for directory in (c["HB"], c["KEYDIR"]):
                verify["check_directory"](directory, 0o755)
            if set(c["HB"].iterdir()) != {c["KEYDIR"], c["HB"] / ".managed"} or list(c["KEYDIR"].iterdir()):
                raise ValueError("Enrollment tombstone differs.")
            exact(c["HB"] / ".managed", 0o600, read, (new["source"] + "\n").encode())
            for path, mode, value in artifacts:
                pre["owned"](path.parent, 0, True)
                if os.path.lexists(path):
                    exact(path, mode, read, value.encode())
            if ledger_digest() != binding["ledger_sha256"]:
                raise ValueError("Ledger changed during staging.")
            run(["/usr/sbin/sshd", "-t"])
            run(["/usr/sbin/visudo", "-c"])
        def ssh_policy():
            effective = run(["/usr/sbin/sshd", "-T", "-C",
                    f"user=pveups,host={new['source']},addr={new['source']},laddr={new['target']},lport=22"])
            c["verify_ssh_policy"](effective.splitlines())
        def put_artifact(index):
            path, mode, value = artifacts[index]
            if not os.path.lexists(path):
                c["put"](path, value, mode)
            exact(path, mode, read, value.encode())
        guard()
        initial = account(c, previous)
        present = [os.path.lexists(path) for path, _, _ in artifacts]
        if os.path.lexists(plan_path):
            plan = json.loads(archive["private_bytes"](plan_path, 0))
            if plan not in (dict(binding, phase="planned"), dict(binding, phase="staged")):
                raise ValueError("Existing stage plan differs; no enrollment replacement.")
            if plan["phase"] == "staged" and (not all(present) or any(v is None for v in initial.values())):
                raise ValueError("Staged enrollment artifacts unexpectedly missing.")
        else:
            if any(present) or any(v is not None for v in initial.values()):
                raise ValueError("Retired layout must be empty of executable and account artifacts.")
            migration["drain"](run, uid=previous["uid"])
            plan = dict(binding, phase="planned")
            c["put"](plan_path, json.dumps(plan, sort_keys=True) + "\n", 0o600)
        if ((initial["gid"] is not None and not present[0])
                or (present[1] and (not present[0] or initial["uid"] is None))
                or (present[2] and not present[1])):
            raise ValueError("Unexpected staged artifact order.")
        guard()
        migration["drain"](run, uid=previous["uid"])
        put_artifact(0)
        current = account(c, previous)
        if current["gid"] is None:
            run(["/usr/sbin/groupadd", "--system", "--gid", str(previous["gid"]), "pveups"])
        current = account(c, previous)
        if current["uid"] is None:
            run(["/usr/sbin/useradd", "--system", "--uid", str(previous["uid"]),
                 "--gid", str(previous["gid"]), "--no-create-home", "--home-dir", str(c["HB"]),
                 "--shell", str(c["SHELL"]), "--password", "!", "pveups"])
        if account(c, previous) != dict(uid=previous["uid"], gid=previous["gid"]):
            raise ValueError("Staged account identity differs.")
        ssh_policy()
        if not os.path.lexists(c["RULE"]):
            result = verify["local_runner"](["/usr/bin/sudo", "-n", "-l", "-U", "pveups"])
            if result.returncode != 1 or not re.search(
                    r"(?m)^User pveups is not allowed to run sudo on [^\r\n]+\.?\s*$",
                    result.stdout + "\n" + result.stderr):
                raise ValueError("Unexpected pre-existing sudo permission.")
        put_artifact(1)
        put_artifact(2)
        guard()
        verified = verify["inspect_host"](new["source"], new["target"], new["host_pin"], new["key_pin"], revoked=True)
        if verified["ledger_unresolved"]:
            raise ValueError("Unresolved ledger.")
        migration["drain"](run, uid=previous["uid"])
        guard()
        c["put"](plan_path, json.dumps(dict(binding, phase="staged"), sort_keys=True) + "\n", 0o600)
        stage_sha256 = digest(archive["private_bytes"](plan_path, 0))
        return dict(status="staged_key_absent", enrollment=new["enrollment"], key_pin=new["key_pin"],
                    stage_sha256=stage_sha256,
                    ledger_sha256=binding["ledger_sha256"], shutdown_access_enabled=False)




def activation_identity(stage_digest, revision, enrollment):
    """Digest-bound console handoff, not a remotely authenticated attestation."""
    value = dict(schema=1, stage_sha256=stage_digest, controller_revision=revision, enrollment=enrollment)
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def activation(c, verify, pre, archive, migration, generated, protocol, account,
               ticket, *, revoke=False, helper=Path("/usr/local/libexec/pveups-receiver-v2-root")):
    """Offline candidate: not exposed by CLI until the controller fence exists."""
    digest = lambda raw: hashlib.sha256(raw).hexdigest()
    if (not isinstance(ticket, dict) or set(ticket) != {"schema", "stage_sha256",
            "controller_revision", "enrollment", "fence_identity"}
            or type(ticket["schema"]) is not int or ticket["schema"] != 1):
        raise ValueError("Invalid activation handoff.")
    for key, size in (("stage_sha256", 64), ("controller_revision", 32),
                      ("enrollment", 32), ("fence_identity", 64)):
        if not isinstance(ticket[key], str) or not re.fullmatch("[0-9a-f]{"+str(size)+"}", ticket[key]):
            raise ValueError("Invalid activation handoff identity.")
    if ticket["fence_identity"] != activation_identity(ticket["stage_sha256"], ticket["controller_revision"], ticket["enrollment"]):
        raise ValueError("Activation handoff digest differs.")
    with migration["maintenance_lock"](), archive["locked"](STATE, 0):
        require_generation_idle()
        read = archive["private_bytes"]
        stage_raw = read(STATE/"reenrollment-stage.json", 0)
        staged = json.loads(stage_raw)
        if (digest(stage_raw) != ticket["stage_sha256"] or staged.get("phase") != "staged"
                or staged.get("schema") != 1 or set(staged) != {"schema","enrollment","account_removal_sha256",
                    "ledger_sha256","uid","gid","phase"}):
            raise ValueError("Completed matching stage required.")
        new = staged["enrollment"]
        if (set(new) != {"source","target","host_pin","key_pin","public_key","enrollment"}
                or new["enrollment"] != ticket["enrollment"]
                or not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}", new["public_key"])
                or any(c["ip"](new[k]) != new[k] for k in ("source","target"))
                or new["source"] == new["target"]
                or any(not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", new[k]) for k in ("host_pin","key_pin"))
                or any(type(staged[k]) is not int or not 0 < staged[k] < 1000 for k in ("uid","gid"))):
            raise ValueError("Invalid staged identity.")
        retirement_raw = read(STATE/"retirement.json",0)
        privilege_raw = read(STATE/"privilege-removal.json",0)
        removal_raw = read(STATE/"account-removal.json",0)
        retirement, privilege, removal = map(json.loads,(retirement_raw,privilege_raw,removal_raw))
        old = retirement["identity"]
        if (digest(removal_raw) != staged["account_removal_sha256"]
                or retirement["phase"] != "retired" or privilege["phase"] != "removed" or removal["phase"] != "removed"
                or removal["retirement_sha256"] != digest(retirement_raw)
                or privilege["retirement_sha256"] != digest(retirement_raw)
                or removal["privilege_sha256"] != digest(privilege_raw)
                or removal["identity"] != old or privilege["identity"] != old
                or any(new[k] != old[k] for k in ("source","target","host_pin"))
                or new["key_pin"] == old["key_pin"]
                or digest(retirement["key"].encode("ascii")) != retirement["key_sha256"]
                or any(staged[k] != removal[k] for k in ("uid","gid"))
                or removal["shell_sha256"] != digest(generated["pveups-receiver"].encode())
                or privilege["artifacts"] != {str(c["RULE"]):digest(generated["pveups-v2.sudoers"].encode()),
                                             str(helper):digest(generated["pveups-receiver-v2-root"].encode())}):
            raise ValueError("Prior lifecycle evidence differs.")
        raw_key = (f'from="{new["source"]}",restrict,command="pveups-receiver" '
                   + new["public_key"] + "\n").encode("ascii")
        verify["check_key"](raw_key,new["source"],new["key_pin"],pre["fingerprint"])
        verify["check_key"](retirement["key"].encode("ascii"),old["source"],old["key_pin"],pre["fingerprint"])
        auth, plan_path = c["AUTHKEY"], STATE/"reenrollment-activation.json"
        binding = dict(schema=1,ticket=ticket,key_sha256=digest(raw_key),
                       ledger_sha256=staged["ledger_sha256"])
        run = lambda args: verify["checked"](verify["local_runner"],args)
        def store(phase):
            c["put"](plan_path,json.dumps(dict(binding,phase=phase),sort_keys=True)+"\n",0o600)
        def present():
            if os.path.lexists(auth):
                verify["exact_file"](auth,0o644,pre["regular_bytes"],raw_key)
                return True
            return False
        def host_identity():
            addresses=run(["/usr/sbin/ip","-4","-o","addr","show"])
            if new["target"] not in {line.split()[3].split("/")[0] for line in addresses.splitlines() if len(line.split())>=4}:
                raise ValueError("Target address differs.")
            if pre["fingerprint"](pre["regular_bytes"](Path("/etc/ssh/ssh_host_ed25519_key.pub"),0).decode())!=new["host_pin"]:
                raise ValueError("Pinned host differs.")
            for directory in (c["HB"],c["KEYDIR"]):
                verify["check_directory"](directory,0o755)
            if set(c["HB"].iterdir())!={c["KEYDIR"],c["HB"]/".managed"} or set(c["KEYDIR"].iterdir()) not in (set(),{auth}):
                raise ValueError("Enrollment directory differs.")
            verify["exact_file"](c["HB"]/".managed",0o600,pre["regular_bytes"],(new["source"]+"\n").encode())
        def guard(revoked):
            host_identity()
            if account(c,staged)!=dict(uid=staged["uid"],gid=staged["gid"]) or present()==revoked:
                raise ValueError("Staged account or key state differs.")
            if digest(read(STATE/"requests.json",0,protocol["MAX_STATE"]))!=staged["ledger_sha256"]:
                raise ValueError("Ledger changed during activation.")
            records,retired=protocol["read_ledger_state"](STATE/"requests.json",0)
            summary=protocol["ledger_summary"](records,retired)
            if summary["unresolved"] or summary["full"] or not summary["retired_remaining"]:
                raise ValueError("Ledger requires independent reconciliation.")
            result=verify["inspect_host"](new["source"],new["target"],new["host_pin"],new["key_pin"],revoked=revoked)
            if result["ledger_unresolved"]:
                raise ValueError("Unresolved ledger.")
        host_identity()
        exists=present()
        if os.path.lexists(plan_path):
            plan=json.loads(read(plan_path,0))
            if plan not in tuple(dict(binding,phase=p) for p in ("planned","published","revoking","revoked")):
                raise ValueError("Existing activation identity differs.")
            phase=plan["phase"]
        else:
            if exists:
                raise ValueError("Unexpected key without matching activation plan.")
            if revoke:
                # An authorized but not-yet-published key can also be
                # permanently revoked. No ledger reset or power probe.
                store("revoking")
                phase="revoking"
            else:
                guard(True)
                migration["drain"](run,uid=staged["uid"])
                guard(True)
                store("planned")
                phase="planned"
        if revoke:
            # Ledger drift or unresolved evidence must not prevent exact-key revocation.
            if phase=="revoked" and exists:
                raise ValueError("Revoked key unexpectedly restored.")
            if phase!="revoked":
                store("revoking")
                if exists:
                    auth.unlink()
                    archive["sync"](auth.parent)
                migration["drain"](run,uid=staged["uid"])
                host_identity()
                if present():
                    raise ValueError("Key unexpectedly restored.")
                store("revoked")
            return dict(status="activation_revoked",enrollment=new["enrollment"],
                        fence_identity=ticket["fence_identity"],ledger_preserved=True,shutdown_access_enabled=False)
        if phase in ("revoking","revoked") or phase=="published" and not exists:
            raise ValueError("Activation cannot restore revoked or missing key.")
        guard(not exists)
        if not exists:
            migration["drain"](run,uid=staged["uid"])
            guard(True)
            c["put"](auth,raw_key.decode("ascii"),0o644)
        # An interruption leaves a durable plan; resume or revoke with the same handoff.
        guard(False)
        store("published")
        return dict(status="restricted_key_published",enrollment=new["enrollment"],
                    fence_identity=ticket["fence_identity"],key_pin=new["key_pin"],
                    ledger_sha256=staged["ledger_sha256"],controller_must_remain_fenced=True,
                    physical_poweroff_verified=False)




GENERATION_FILES = ("retirement.json", "privilege-removal.json", "account-removal.json",
                    "reenrollment-stage.json", "reenrollment-activation.json")
GENERATION_TRANSITION = "reenrollment-generation-transition.json"


def require_generation_idle():
    if os.path.lexists(STATE/GENERATION_TRANSITION):
        raise ValueError("Host enrollment generation transition needs exact recovery.")


def generation_digest(raw):
    return hashlib.sha256(raw).hexdigest()


def generation_key(new):
    return (f'from="{new["source"]}",restrict,command="pveups-receiver" '
            + new["public_key"] + "\n").encode("ascii")


def generation_history(archive, enrollment):
    if not isinstance(enrollment,str) or not re.fullmatch("[0-9a-f]{32}",enrollment):
        raise ValueError("Invalid historical host enrollment.")
    raw=archive["private_bytes"](STATE/("reenrollment-history-"+enrollment+".json"),0,65536)
    return validate_generation_history(json.loads(raw),enrollment)


def validate_generation_history(value,enrollment):
    if (not isinstance(value,dict) or set(value)!={"schema","enrollment","records","next_retirement"}
            or type(value["schema"]) is not int or value["schema"]!=1 or value["enrollment"]!=enrollment
            or not isinstance(value["records"],dict) or set(value["records"])!=set(GENERATION_FILES)
            or any(not isinstance(v,str) or len(v.encode())>8192 for v in value["records"].values())):
        raise ValueError("Invalid host generation history.")
    records={name:json.loads(data) for name,data in value["records"].items()}
    old,privilege,account,stage_record,activation_record=(records[k] for k in GENERATION_FILES)
    new=stage_record["enrollment"]
    new_key=generation_key(new)
    identity={k:new[k] for k in ("source","target","host_pin","key_pin")}
    expected=dict(schema=1,identity=identity,key=new_key.decode("ascii"),
                  key_sha256=generation_digest(new_key),phase="retired")
    ticket=activation_record["ticket"]
    if (old["phase"]!="retired" or privilege["phase"]!="removed" or account["phase"]!="removed"
            or stage_record["phase"]!="staged" or activation_record["phase"]!="revoked"
            or privilege["identity"]!=old["identity"] or account["identity"]!=old["identity"]
            or generation_digest(old["key"].encode("ascii"))!=old["key_sha256"]
            or privilege["retirement_sha256"]!=generation_digest(value["records"]["retirement.json"].encode())
            or account["retirement_sha256"]!=privilege["retirement_sha256"]
            or account["privilege_sha256"]!=generation_digest(value["records"]["privilege-removal.json"].encode())
            or stage_record["account_removal_sha256"]!=generation_digest(value["records"]["account-removal.json"].encode())
            or any(stage_record[k]!=account[k] for k in ("uid","gid"))
            or new["enrollment"]!=enrollment or ticket["enrollment"]!=enrollment
            or ticket["stage_sha256"]!=generation_digest(value["records"]["reenrollment-stage.json"].encode())
            or ticket["fence_identity"]!=activation_identity(ticket["stage_sha256"],ticket["controller_revision"],enrollment)
            or activation_record["key_sha256"]!=expected["key_sha256"]
            or activation_record["ledger_sha256"]!=stage_record["ledger_sha256"]
            or any(identity[k]!=old["identity"][k] for k in ("source","target","host_pin"))
            or identity["key_pin"]==old["identity"]["key_pin"]
            or value["next_retirement"]!=expected):
        raise ValueError("Host generation evidence chain differs.")
    return value


def reject_host_history(archive, new):
    paths=sorted(STATE.glob("reenrollment-history-*.json"))
    if len(paths)>1024:
        raise ValueError("Host enrollment history requires independent review.")
    for path in paths:
        ident=path.name.removeprefix("reenrollment-history-").removesuffix(".json")
        history=generation_history(archive,ident)
        old=json.loads(history["records"]["retirement.json"])["identity"]
        if new["enrollment"]==ident or new["key_pin"] in (old["key_pin"],history["next_retirement"]["identity"]["key_pin"]):
            raise ValueError("Historical host enrollment or key cannot be reused.")


def advance_revoked_generation(c,verify,pre,archive,migration,protocol,account,enrollment):
    """Archive a revoked generation and seed the next retirement chain.

    Offline candidate only. The receiver request ledger is never written.
    Current receiver privileges remain intact for the normal ordered removal
    workflow. Never perform this while the key is published or remote jobs run.
    """
    if not isinstance(enrollment,str) or not re.fullmatch("[0-9a-f]{32}",enrollment):
        raise ValueError("Invalid generation identity.")
    marker=STATE/GENERATION_TRANSITION
    history_path=STATE/("reenrollment-history-"+enrollment+".json")
    read=archive["private_bytes"]
    with migration["maintenance_lock"](), archive["locked"](STATE,0):
        def guard(staged,identity,retirement):
            verify["absent"](c["AUTHKEY"])
            if account(c,staged)!=dict(uid=staged["uid"],gid=staged["gid"]):
                raise ValueError("Receiver account differs from revoked generation.")
            verify["check_key"](retirement["key"].encode("ascii"),identity["source"],
                                identity["key_pin"],pre["fingerprint"])
            result=verify["inspect_host"](identity["source"],identity["target"],identity["host_pin"],
                                          identity["key_pin"],revoked=True)
            records,retired=protocol["read_ledger_state"](STATE/"requests.json",0)
            if result["ledger_unresolved"] or protocol["ledger_summary"](records,retired)["unresolved"]:
                raise ValueError("Unresolved receiver request ledger.")
        def reviewed_drain(staged,identity,retirement):
            guard(staged,identity,retirement)
            migration["drain"](lambda args:verify["checked"](verify["local_runner"],args),uid=staged["uid"])
            guard(staged,identity,retirement)
        if not os.path.lexists(history_path):
            if os.path.lexists(marker):
                raise ValueError("Transition history missing.")
            if not all(os.path.lexists(STATE/name) for name in GENERATION_FILES):
                raise ValueError("Complete revoked generation receipts required.")
            records={name:read(STATE/name,0,8192).decode("utf-8") for name in GENERATION_FILES}
            staged=json.loads(records["reenrollment-stage.json"])
            new=staged["enrollment"]
            if new["enrollment"]!=enrollment or json.loads(records["reenrollment-activation.json"])["phase"]!="revoked":
                raise ValueError("Exact revoked generation required.")
            raw=generation_key(new)
            identity={k:new[k] for k in ("source","target","host_pin","key_pin")}
            next_retirement=dict(schema=1,identity=identity,key=raw.decode("ascii"),
                                 key_sha256=generation_digest(raw),phase="retired")
            value=dict(schema=1,enrollment=enrollment,records=records,next_retirement=next_retirement)
            validate_generation_history(value,enrollment)
            reviewed_drain(staged,identity,next_retirement)
            for name in GENERATION_FILES:
                if read(STATE/name,0)!=records[name].encode():
                    raise ValueError("Generation receipt changed before archival.")
            # Archive exact bytes only after the complete chain and revoked
            # host layout have passed validation and the sessions have drained.
            c["put"](history_path,json.dumps(value,sort_keys=True)+"\n",0o600)
        history=generation_history(archive,enrollment)
        staged=json.loads(history["records"]["reenrollment-stage.json"])
        identity=history["next_retirement"]["identity"]
        new_raw=(json.dumps(history["next_retirement"],sort_keys=True)+"\n").encode()
        original_raw=history["records"]["retirement.json"].encode()
        binding=dict(schema=1,enrollment=enrollment,history_sha256=generation_digest(read(history_path,0,65536)))
        if not os.path.lexists(marker):
            if read(STATE/"retirement.json",0)!=original_raw:
                # Idempotent terminal check; do not touch a newer generation.
                if (read(STATE/"retirement.json",0)==new_raw
                        and not any(os.path.lexists(STATE/name) for name in GENERATION_FILES[1:])):
                    return dict(status="host_generation_retired",enrollment=enrollment,ledger_preserved=True,
                                already_complete=True)
                raise ValueError("Current retirement differs from archived generation.")
            for name in GENERATION_FILES:
                if read(STATE/name,0)!=history["records"][name].encode():
                    raise ValueError("Current host generation differs from archive.")
            reviewed_drain(staged,identity,history["next_retirement"])
            c["put"](marker,json.dumps(binding,sort_keys=True)+"\n",0o600)
        elif json.loads(read(marker,0))!=binding:
            raise ValueError("Another host generation transition is active.")
        if read(STATE/"retirement.json",0) not in (original_raw,new_raw):
            raise ValueError("Unexpected retirement pointer.")
        for name in GENERATION_FILES[1:]:
            path=STATE/name
            if os.path.lexists(path) and read(path,0)!=history["records"][name].encode():
                raise ValueError("Unexpected generation receipt.")
        reviewed_drain(staged,identity,history["next_retirement"])
        if generation_history(archive,enrollment)!=history:
            raise ValueError("Host archive changed.")
        # New retirement is always revoked. Keep transition marker until
        # every superseded pointer is removed and synced.
        if read(STATE/"retirement.json",0)!=new_raw:
            c["put"](STATE/"retirement.json",new_raw.decode(),0o600)
        for name in GENERATION_FILES[1:]:
            path=STATE/name
            if os.path.lexists(path):
                if read(path,0)!=history["records"][name].encode():
                    raise ValueError("Generation receipt changed.")
                path.unlink()
                archive["sync"](STATE)
        if read(STATE/"retirement.json",0)!=new_raw:
            raise ValueError("New retirement did not persist.")
        guard(staged,identity,history["next_retirement"])
        marker.unlink()
        archive["sync"](STATE)
        return dict(status="host_generation_retired",enrollment=enrollment,ledger_preserved=True,
                    already_complete=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-controller-disarmed", action="store_true", required=True)
    parser.add_argument("--confirm-fresh-controller-key", action="store_true", required=True)
    parser.add_argument("--confirm-remote-idle", action="store_true", required=True)
    parser.parse_args()
    c = runpy.run_path(str(ROOT / "src/pveups.py"))
    c["root"]()
    c["host_only"]()
    try:
        new = runpy.run_path(str(ROOT / "tools/receiver-maintenance-ticket.py"))["read_input"](sys.stdin)
        result = stage(c, runpy.run_path(str(ROOT / "tools/verify-receiver-v2.py")),
            runpy.run_path(str(ROOT / "tools/preflight-receiver-v2.py")),
            runpy.run_path(str(ROOT / "tools/archive-receiver-ledger.py")),
            runpy.run_path(str(ROOT / "tools/host-receiver-migration.py")),
            runpy.run_path(str(ROOT / "tools/build-receiver-v2.py"))["artifacts"](),
            runpy.run_path(str(ROOT / "src/pveups_modules/receiver_protocol.py")),
            runpy.run_path(str(ROOT / "tools/remove-retired-receiver-account.py"))["local_account"], new)
    except Exception:
        parser.exit(1, "Enrollment staging refused or interrupted. Preserve all evidence and keep the key unpublished.\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
