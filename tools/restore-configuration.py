"""Offline, same-controller policy export and restore. No power authority restored."""
import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import stat
import tarfile

ROOT = Path(__file__).resolve().parents[1]
BACKUPS = Path("/var/backups/pveups")
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_CONFIG = 256 * 1024
POLICY = ("poll", "charge", "runtime", "confirm", "loss_timeout", "recovery_seconds",
          "max_battery_seconds", "health_interval", "history_days")
UPS_FIELDS = ("name", "brand", "location", "thresholds")
NODE_FIELDS = ("name", "cluster", "policy_mode", "ups_ips", "charge", "runtime",
               "late_guests", "ups_policy", "stage")
CLUSTER_FIELDS = ("mode", "deadline", "reserve", "fallback", "outside", "stage")
DEFAULTS = dict(recovery_seconds=0, max_battery_seconds=0, health_interval=3600, history_days=14)


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("Duplicate configuration field.")
        result[k] = v
    return result


def parse_json(raw):
    value = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("Invalid configuration document.")
    return value


def inventory(data):
    # Bind the restore to the current physical inventory and receiver trust.
    # No actual host keys, enrollment IDs or connection secrets are exported.
    result = {}
    for kind in ("ups", "nodes"):
        entries = data[kind]
        if not isinstance(entries, list) or len(entries) > (20 if kind == "ups" else 32):
            raise ValueError("Invalid inventory.")
        for item in entries:
            address = item["ip"]
            if not isinstance(address, str) or address in result:
                raise ValueError("Duplicate or invalid endpoint.")
            if kind == "ups":
                identity = [kind, address, item.get("port", 161), item.get("version")]
                if item.get("driver","rfc1628")!="rfc1628":
                    identity.append(item["driver"])
            else:
                identity = [kind, address, item.get("local"), item.get("hostkey"),
                            item.get("enrollment_id"), item.get("receiver_protocol", 1)]
            result[address] = digest(canonical(identity))
    return result


def snapshot(data):
    def selected(value, keys):
        return {key: copy.deepcopy(value[key]) for key in keys if key in value}
    policy = {key: data[key] if key in data else DEFAULTS[key] for key in POLICY}
    if any(type(value) is not int for value in policy.values()):
        raise ValueError("Policy values must be integers.")
    clusters = data.get("clusters", {})
    if not isinstance(clusters, dict):
        raise ValueError("Invalid cluster inventory.")
    groups = {}
    for name, spec in clusters.items():
        if spec == "independent":
            groups[name] = spec
        elif isinstance(spec, dict) and set(spec) <= set(CLUSTER_FIELDS):
            groups[name] = copy.deepcopy(spec)
        else:
            raise ValueError("Unsupported cluster policy fields.")
    return dict(schema=1, inventory=inventory(data), policy=policy, clusters=groups,
                ups={u["ip"]: selected(u, UPS_FIELDS) for u in data["ups"]},
                nodes={n["ip"]: selected(n, NODE_FIELDS) for n in data["nodes"]})


def restore_policy(current, document, validate):
    if (not isinstance(document, dict)
            or set(document) != {"schema", "inventory", "policy", "clusters", "ups", "nodes"}
            or type(document["schema"]) is not int or document["schema"] != 1
            or document["inventory"] != inventory(current)
            or not isinstance(document["policy"], dict) or set(document["policy"]) != set(POLICY)
            or any(type(value) is not int for value in document["policy"].values())):
        raise ValueError("Policy schema or inventory identity differs; re-enroll through the normal workflow.")
    candidate = copy.deepcopy(current)
    for kind, fields in (("ups", UPS_FIELDS), ("nodes", NODE_FIELDS)):
        section = document[kind]
        if not isinstance(section, dict) or set(section) != {item["ip"] for item in current[kind]}:
            raise ValueError("Policy endpoint inventory differs.")
        for item in candidate[kind]:
            values = section[item["ip"]]
            if not isinstance(values, dict) or not set(values) <= set(fields):
                raise ValueError("Policy contains an unsupported field.")
            for key in fields:
                item.pop(key, None)
            item.update(copy.deepcopy(values))
    candidate.update(copy.deepcopy(document["policy"]))
    candidate["clusters"] = copy.deepcopy(document["clusters"])
    candidate["protection"] = False
    candidate.pop("authorization", None)
    candidate.pop("manual_override", None)
    # Round trip the redacted schema and invoke the live controller validator.
    # Preserve all connection credentials, receiver state, keys and management.
    if snapshot(candidate) != document:
        raise ValueError("Policy document is not canonical for the current inventory.")
    validate(candidate)
    return candidate


def read_private_backup(directory, name, owner=0):
    if not re.fullmatch(r"(?:pveups-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\.tar\.gz|policy-(?:rollback-)?[0-9a-f]{32}\.json)", name):
        raise ValueError("Select a local private backup by filename.")
    st = directory.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o077:
        raise ValueError("Unsafe backup directory.")
    fd = os.open(directory / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_nlink != 1
                or st.st_mode & 0o077 or st.st_size > MAX_ARCHIVE):
            raise ValueError("Unsafe or oversized private backup.")
        raw = stream.read(MAX_ARCHIVE + 1)
    if len(raw) > MAX_ARCHIVE:
        raise ValueError("Oversized backup.")
    if name.endswith(".json"):
        if len(raw) > MAX_CONFIG:
            raise ValueError("Oversized policy document.")
        document = parse_json(raw)
        # Earlier candidate rollback files contained full configuration. Only
        # extract the allowlisted policy; never restore old trust or secrets.
        if name.startswith("policy-rollback-") and "schema" not in document:
            document = snapshot(document)
        return document, digest(raw)
    result = None
    count = total = 0
    # No extraction, links or arbitrary destination paths. Read only the
    # exact configuration member from the private browser-generated archive.
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r|gz") as archive:
        for member in archive:
            count += 1
            total += member.size
            if count > 2048 or total > MAX_ARCHIVE or member.size < 0:
                raise ValueError("Backup archive exceeds review limits.")
            if member.name != "etc/pveups/config.json":
                continue
            if result is not None or not member.isreg() or member.size > MAX_CONFIG:
                raise ValueError("Invalid or duplicate configuration archive member.")
            value = archive.extractfile(member)
            if value is None:
                raise ValueError("Configuration archive member unavailable.")
            with value:
                result = snapshot(parse_json(value.read(MAX_CONFIG + 1)))
    if result is None:
        raise ValueError("No controller configuration in backup.")
    return result, digest(raw)


def review(current, document, source_digest, validate):
    if (current.get("protection") is not False or current.get("authorization")
            or current.get("manual_override") or not current.get("revision")):
        raise ValueError("Disarm protection and clear pending authorization before restore.")
    candidate = restore_policy(current, document, validate)
    identity = digest(canonical(dict(revision=current["revision"], source=source_digest,
                                     current=digest(canonical(current)), policy=document)))
    return candidate, identity


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("export", "plan", "apply"))
    parser.add_argument("backup", nargs="?")
    parser.add_argument("--digest")
    parser.add_argument("--confirm-disarmed", action="store_true")
    args = parser.parse_args()
    ctl = runpy.run_path(str(ROOT / "tools/controller-receiver-maintenance.py"))["Controller"]()
    archive = runpy.run_path(str(ROOT / "tools/archive-incident-evidence.py"))
    web = runpy.run_path(str(ROOT / "src/pveups-web.py"))
    with archive["offline"](ctl):
        for marker in (".update-recovery.json", ".update-write-in-progress", ".signed-provision.json"):
            ctl.r["require_absent"](ctl.cfg / marker)
        current = ctl.config()
        if args.action == "export":
            if args.backup or args.digest:
                parser.error("Export takes no backup or digest.")
            BACKUPS.mkdir(mode=0o700, exist_ok=True)
            ctl.r["safe_directory"](BACKUPS, 0, private=True)
            name = "policy-" + secrets.token_hex(16) + ".json"
            ctl.c["put"](BACKUPS / name, canonical(snapshot(current)).decode() + "\n", 0o600)
            print(json.dumps(dict(exported=name, contains_credentials=False,
                                  private_inventory=True, protection_unchanged=True)))
            return
        if not args.backup:
            parser.error("Select an existing local backup filename.")
        ctl.r["check_idle"](ctl.state, Path("/etc/pveups-web"),
                            Path("/var/lib/pveups-maintenance"), ctl.owner, 0, ctl.cfg, ctl.c)
        document, source_digest = read_private_backup(BACKUPS, args.backup)
        candidate, identity = review(current, document, source_digest, web["validate_draft"])
        if args.action == "plan":
            print(json.dumps(dict(digest=identity, revision=current["revision"],
                                  ups=len(candidate["ups"]), nodes=len(candidate["nodes"]),
                                  changed=snapshot(current) != document,
                                  protection_after=False, scope="policy_only"), indent=2))
            return
        if not args.confirm_disarmed or args.digest != identity:
            raise ValueError("Apply requires the matching reviewed digest and explicit disarmed confirmation.")
        # Same trusted endpoint identities and ports: no firewall or known-host
        # changes. Keep monitor stopped. One atomic, fsynced config replacement.
        rollback = BACKUPS / ("policy-rollback-" + secrets.token_hex(16) + ".json")
        ctl.c["put"](rollback, canonical(snapshot(current)).decode() + "\n", 0o600)
        candidate["revision"] = secrets.token_hex(16)
        candidate["generation"] = secrets.token_hex(16)
        ctl.c["put"](ctl.cfg / "config.json", canonical(candidate).decode() + "\n", 0o640, ctl.gid)
        print(json.dumps(dict(restored=True, rollback=str(rollback), protection=False,
                              monitor_restart_required=True, reverify_receivers=True)))


if __name__ == "__main__":
    main()
