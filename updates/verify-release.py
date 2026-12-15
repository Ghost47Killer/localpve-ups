"""Verify owner-signed releases without running any downloaded code.

Use a trusted installed copy, a separately provisioned Ed25519 public key,
and a private staging directory. Verification is not installation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

PAYLOADS = frozenset(("src/pveups.py", "src/pveups-web.py",
                      "updates/pveups-upgrade.py", "pveups-update.sh"))
MAX_MANIFEST = 16384
MAX_PAYLOAD = 4 * 1024 * 1024


class VerificationError(RuntimeError):
    pass


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise VerificationError("Duplicate manifest key.")
        out[key] = value
    return out


def regular_bytes(path, limit, owner=None):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > limit:
            raise VerificationError("Unsafe or oversized release file.")
        if owner is not None and (st.st_uid != owner or st.st_mode & 0o022):
            raise VerificationError("Unsafe trust-anchor ownership or permissions.")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise VerificationError("Oversized release file.")
        return data


def payload_bytes(root, name, owner=None):
    if name not in PAYLOADS:
        raise VerificationError("Unexpected payload.")
    path = root / name
    for parent in path.parents:
        if parent == root:
            break
        if parent.is_symlink() or not parent.is_dir():
            raise VerificationError("Unsafe payload directory.")
        if owner is not None and (parent.stat().st_uid != owner or parent.stat().st_mode & 0o022):
            raise VerificationError("Unsafe payload directory permissions.")
    return regular_bytes(path, MAX_PAYLOAD, owner)


def verify_signature(public_key, manifest, signature):
    if len(signature) != 64:
        raise VerificationError("Expected raw Ed25519 signature.")
    with tempfile.TemporaryDirectory(prefix="pveups-signature-") as directory:
        root = Path(directory)
        for name, data in (("key.pem", public_key), ("manifest", manifest), ("signature", signature)):
            (root / name).write_bytes(data)
        # Require the exact Ed25519 SubjectPublicKeyInfo DER prefix and length.
        key = subprocess.run(
            ["/usr/bin/openssl", "pkey", "-pubin", "-in", str(root / "key.pem"), "-outform", "DER"],
            capture_output=True, timeout=10, check=False)
        prefix = bytes.fromhex("302a300506032b6570032100")
        if key.returncode or len(key.stdout) != len(prefix) + 32 or not key.stdout.startswith(prefix):
            raise VerificationError("Trust anchor is not an Ed25519 public key.")
        result = subprocess.run(
            ["/usr/bin/openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(root / "key.pem"),
             "-rawin", "-in", str(root / "manifest"), "-sigfile", str(root / "signature")],
            capture_output=True, timeout=10, check=False)
        if result.returncode:
            raise VerificationError("Owner release signature verification failed.")


def validate_manifest(raw, channel, installed_sequence, expected_commit, expected_run):
    try:
        data = json.loads(raw, object_pairs_hook=unique_object)
        if not isinstance(data, dict) or set(data) != {"schema", "channel", "version", "commit", "run_id", "sequence", "payloads"}:
            raise VerificationError("Invalid release manifest schema.")
        if type(data["schema"]) is not int or data["schema"] != 1:
            raise VerificationError("Unsupported release manifest schema.")
        if channel not in ("development", "production") or data["channel"] != channel:
            raise VerificationError("Release channel mismatch.")
        if not isinstance(data["version"], str) or not re.fullmatch(r"[1-9][0-9]{0,3}\.[0-9]{1,4}\.[0-9]{1,4}", data["version"]):
            raise VerificationError("Invalid release version.")
        if not isinstance(data["commit"], str) or not re.fullmatch(r"[0-9a-f]{40}", data["commit"]) or data["commit"] != expected_commit:
            raise VerificationError("Immutable commit mismatch.")
        if type(data["run_id"]) is not int or not 0 < data["run_id"] < 2**63 or data["run_id"] != expected_run:
            raise VerificationError("Regression run mismatch.")
        if (type(installed_sequence) is not int or installed_sequence < 0 or type(data["sequence"]) is not int
                or not installed_sequence < data["sequence"] < 2**63):
            raise VerificationError("Release sequence is stale or invalid.")
        hashes = data["payloads"]
        if (not isinstance(hashes, dict) or set(hashes) != PAYLOADS
                or any(not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest) for digest in hashes.values())):
            raise VerificationError("Invalid signed payload inventory.")
        return data
    except (ValueError, UnicodeError, TypeError, KeyError) as exc:
        raise VerificationError("Malformed release manifest.") from exc


def verify_bundle(directory, key_path, channel, installed_sequence, expected_commit, expected_run, *, owner=0):
    root = Path(directory)
    if root.is_symlink() or not root.is_dir():
        raise VerificationError("Unsafe release directory.")
    try:
        # Root-owned staging is mandatory in the privileged installation path.
        # Do not execute or install any original untrusted download after checking.
        st = root.stat()
        if st.st_uid != owner or st.st_mode & 0o077:
            raise VerificationError("Release staging must be private and owned by the verifier.")
        key = regular_bytes(key_path, 8192, owner)
        raw = regular_bytes(root / "release-manifest.json", MAX_MANIFEST, owner)
        signature = regular_bytes(root / "release-manifest.sig", 64, owner)
        verify_signature(key, raw, signature)
        data = validate_manifest(raw, channel, installed_sequence, expected_commit, expected_run)
        for name, digest in data["payloads"].items():
            if hashlib.sha256(payload_bytes(root, name, owner)).hexdigest() != digest:
                raise VerificationError("Signed payload hash mismatch: " + name)
        return data
    except (OSError, subprocess.SubprocessError) as exc:
        raise VerificationError("Release signature or payload unavailable.") from exc


def verify_ci_record(record, commit, run_id):
    """Check a CI record obtained through the trusted GitHub HTTPS API.

    A caller must obtain it independently; a file included in the release
    bundle is NOT independent evidence of successful regression.
    """
    expected = dict(id=run_id, head_sha=commit, status="completed", conclusion="success",
                    event="push", head_branch="main", path=".github/workflows/lab-regression.yml")
    if (not isinstance(record, dict) or any(record.get(k) != value for k, value in expected.items())
            or record.get("name") not in ("Lab regression checks", "PVEUPS regression checks")
            or not isinstance(record.get("repository"), dict)
            or record["repository"].get("full_name") != "Ghost47Killer/localpve-ups"):
        raise VerificationError("Regression has not passed for this exact release commit.")


def copy_file(directory, name, data):
    path = directory / name
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def stage_verified_bundle(source, staging_parent, key_path, channel, installed_sequence,
                          expected_commit, expected_run, ci_record, *, owner=0):
    """Copy only known bytes into fresh private staging, then verify the COPY.

    This function neither executes downloaded programs nor changes installed
    version/sequence. The trusted caller holds its maintenance lock throughout.
    """
    verify_ci_record(ci_record, expected_commit, expected_run)
    source, parent = Path(source), Path(staging_parent)
    if source.is_symlink() or not source.is_dir() or parent.is_symlink() or not parent.is_dir():
        raise VerificationError("Unsafe source or staging directory.")
    st = parent.stat()
    if st.st_uid != owner or st.st_mode & 0o077 or os.getuid() != owner:
        raise VerificationError("Staging parent must be private and owned by verifier.")
    target = Path(tempfile.mkdtemp(prefix="verified-", dir=parent))
    try:
        for name, limit in (("release-manifest.json", MAX_MANIFEST), ("release-manifest.sig", 64)):
            copy_file(target, name, regular_bytes(source / name, limit))
        for name in sorted(PAYLOADS):
            copy_file(target, name, payload_bytes(source, name))
        data = verify_bundle(target, key_path, channel, installed_sequence, expected_commit, expected_run, owner=owner)
        for subdir in (target / "src", target / "updates", target, parent):
            sync_dir(subdir)
        return target, data
    except BaseException:
        shutil.rmtree(target, ignore_errors=True)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify a staged owner-signed release; does not install anything.")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--key", type=Path, default=Path("/etc/pveups/update-signing-public.pem"))
    parser.add_argument("--channel", choices=("development", "production"), required=True)
    parser.add_argument("--installed-sequence", type=int, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    args = parser.parse_args()
    try:
        result = verify_bundle(args.directory, args.key, args.channel, args.installed_sequence, args.commit, args.run_id)
    except VerificationError as exc:
        parser.exit(1, "Verification refused: " + str(exc) + "\n")
    print(json.dumps(result, sort_keys=True))
