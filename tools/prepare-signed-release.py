"""Prepare an unsigned owner-release bundle from immutable, passing main bytes.

Run on the trusted signing workstation. Never create, load or transfer a
private signing key here. No publishing or deployment occurs.
"""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
VERIFY = runpy.run_path(str(ROOT / "updates/verify-release.py"))
PAYLOADS = VERIFY["PAYLOADS"]
MAX_PAYLOAD = VERIFY["MAX_PAYLOAD"]


def git_blob(root, commit, name, maximum):
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Use an immutable full commit SHA.")
    args = ["git", "-C", str(root), "cat-file"]
    spec = commit + ":" + name
    size = int(subprocess.check_output(args + ["-s", spec], timeout=15).strip())
    if not 0 < size <= maximum:
        raise ValueError("Release file exceeds its size limit.")
    raw = subprocess.check_output(args + ["blob", spec], timeout=15)
    if len(raw) != size:
        raise ValueError("Immutable blob size mismatch.")
    return raw


def prepare_manifest(commit, run_id, sequence, channel, ci, read_blob):
    VERIFY["verify_ci_record"](ci, commit, run_id)
    checksums = read_blob("SHA256SUMS", 1024 * 1024).decode("ascii")
    pins = {}
    for line in checksums.splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_./-]+)", line)
        if not match or match.group(2) in pins:
            raise ValueError("Malformed or duplicate checksum inventory.")
        pins[match.group(2)] = match.group(1)
    payloads = {}
    hashes = {}
    for name in sorted(PAYLOADS):
        raw = read_blob(name, MAX_PAYLOAD)
        if not 0 < len(raw) <= MAX_PAYLOAD:
            raise ValueError("Invalid payload size.")
        digest = hashlib.sha256(raw).hexdigest()
        if pins.get(name) != digest:
            raise ValueError("Immutable payload checksum differs: " + name)
        payloads[name] = raw
        hashes[name] = digest
    tree = ast.parse(payloads["src/pveups.py"])
    versions = [node.value.value for node in tree.body
                if isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "VERSION"
                and isinstance(node.value, ast.Constant)]
    if len(versions) != 1:
        raise ValueError("Expected one canonical application version.")
    data = dict(schema=1, channel=channel, version=versions[0], commit=commit,
                run_id=run_id, sequence=sequence, payloads=hashes)
    raw = (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()
    VERIFY["validate_manifest"](raw, channel, 0, commit, run_id)
    return data, raw, payloads


def write_bundle(directory, manifest, payloads):
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    try:
        if set(payloads) != PAYLOADS:
            raise ValueError("Unexpected payload inventory.")
        for name, raw in sorted(payloads.items()):
            VERIFY["copy_file"](directory, name, raw)
        VERIFY["copy_file"](directory, "release-manifest.json", manifest)
        for name in ("src", "updates"):
            VERIFY["sync_dir"](directory / name)
        VERIFY["sync_dir"](directory)
        VERIFY["sync_dir"](directory.parent)
    except BaseException:
        # The directory was exclusively created by this invocation.
        shutil.rmtree(directory)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run-id", required=True, type=int)
    parser.add_argument("--sequence", required=True, type=int)
    parser.add_argument("--channel", required=True, choices=("development", "production"))
    parser.add_argument("--ci-record", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Use the normal trusted signing-workstation account.")
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        parser.error("Use the reviewed full commit SHA.")
    kind = subprocess.check_output(["git", "-C", str(ROOT), "cat-file", "-t", args.commit], timeout=15)
    if kind.strip() != b"commit":
        parser.error("Expected an immutable Git commit object.")
    ci = json.loads(VERIFY["regular_bytes"](args.ci_record, 1024 * 1024),
                    object_pairs_hook=VERIFY["unique_object"])
    data, manifest, payloads = prepare_manifest(
        args.commit, args.run_id, args.sequence, args.channel, ci,
        lambda name, maximum: git_blob(ROOT, args.commit, name, maximum))
    write_bundle(args.output, manifest, payloads)
    print(json.dumps(dict(output=str(args.output), manifest_sha256=hashlib.sha256(manifest).hexdigest(),
                          version=data["version"], commit=args.commit,
                          signed=False, published=False), indent=2))


if __name__ == "__main__":
    main()
