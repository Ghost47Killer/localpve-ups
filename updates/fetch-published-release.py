#!/usr/bin/env python3
"""Download a published owner-signed candidate without executing it.

The caller supplies a trusted verifier, public key and installed signed identity.
The network adapter is separate so the dashboard can eventually use its
restricted download identity. The workstation CLI never installs or signs.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import ssl
import tempfile
import urllib.request

REPO = "Ghost47Killer/localpve-ups"
API = "https://api.github.com/repos/" + REPO + "/"
RAW = "https://raw.githubusercontent.com/" + REPO + "/"
PUBLICATION_REF = "signed-releases"
SHA = r"[0-9a-f]{40}"
VERSION = r"[1-9][0-9]{0,3}\.[0-9]{1,4}\.[0-9]{1,4}"
MAX_JSON = 512 * 1024
PAYLOADS = frozenset(("src/pveups.py", "src/pveups-web.py",
                      "updates/pveups-upgrade.py", "pveups-update.sh"))


def endpoint(kind, *parts):
    if kind == "pin" and len(parts) == 1 and re.fullmatch(SHA, parts[0]):
        return RAW + parts[0] + "/release-channel.json"
    if kind == "head" and len(parts) == 1 and parts[0] in ("main", PUBLICATION_REF):
        return API + "git/ref/heads/" + parts[0]
    if kind == "compare" and len(parts) == 2 and all(re.fullmatch(SHA, p) for p in parts):
        return API + "compare/" + parts[0] + "..." + parts[1] + "?per_page=1"
    if kind == "ci" and len(parts) == 1 and re.fullmatch(r"[1-9][0-9]{0,18}", parts[0]):
        return API + "actions/runs/" + parts[0]
    if kind == "runs" and len(parts) == 1 and re.fullmatch(SHA, parts[0]):
        return API + "actions/workflows/lab-regression.yml/runs?branch=main&event=push&head_sha=" + parts[0] + "&per_page=20"
    if (kind == "manifest" and len(parts) == 3 and re.fullmatch(SHA, parts[0])
            and parts[1] in ("production",)
            and parts[2] in ("release-manifest.json", "release-manifest.sig")):
        return RAW + "/".join(parts)
    if kind == "payload" and len(parts) == 2 and re.fullmatch(SHA, parts[0]) and parts[1] in PAYLOADS:
        return RAW + "/".join(parts)
    raise ValueError("Unexpected release download endpoint.")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Release download redirects are not allowed.")


def workstation_fetch(url, limit):
    # The public CLI is for a trusted, network-enabled workstation, not root
    # or the isolated controller. The dashboard must supply a different adapter.
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         NoRedirect(), urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request(url, headers={"User-Agent": "PVEUPS-release-fetch/1",
                                                     "Accept": "application/vnd.github+json" if url.startswith(API) else "*/*"})
    with opener.open(request, timeout=15) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("Unexpected release download response.")
        size = response.headers.get("Content-Length")
        if size is not None and (not size.isdecimal() or int(size) > limit):
            raise ValueError("Release download exceeds size limit.")
        raw = response.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("Release download exceeds size limit.")
        return raw


def identity(current):
    if (not isinstance(current, dict) or set(current) != {"schema", "channel", "version", "commit", "sequence"}
            or type(current["schema"]) is not int or current["schema"] != 1
            or current["channel"] not in ("production",)
            or not isinstance(current["version"], str) or not re.fullmatch(VERSION, current["version"])
            or not isinstance(current["commit"], str) or not re.fullmatch(SHA, current["commit"])
            or type(current["sequence"]) is not int or not 0 <= current["sequence"] < 2**63):
        raise ValueError("Invalid installed signed release identity.")
    return current


def version_tuple(value):
    return tuple(int(x) for x in value.split("."))


def discover_candidate(verifier, current, public_key, fetch, progress=lambda _: None):
    current = identity(current)
    if set(verifier["PAYLOADS"]) != PAYLOADS:
        raise ValueError("Trusted verifier payload contract differs.")

    def read(kind, parts, limit):
        raw = fetch(endpoint(kind, *parts), limit)
        if not isinstance(raw, bytes) or not 0 < len(raw) <= limit:
            raise ValueError("Invalid release response size.")
        return raw

    def obj(kind, *parts):
        data = json.loads(read(kind, parts, MAX_JSON), object_pairs_hook=verifier["unique_object"])
        if not isinstance(data, dict):
            raise ValueError("Expected release metadata object.")
        return data

    def head(branch):
        data = obj("head", branch)
        sha = data.get("object", {}).get("sha")
        if data.get("ref") != "refs/heads/" + branch or not isinstance(sha, str) or not re.fullmatch(SHA, sha):
            raise ValueError("Invalid publication or main branch identity.")
        return sha

    def ancestor(old, new):
        if old == new:
            return
        data = obj("compare", old, new)
        if (data.get("status") != "ahead" or data.get("merge_base_commit", {}).get("sha") != old
                or data.get("base_commit", {}).get("sha") != old):
            raise ValueError("Release is older than or divergent from the reviewed history.")

    progress("checking")
    publication = head(PUBLICATION_REF)
    channel = current["channel"]
    manifest = read("manifest", (publication, channel, "release-manifest.json"), verifier["MAX_MANIFEST"])
    signature = read("manifest", (publication, channel, "release-manifest.sig"), 64)
    # Authenticate the exact bytes before trusting any release-controlled fields.
    verifier["verify_signature"](public_key, manifest, signature)
    meta = json.loads(manifest, object_pairs_hook=verifier["unique_object"])
    if not isinstance(meta, dict):
        raise ValueError("Invalid signed release metadata.")
    commit, run = meta.get("commit"), meta.get("run_id")
    if (not isinstance(commit, str) or not re.fullmatch(SHA, commit)
            or type(run) is not int or not 0 < run < 2**63):
        raise ValueError("Invalid signed commit or run.")
    meta = verifier["validate_manifest"](manifest, channel, current["sequence"], commit, run)
    if version_tuple(meta["version"]) < version_tuple(current["version"]):
        raise ValueError("Refusing a signed version downgrade.")
    main = head("main")
    pin = obj("pin", main)
    if (pin.get("commit") != commit or pin.get("version") != meta["version"]
            or type(pin.get("run_id")) is not int or pin["run_id"] != run):
        raise ValueError("Current main production pin does not match signed release.")
    ancestor(commit, main)
    ancestor(current["commit"], commit)
    ci = obj("ci", str(run))
    verifier["verify_ci_record"](ci, commit, run)
    # A newer failed or running push regression must not be masked by an older pass.
    runs = obj("runs", commit).get("workflow_runs")
    if not isinstance(runs, list):
        raise ValueError("Missing exact regression history.")
    exact = [r for r in runs if isinstance(r, dict) and r.get("head_sha") == commit
             and r.get("head_branch") == "main" and r.get("event") == "push"]
    if not exact or any(type(r.get("id")) is not int for r in exact):
        raise ValueError("No exact release regression.")
    latest = max(exact, key=lambda r: r["id"])
    verifier["verify_ci_record"](latest, commit, latest["id"])
    progress("downloading")
    files = {"release-manifest.json": manifest, "release-manifest.sig": signature}
    for name in sorted(PAYLOADS):
        raw = read("payload", (commit, name), verifier["MAX_PAYLOAD"])
        if hashlib.sha256(raw).hexdigest() != meta["payloads"][name]:
            raise ValueError("Signed release payload hash mismatch.")
        files[name] = raw
    if head("main") != main:
        raise ValueError("Main changed during release verification. Retry.")
    progress("verified")
    return meta, ci, files


def write_candidate(verifier, output, files, ci):
    # No overwrite, execution or publication. The existing root staging path
    # will independently copy and verify this bundle again before activation.
    if set(files) != PAYLOADS | {"release-manifest.json", "release-manifest.sig"}:
        raise ValueError("Unexpected release file inventory.")
    output = Path(output)
    output.mkdir(mode=0o700, exist_ok=False)
    try:
        for name, raw in sorted(files.items()):
            verifier["copy_file"](output, name, raw)
        verifier["copy_file"](output, "trusted-ci.json", (json.dumps(ci, sort_keys=True) + "\n").encode())
        for directory in (output / "src", output / "updates", output, output.parent):
            verifier["sync_dir"](directory)
    except BaseException:
        shutil.rmtree(output)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installed-identity", required=True, type=Path)
    parser.add_argument("--public-key", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Use the trusted network-enabled workstation, never root.")
    verifier = runpy.run_path(str(Path(__file__).resolve().with_name("verify-release.py")))
    current = json.loads(verifier["regular_bytes"](args.installed_identity, 4096),
                         object_pairs_hook=verifier["unique_object"])
    key = verifier["regular_bytes"](args.public_key, 8192)
    meta, ci, files = discover_candidate(verifier, current, key, workstation_fetch)
    write_candidate(verifier, args.output, files, ci)
    print(json.dumps(dict(commit=meta["commit"], version=meta["version"], sequence=meta["sequence"],
                          run_id=meta["run_id"], output=str(args.output), installed=False), indent=2))


if __name__ == "__main__":
    main()
