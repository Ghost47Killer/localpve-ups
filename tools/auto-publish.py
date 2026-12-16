"""Fail-closed standard production release reconciler (trusted main only)."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

REPO = "Ghost47Killer/localpve-ups"
REG = "lab-regression.yml"
UI = "ui-theme.yml"
SEC = "security.yml"
SHA = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"1\.0\.(0|[1-9][0-9]*)")
ASSETS = ("SHA256SUMS", "pveups-install.sh", "pveups-update.sh")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, data=None):
    return subprocess.check_output(args, input=data)


def git(*args):
    return run("git", *args).decode().strip()


def blob(sha, path):
    require(SHA.fullmatch(sha), "Invalid revision")
    return run("git", "show", sha + ":" + path)


def api(path, method="GET", body=None):
    args = ["gh", "api", "--method", method, "repos/" + REPO + "/" + path]
    if body is not None:
        args += ["--input", "-"]
    return json.loads(run(*args, data=None if body is None else json.dumps(body).encode()))


def version(sha):
    m = re.search(rb'^VERSION = "(1\.0\.[0-9]+)"$', blob(sha, "src/pveups.py"), re.M)
    require(m, "Unrecognized application version")
    return m[1].decode()


def next_pin(old, target, sha, receipt):
    require(VERSION.fullmatch(old["version"]) and VERSION.fullmatch(target), "Unsupported version")
    require(int(target.split(".")[-1]) == int(old["version"].split(".")[-1]) + 1,
            "Only the next supported migration may publish")
    require(SHA.fullmatch(sha) and type(receipt) is int and receipt > 0, "Invalid receipt")
    history = old["migrations"]
    require(isinstance(history, list) and history[-1] == old["version"] and
            len(set(history)) == len(history) and target not in history, "Invalid migration history")
    anchors = ([f"0.3.{i}" for i in range(2, 6)] + [f"0.4.{i}" for i in range(11)]
               + [f"0.5.{i}" for i in range(5)] + [f"1.0.{i}" for i in range(int(target[4:]))])
    require(history == anchors and len(history) < 100, "Missing or reordered migration anchor")
    return dict(version=target, commit=sha, run_id=receipt, migrations=history + [target])


def receipt_ok(r, sha, event, workflow, branch=None):
    return (r.get("head_sha") == sha and r.get("event") == event and
            r.get("status") == "completed" and r.get("conclusion") == "success" and
            r.get("path") == ".github/workflows/" + workflow and
            r.get("repository", {}).get("full_name") == REPO and
            r.get("head_repository", {}).get("full_name") == REPO and
            (branch is None or r.get("head_branch") == branch))


def receipt(sha, event, workflow, job, branch=None, full=True):
    runs = api(f"actions/workflows/{workflow}/runs?head_sha={sha}&event={event}&per_page=100")["workflow_runs"]
    if not runs:
        return None
    r = max(runs, key=lambda x: x["id"])
    if not receipt_ok(r, sha, event, workflow, branch):
        return None
    jobs = api(f"actions/runs/{r['id']}/jobs?filter=latest&per_page=100")["jobs"]
    matches = [j for j in jobs if j["name"] == job]
    if len(jobs) != 1 or len(matches) != 1:
        return None
    j = matches[0]
    if j["status"] != "completed" or j["conclusion"] != "success":
        return None
    if full and (not j["steps"] or any(s["conclusion"] != "success" for s in j["steps"])):
        return None
    required = ({
        UI: {"Validate theme and fixed renderer"},
        SEC: {"Verify exact source inventory", "Verify encrypted backup export and authenticated roundtrip",
              "Targeted static and security regressions"},
        REG: {"Verify owner-signed release primitives", "Verify release updater launcher",
              "Exercise production dashboard and authorization forms over loopback HTTPS"},
    }).get(workflow)
    if required is None:
        return None
    if not required.issubset({step["name"] for step in j["steps"]}):
        return None
    return r["id"]


def security_required(target):
    require(VERSION.fullmatch(target), "Unsupported release version")
    return int(target.split(".")[-1]) >= 7


def security_receipt(sha, target, event, branch=None):
    if not security_required(target):
        return True
    return receipt(sha, event, SEC, "security", branch)


def manifest(sha):
    raw = blob(sha, "SHA256SUMS")
    entries = {}
    for line in raw.decode().splitlines():
        digest, sep, path = line.partition("  ")
        require(sep and re.fullmatch(r"[a-f0-9]{64}", digest) and
                re.fullmatch(r"[A-Za-z0-9_./-]+", path) and
                not path.startswith("/") and all(p not in ("", ".", "..") for p in path.split("/"))
                and path not in entries, "Unsafe checksum inventory")
        entries[path] = digest
    tree = run("git", "ls-tree", "-r", "-z", sha).decode().split("\0")
    expected = {"release-channel.json", "pveups-install.sh", "pveups-update.sh"}
    for item in filter(None, tree):
        meta, name = item.split("\t", 1)
        if name.startswith(("archive/", "updates/", "src/", "tools/", ".github/")) and name.endswith((".py", ".sh", ".yml")):
            require(meta.startswith(("100644 blob ", "100755 blob ")), "Nonregular payload")
            expected.add(name)
    require(set(entries) == expected, "Incomplete checksum inventory")
    for path, digest in entries.items():
        require(hashlib.sha256(blob(sha, path)).hexdigest() == digest, "Checksum mismatch: " + path)
    return raw


def verify_tag(tag, sha):
    ref = api("git/ref/tags/" + tag)["object"]
    require(ref["type"] == "commit" and ref["sha"] == sha, "Unexpected tag target")


def ensure_assets(sha, target, reg, ui, read_only=False):
    tag = "v" + target
    tags = git("ls-remote", "--tags", "origin", "refs/tags/" + tag, "refs/tags/" + tag + "^{}")
    if not tags:
        require(not read_only, "Waiting for release workflow")
        api("git/refs", "POST", {"ref": "refs/tags/" + tag, "sha": sha})
    else:
        refs = dict(line.split("\t")[::-1] for line in tags.splitlines())
        require(refs.get("refs/tags/" + tag + "^{}", refs.get("refs/tags/" + tag)) == sha,
                "Existing tag points elsewhere; refusing overwrite")
    verify_tag(tag, sha)
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td)
        for asset in ASSETS:
            (folder / asset).write_bytes(blob(sha, asset))
        tags_json = run("gh", "api", "--paginate", "repos/" + REPO + "/releases?per_page=100",
                        "--jq", ".[].tag_name")
        matching = [name for name in tags_json.decode().splitlines() if name == tag]
        require(len(matching) <= 1, "Ambiguous release")
        if not matching:
            require(not read_only, "Waiting for release workflow")
            run("gh", "release", "create", tag, "--target", sha,
                "--repo", REPO, "--verify-tag", "--draft", "--title", "UPS Control " + tag,
                "--notes", f"Standard software release. Application {sha}; regression {reg}; UI {ui}. "
                "Owner-approved automatic publication policy (#44). Installed, physical and soak acceptance separate; "
                "no authorization to arm protection. Signed-only clients require an owner signature.")
        detail = json.loads(run("gh", "release", "view", tag, "--repo", REPO,
                                "--json", "assets,isDraft,isPrerelease,targetCommitish"))
        require(not detail["isPrerelease"] and detail["targetCommitish"] == sha,
                "Unexpected release target or prerelease")
        existing = {a["name"] for a in detail["assets"]}
        require(existing <= set(ASSETS) and len(existing) == len(detail["assets"]), "Unexpected assets")
        missing = sorted(set(ASSETS) - existing)
        if missing:
            require(detail["isDraft"] and not read_only, "Incomplete release")
            run("gh", "release", "upload", tag, "--repo", REPO, *(str(folder / p) for p in missing))
        check = folder / "download"
        check.mkdir()
        run("gh", "release", "download", tag, "--repo", REPO, "--dir", str(check),
            "--pattern", "*")
        for asset in ASSETS:
            require((check / asset).read_bytes() == (folder / asset).read_bytes(), "Release asset mismatch")
        rel = json.loads(run("gh", "release", "view", tag, "--repo", REPO, "--json", "isDraft,isPrerelease"))
        require(not rel["isPrerelease"], "Existing prerelease requires review")
        verify_tag(tag, sha)
        if rel["isDraft"]:
            require(not read_only, "Waiting for public release")
            run("gh", "release", "edit", tag, "--repo", REPO, "--draft=false")
        # Read back the public release and compare the downloaded bytes again.
        public = api("releases/tags/" + tag)
        require(not public["draft"] and not public["prerelease"], "Release not published")
        require(sorted(a["name"] for a in public["assets"]) == sorted(ASSETS), "Unexpected public assets")
        require(read_only or public.get("immutable") is True,
                "Release is mutable. Review repository release settings before publishing the channel")
        verify_tag(tag, sha)
        check2 = folder / "published"
        check2.mkdir()
        run("gh", "release", "download", tag, "--repo", REPO, "--dir", str(check2),
            "--pattern", "*")
        for asset in ASSETS:
            require((check2 / asset).read_bytes() == (folder / asset).read_bytes(), "Published asset mismatch")


def channel_bytes(pin):
    return (json.dumps(pin, indent=2) + "\n").encode()


def publication_files(main, pin):
    channel = channel_bytes(pin)
    original = manifest(main)
    lines = original.splitlines(keepends=True)
    matches = [i for i, line in enumerate(lines) if line.endswith(b"  release-channel.json\n")]
    require(len(matches) == 1, "Invalid channel checksum entry")
    lines[matches[0]] = hashlib.sha256(channel).hexdigest().encode() + b"  release-channel.json\n"
    return {"release-channel.json": channel, "SHA256SUMS": b"".join(lines)}


def reconcile():
    require(os.environ.get("GITHUB_REPOSITORY") == REPO and
            os.environ.get("GITHUB_REF") == "refs/heads/main", "Trusted main only")
    main = api("git/ref/heads/main")["object"]["sha"]
    require(git("rev-parse", "HEAD") == main, "Main advanced; retry")
    old = json.loads(blob(main, "release-channel.json"))
    target = version(main)
    if target == old["version"]:
        # Audit the channel merge when triggered by its completed main regression.
        if os.environ.get("PUBLICATION_AUDIT_SHA") == main and (
                blob(main, "release-channel.json") != blob(git("rev-parse", main + "^1"), "release-channel.json")):
            require(receipt(main, "push", REG, "regression", "main"), "Publication regression failed")
            manifest(main)
            candidate = old["commit"]
            require(version(candidate) == target and
                    receipt(candidate, "push", REG, "regression", "main") == old["run_id"],
                    "Live application receipt mismatch")
            ui = receipt(candidate, "push", UI, "theme", "main")
            require(ui, "Live UI receipt mismatch")
            require(security_receipt(candidate, target, "push", "main"), "Live security receipt mismatch")
            ensure_assets(candidate, target, old["run_id"], ui, read_only=True)
            print("Verified publication regression, application receipts and downloads", main)
        print("Production already current; no publication.")
        return
    require(SHA.fullmatch(old["commit"]), "Invalid prior pin")
    require(subprocess.call(["git", "merge-base", "--is-ancestor", old["commit"], main]) == 0,
            "Prior production is not an ancestor")
    # Find the first-parent version transition, not a later publication or docs commit.
    candidate = None
    for sha in git("rev-list", "--first-parent", old["commit"] + ".." + main).splitlines():
        parent = git("rev-parse", sha + "^1")
        if version(sha) == target and version(parent) != target:
            candidate = sha
            break
    require(candidate, "No reviewed version-transition commit found")
    require(version(candidate) == target, "Candidate mismatch")
    reg = receipt(candidate, "push", REG, "regression", "main")
    ui = receipt(candidate, "push", UI, "theme", "main")
    if not reg or not ui or not security_receipt(candidate, target, "push", "main"):
        print("Exact-main gates not successful; retaining prior production.")
        return
    prs = api("commits/" + candidate + "/pulls?per_page=100")
    merged = [p for p in prs if p.get("merged_at") and p.get("merge_commit_sha") == candidate
              and p["base"]["ref"] == "main" and p["base"]["repo"]["full_name"] == REPO]
    require(len(merged) == 1, "Candidate lacks unique merged application PR")
    pr = merged[0]
    require(receipt(pr["head"]["sha"], "pull_request", REG, "regression"),
            "Application PR regression not verified")
    require(security_receipt(pr["head"]["sha"], target, "pull_request"),
            "Application PR security not verified")
    pin = next_pin(old, target, candidate, reg)
    manifest(candidate)
    for path, pattern in [("src/pveups-web.py", "Installed: v" + target + "<"),
                          ("pveups-install.sh", "Installing PVEUPS v" + target + "'"),
                          ("CHANGELOG.md", "## " + target + " ")]:
        require(pattern.encode() in blob(candidate, path), "Version mismatch: " + path)
    require(blob(candidate, "release-channel.json") == blob(main, "release-channel.json"),
            "Channel changed since version transition")
    branch = "auto-publish/v" + target
    require(api("git/ref/heads/main")["object"]["sha"] == main, "Main advanced")
    open_prs = api("pulls?state=open&base=main&per_page=100")
    matching = [p for p in open_prs if p["head"]["ref"] == branch]
    manual = [p for p in open_prs if p["head"]["ref"] == "publish/v" + target]
    require(not manual, "Manual publication PR exists; finish it or close it first")
    require(len(matching) <= 1, "Duplicate publication PR")
    ensure_assets(candidate, target, reg, ui)
    files = publication_files(main, pin)
    require(api("git/ref/heads/main")["object"]["sha"] == main, "Main advanced before publication")
    # Never force-update an existing publication branch. Check exact base, diff and bytes.
    if matching:
        p = matching[0]
        require(not p["draft"] and p["head"]["repo"]["full_name"] == REPO, "Unexpected publication PR")
        head = p["head"]["sha"]
        info = api("git/commits/" + head)
        require([x["sha"] for x in info["parents"]] == [main], "Publication base advanced; review and recreate")
        changed = api(f"pulls/{p['number']}/files?per_page=100")
        require({x["filename"] for x in changed} == set(files), "Unexpected publication diff")
        import base64
        for path, expected in files.items():
            actual = api("contents/" + path + "?ref=" + head)
            require(base64.b64decode(actual["content"]) == expected, "Publication bytes differ")
        if not receipt(head, "pull_request", REG, "regression"):
            print("Publication PR checks pending or failed; not merging.")
            return
        require(api("git/ref/heads/main")["object"]["sha"] == main, "Main advanced before merge")
        require(security_receipt(candidate, target, "push", "main"), "Security receipt changed")
        require(security_receipt(pr["head"]["sha"], target, "pull_request"), "PR security receipt changed")
        verify_tag("v" + target, candidate)
        result = api(f"pulls/{p['number']}/merge", "PUT", {"sha": head, "merge_method": "merge"})
        require(result["merged"], "Publication merge refused")
        live = api("contents/release-channel.json?ref=main")
        require(base64.b64decode(live["content"]) == files["release-channel.json"], "Live pin verification failed")
        print("Published", target, "publication commit", result["sha"])
        return
    import base64
    tree = api("git/commits/" + main)["tree"]["sha"]
    elements = []
    for path, data in files.items():
        b = api("git/blobs", "POST", {"content": base64.b64encode(data).decode(), "encoding": "base64"})
        elements.append({"path": path, "mode": "100644", "type": "blob", "sha": b["sha"]})
    newtree = api("git/trees", "POST", {"base_tree": tree, "tree": elements})["sha"]
    commit = api("git/commits", "POST", {"message": "Publish standard production " + target,
                                         "tree": newtree, "parents": [main]})["sha"]
    api("git/refs", "POST", {"ref": "refs/heads/" + branch, "sha": commit})
    p = api("pulls", "POST", {"title": "Publish UPS Control v" + target, "head": branch, "base": "main",
                              "body": f"Exact application {candidate}; main regression {reg}; UI {ui}. "
                              "Verified release assets. Standard only; physical acceptance separate. "
                              "Automated policy #44."})
    print("Prepared publication PR", p["html_url"])


if __name__ == "__main__":
    reconcile()
