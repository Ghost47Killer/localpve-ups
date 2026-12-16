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
SHA = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"1\.0\.(0|[1-9][0-9]*)")
ASSETS = ("SHA256SUMS", "pveups-install.sh")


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
    return r["id"]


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


def ensure_assets(sha, target, reg, ui):
    tag = "v" + target
    tags = git("ls-remote", "--tags", "origin", "refs/tags/" + tag, "refs/tags/" + tag + "^{}")
    if not tags:
        api("git/refs", "POST", {"ref": "refs/tags/" + tag, "sha": sha})
    else:
        refs = dict(line.split("\t")[::-1] for line in tags.splitlines())
        require(refs.get("refs/tags/" + tag + "^{}", refs.get("refs/tags/" + tag)) == sha,
                "Existing tag points elsewhere; refusing overwrite")
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td)
        for asset in ASSETS:
            (folder / asset).write_bytes(blob(sha, asset))
        rels = json.loads(run("gh", "api", "--paginate", "--slurp", "repos/" + REPO + "/releases?per_page=100"))
        matching = [r for page in rels for r in page if r["tag_name"] == tag]
        require(len(matching) <= 1, "Ambiguous release")
        if not matching:
            run("gh", "release", "create", tag, *(str(folder / p) for p in ASSETS),
                "--repo", REPO, "--verify-tag", "--draft", "--title", "UPS Control " + tag,
                "--notes", f"Standard software release. Application {sha}; regression {reg}; UI {ui}. "
                "Owner-approved automatic publication policy (#44). Installed, physical and soak acceptance separate; "
                "no authorization to arm protection. Signed-only clients require an owner signature.")
        check = folder / "download"
        check.mkdir()
        run("gh", "release", "download", tag, "--repo", REPO, "--dir", str(check),
            "--pattern", ASSETS[0], "--pattern", ASSETS[1])
        for asset in ASSETS:
            require((check / asset).read_bytes() == (folder / asset).read_bytes(), "Release asset mismatch")
        rel = json.loads(run("gh", "release", "view", tag, "--repo", REPO, "--json", "isDraft,isPrerelease"))
        require(not rel["isPrerelease"], "Existing prerelease requires review")
        if rel["isDraft"]:
            run("gh", "release", "edit", tag, "--repo", REPO, "--draft=false")
        # Read back the public release and compare the downloaded bytes again.
        public = api("releases/tags/" + tag)
        require(not public["draft"] and not public["prerelease"], "Release not published")
        check2 = folder / "published"
        check2.mkdir()
        run("gh", "release", "download", tag, "--repo", REPO, "--dir", str(check2),
            "--pattern", ASSETS[0], "--pattern", ASSETS[1])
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
    if not reg or not ui:
        print("Exact-main gates not successful; retaining prior production.")
        return
    prs = api("commits/" + candidate + "/pulls?per_page=100")
    merged = [p for p in prs if p.get("merged_at") and p.get("merge_commit_sha") == candidate
              and p["base"]["ref"] == "main" and p["base"]["repo"]["full_name"] == REPO]
    require(len(merged) == 1, "Candidate lacks unique merged application PR")
    pr = merged[0]
    require(receipt(pr["head"]["sha"], "pull_request", REG, "regression"),
            "Application PR regression not verified")
    pin = next_pin(old, target, candidate, reg)
    manifest(candidate)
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
