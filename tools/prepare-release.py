"""Prepare the next compatible application release without modifying the live channel."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
VERSION = re.compile(r"1\.0\.(0|[1-9][0-9]?)")
CORE = "src/pveups.py"
WEB = "src/pveups-web.py"
INSTALL = "pveups-install.sh"
README = "README.md"
CHANGELOG = "CHANGELOG.md"
CHANNEL = "release-channel.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def patch_number(version):
    match = VERSION.fullmatch(version) if isinstance(version, str) else None
    require(match and int(match[1]) < 80, "Unsupported 1.0.x migration family")
    return int(match[1])


def next_version(current, published):
    current_patch = patch_number(current)
    require(current == published, "Previous release must be published before preparing another")
    require(current_patch < 79, "Migration inventory limit reached; design the next schema family")
    return f"1.0.{current_patch+1}"


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def application_version():
    matches = re.findall(r'^VERSION = "(1\.0\.[0-9]+)"$', read(CORE), re.M)
    require(len(matches) == 1, "Ambiguous controller version")
    patch_number(matches[0])
    return matches[0]


def check():
    current = application_version()
    pin = json.loads(read(CHANNEL))
    published = pin["version"]
    patch = patch_number(published)
    anchors = ([f"0.3.{i}" for i in range(2,6)] + [f"0.4.{i}" for i in range(11)]
               + [f"0.5.{i}" for i in range(5)] + [f"1.0.{i}" for i in range(patch+1)])
    require(pin["migrations"] == anchors, "Invalid published migration history")
    require(patch_number(current) in (patch, patch+1), "Release must be current or next sequential version")
    require(re.fullmatch(r"[0-9a-f]{40}", pin["commit"]) and type(pin["run_id"]) is int
            and pin["run_id"] > 0, "Invalid production receipt")
    web = read(WEB)
    for label in (f"v{current} · Workspace", f"UPS Control <small>v{current}</small>",
                  f"Installed: v{current}<", f"<strong>{current}</strong></div>"):
        require(web.count(label) == 1, "Missing or ambiguous website version: " + label)
    require(read(INSTALL).count(f"Installing PVEUPS v{current}'") == 1, "Installer version differs")
    require(read(README).splitlines()[0] == f"# UPS Control v{current}", "README version differs")
    headings = re.findall(r"^## (1\.0\.[0-9]+) ", read(CHANGELOG), re.M)
    require(headings and headings[0] == current, "Changelog version differs")
    return current, published


def prepare(summary):
    require(summary.strip() and "\n" not in summary and "\r" not in summary,
            "Provide a nonempty, single-line release summary")
    branch = subprocess.check_output(["git", "branch", "--show-current"], cwd=ROOT, text=True).strip()
    require(branch and branch != "main", "Prepare on a feature branch, not main")
    current, published = check()
    target = next_version(current, published)
    before = (ROOT / CHANNEL).read_bytes()
    # All exact labels are verified before editing; do not globally replace historical references.
    changes = {
        CORE: read(CORE).replace(f'VERSION = "{current}"', f'VERSION = "{target}"', 1),
        WEB: read(WEB),
        INSTALL: read(INSTALL).replace(f"Installing PVEUPS v{current}'", f"Installing PVEUPS v{target}'", 1),
        README: read(README).replace(f"# UPS Control v{current}\n", f"# UPS Control v{target}\n", 1),
        CHANGELOG: read(CHANGELOG).replace("# Changelog\n\n",
            f"# Changelog\n\n## {target} — candidate (publication pending)\n\n- {summary.strip()}\n\n", 1),
    }
    for pattern in ("v{} · Workspace", "UPS Control <small>v{}</small>",
                    "Installed: v{}<", "<strong>{}</strong></div>"):
        changes[WEB] = changes[WEB].replace(pattern.format(current), pattern.format(target), 1)
    for path, content in changes.items():
        (ROOT / path).write_text(content, encoding="utf-8")
    subprocess.run([sys.executable, "tools/checksums.py"], cwd=ROOT, check=True)
    require((ROOT / CHANNEL).read_bytes() == before, "Production pin changed unexpectedly")
    check()
    print(f"Prepared {target}; review and commit on the feature branch. Production remains {published}.")


def self_test():
    require(next_version("1.0.8", "1.0.8") == "1.0.9", "Wrong next version")
    require(next_version("1.0.19", "1.0.19") == "1.0.20", "Wrong multi-digit version")
    for current, published in (("1.0.8","1.0.7"), ("1.0.79","1.0.79"), ("1.0.08","1.0.08"), ("2.0.0","2.0.0")):
        try:
            next_version(current, published)
        except ValueError:
            continue
        raise AssertionError("Unsupported release accepted")
    print("PASS: sequential release, pending publication refusal and bounded migration family")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true")
    group.add_argument("--self-test", action="store_true")
    group.add_argument("--summary")
    args = parser.parse_args()
    try:
        if args.self_test:
            self_test()
        elif args.check:
            current, published = check()
            print(f"Version contracts verified: application {current}; published {published}")
        else:
            prepare(args.summary)
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Release preparation refused: {exc}\n")
