"""Conservative PR test selection. Unknown/mixed/assembled runtime changes => full."""
import argparse
import re
import subprocess

GROUPS = {
    "receiver": (
        r"tools/(?:host-receiver-migration|controller-receiver-maintenance|check-controller-maintenance|receiver-maintenance-ticket|retire-receiver-v2|remove-retired-receiver-(?:account|privileges)|stage-receiver-v2-reenrollment|archive-receiver-ledger|verify-receiver-v2|preflight-receiver-v2|test-(?:receiver-[a-z0-9-]+|retired-receiver-[a-z0-9-]+|archive-receiver-ledger|controller-maintenance(?:-review)?|removal))\.py",
        r"docs/RECEIVER-V2-MIGRATION\.md",
    ),
    "nut": (r"src/pveups_modules/nut_transport\.py", r"tools/(?:probe-nut|test-nut-transport)\.py",
            r"docs/UPS-RUNTIME-COMPATIBILITY\.md"),
    "history": (r"tools/test-(?:history(?:-export)?|monitoring-api|historical-replay)\.py",
                r"src/pveups_modules/historical_replay\.py"),
    "theme": (r"ui/theme\.(?:json|sha256)",),
}
METADATA = {"SHA256SUMS", "ai/ACTIVE-HANDOFF.md", "docs/PROJECT-ROADMAP.md", "CHANGELOG.md"}


def classify(paths):
    scopes = set()
    for path in paths:
        if path in METADATA:
            continue
        matched = [name for name, patterns in GROUPS.items()
                   if any(re.fullmatch(pattern, path) for pattern in patterns)]
        if len(matched) != 1:
            return "full"
        scopes.add(matched[0])
    return next(iter(scopes)) if len(scopes) == 1 else "full"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base")
    parser.add_argument("head")
    args = parser.parse_args()
    for sha in (args.base, args.head):
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            parser.error("Expected immutable commit SHA.")
    paths = subprocess.check_output(["git", "diff", "--no-renames", "--name-only", "-z", args.base, args.head])
    print(classify([p.decode("utf-8", errors="strict") for p in paths.split(b"\0") if p]))


if __name__ == "__main__":
    main()
