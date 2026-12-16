"""Fail closed on future published releases missing exact-main security evidence.

Uses the same verifier as the website; no private credentials or live services.
"""
import json
from pathlib import Path
import re
import runpy
import subprocess

ROOT = Path(__file__).resolve().parents[1]
REPO = "Ghost47Killer/localpve-ups"


def fetch(resource, limit):
    if not re.fullmatch(r"security-runs/[0-9a-f]{40}", resource):
        raise ValueError("Unexpected security endpoint.")
    url = ("https://api.github.com/repos/" + REPO
           + "/actions/workflows/security.yml/runs?branch=main&event=push&head_sha="
           + resource.split("/")[1] + "&per_page=20")
    result = subprocess.run(["curl", "-q", "--fail", "--silent", "--show-error",
                             "--proto", "=https", "--tlsv1.2", "--connect-timeout", "7",
                             "--max-time", "20", "--max-filesize", str(limit), url],
                            capture_output=True, timeout=25, check=True).stdout
    if not 0 < len(result) <= limit:
        raise ValueError("Invalid security response size.")
    return result


def main():
    web = runpy.run_path(str(ROOT / "src/pveups-web.py"))
    pin = web["gh_json"]((ROOT / "release-channel.json").read_bytes())
    run = web["gh_security_run"](fetch, pin["commit"], pin["version"])
    if run is None:
        print("Legacy approved channel: security receipt not required before v1.0.7.")
    else:
        print("Verified exact application security run:", run)


if __name__ == "__main__":
    main()
