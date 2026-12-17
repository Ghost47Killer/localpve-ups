"""Fail closed on future published releases missing exact-main security evidence.

Uses the same verifier as the website; CI uses a read-only job token.
"""
import urllib.request
import urllib.error
import os
from pathlib import Path
import re
import runpy


ROOT = Path(__file__).resolve().parents[1]
REPO = "Ghost47Killer/localpve-ups"


def fetch(resource, limit):
    if not re.fullmatch(r"security-runs/[0-9a-f]{40}", resource):
        raise ValueError("Unexpected security endpoint.")
    path = ("/repos/" + REPO + "/actions/workflows/security.yml/runs"
            "?branch=main&event=push&head_sha=" + resource.split("/")[1] + "&per_page=20")
    headers = {"User-Agent": "UPS-Control-receipt-verifier", "Accept": "application/vnd.github+json"}
    token = os.getenv("RECEIPT_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    elif os.getenv("GITHUB_ACTIONS") == "true":
        raise RuntimeError("Missing read-only Actions receipt token.")
    # Fixed TLS host. Never follow redirects or print response bodies or credentials.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None

    request = urllib.request.Request("https://api.github.com" + path, headers=headers)
    try:
        with urllib.request.build_opener(NoRedirect).open(request, timeout=20) as response:
            if response.status != 200:
                raise RuntimeError(f"Unexpected security evidence HTTP {response.status}")
            result = response.read(limit + 1)
    except urllib.error.HTTPError as exc:
        remaining = exc.headers.get("X-RateLimit-Remaining", "unknown")
        request_id = exc.headers.get("X-GitHub-Request-Id", "unknown")
        raise RuntimeError(f"Security evidence HTTP {exc.code}, quota remaining {remaining}, request {request_id}") from None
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
