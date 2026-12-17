"""Syntax-check documented operator bootstrap without running network or VM operations."""
from pathlib import Path
import os
import re
import subprocess
import tempfile

guide = Path("docs/LOCAL-APPLIANCE.md").read_text()
install = Path("docs/INSTALL.md").read_text()
headings = re.findall(r"^#{1,3} .+$", guide, re.M)
assert len(headings) == len(set(headings)), "Duplicated guide sections"
assert guide.count("## One-time verified launcher bootstrap") == 1
fence = chr(96) * 3
ps = re.findall("^" + fence + r"powershell\n(.*?)^" + fence + "$", guide, re.M | re.S)
assert len(ps) == 1, "Expected a single complete PowerShell bootstrap"
remote = re.findall(r"^\s*\$remote = @'\n(.*?)^'@$", ps[0], re.M | re.S)
assert len(remote) == 1, "Expected a single embedded remote shell"
assert "$patch = [int]" in ps[0] and "$securityRuns" in ps[0] and "$anchors" in ps[0]
assert "sha256sum --strict -c -" in remote[0] and 'bash "$f" --self-test' in remote[0]
subprocess.run(["bash", "-n"], input=remote[0], text=True, check=True)
fresh = re.findall("^" + fence + r"bash\n(.*?)^" + fence + "$", install, re.M | re.S)[0]
subprocess.run(["bash", "-n"], input=fresh, text=True, check=True)
with tempfile.TemporaryDirectory() as td:
    path = Path(td) / "bootstrap.ps1"
    path.write_text(ps[0], encoding="utf-8")
    parser = "$tokens=$null; $errors=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($env:PVEUPS_DOC_BOOTSTRAP,[ref]$tokens,[ref]$errors); if ($errors.Count -gt 0) { $errors | Out-String | Write-Error; exit 1 }"
    subprocess.run(["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", parser],
                   env=dict(os.environ, PVEUPS_DOC_BOOTSTRAP=str(path)), check=True)
print("PASS: documented PowerShell parser, embedded Bash and fresh installer syntax")

readme = Path("README.md").read_text()
assert fresh == re.findall("^" + fence + r"bash\n(.*?)^" + fence + "$", readme, re.M | re.S)[0]
assert "/main/release-channel.json" in fresh and "Installer checksum mismatch" in fresh
assert 'bash "$WORK/pveups-install.sh" install </dev/tty' in fresh
for target in re.findall(r"\]\(([^)]+)\)", readme):
    path, _, anchor = target.partition("#")
    doc = Path(path)
    assert doc.is_file(), target
    if anchor:
        headings = re.findall("^#+ (.+)$", doc.read_text(), re.M)
        assert anchor in [re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings], target
