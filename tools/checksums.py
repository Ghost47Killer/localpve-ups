"""Refresh installer source pins and release manifest before committing."""

from pathlib import Path
from hashlib import sha256


def hashes(files):
    return "".join(f"{sha256(f.read_bytes()).hexdigest()}  {f.as_posix()}\n" for f in sorted(files))


installer = Path("pveups-install.sh")
head, tail = installer.read_text().split("<<'PINS'\n", 1)
payload = [Path(s) for s in ("src/pveups.py", "src/pveups-web.py", "pveups-update.sh")]
installer.write_text(head + "<<'PINS'\n" + hashes(payload) + "PINS\n" + tail.split("PINS\n", 1)[1])
paths = [installer, Path("pveups-update.sh"), Path("release-channel.json")]
for folder in ("archive", "updates", "src", "tools", ".github"):
    paths.extend(f for f in Path(folder).rglob("*") if f.suffix in {".py", ".sh", ".yml"})
Path("SHA256SUMS").write_text(hashes(paths))
