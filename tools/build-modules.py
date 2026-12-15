#!/usr/bin/env python3
"""Assemble import-free isolated-mode runtime sources deterministically.

The deployed core stays a single pinned file so -I, legacy installers,
restricted host enrollment generation and rollback remain compatible.
"""
import argparse
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "src/pveups.py"
MODULES = ROOT / "src/pveups_modules"
NAMES = ("decision.py", "delivery.py", "health.py")


def bundled(source):
    for name in NAMES:
        pattern = r"(?ms)^# BEGIN MODULE " + re.escape(name) + r"\n.*?^# END MODULE " + re.escape(name) + r"\n"
        block = "# BEGIN MODULE " + name + "\n" + (MODULES / name).read_text().rstrip() + "\n# END MODULE " + name + "\n"
        source, count = re.subn(pattern, lambda match: block, source)
        if count != 1:
            raise ValueError("Expected one bundle marker for " + name)
    return source


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    old = CORE.read_text()
    new = bundled(old)
    if args.check:
        if old != new:
            raise SystemExit("Runtime bundle is stale; run tools/build-modules.py and tools/checksums.py")
    else:
        CORE.write_text(new)
