#!/usr/bin/env python3
"""Opt-in, local synthetic journal scan benchmark. No live state or transport."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import resource
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--journals", nargs="+", type=int, choices=(100, 1000, 10000, 50000),
                        default=(1000, 10000, 50000))
    parser.add_argument("--targets", nargs="+", type=int, choices=(1, 10, 16, 32),
                        default=(1, 16, 32))
    parser.add_argument("--dense", action="store_true",
                        help="Every record names all targets; optional high-memory worst case.")
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run as an unprivileged user on an isolated Linux test host.")
    spec = importlib.util.spec_from_file_location("core_benchmark", ROOT / "src/pveups.py")
    c = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(c)
    addresses = ["192.0.2.%d" % (i + 1) for i in range(max(args.targets))]
    with tempfile.TemporaryDirectory(prefix="pveups-evidence-benchmark-") as tmp:
        directory = Path(tmp)
        def write_record(n, entries):
            identity = format(n, "032x")
            path = directory / ("manual-operation-" + identity + ".json")
            with path.open("x") as stream:
                json.dump(dict(id=identity, status="finished", nodes=entries), stream)
            path.chmod(0o600)
            return path
        definite = dict(state="not_sent", enrollment_id="fixture")
        original_read = c.operation_read
        reads = 0
        def read(path):
            nonlocal reads
            reads += 1
            return original_read(path)
        count = 0
        with patch.object(c, "STATE", directory), patch.object(c, "operation_read", new=read):
            for size in sorted(set(args.journals)):
                for n in range(count, size):
                    members = addresses if args.dense else [addresses[n % len(addresses)]]
                    write_record(n, {address: definite for address in members})
                count = size
                for targets in sorted(set(args.targets)):
                    selected = set(addresses[:targets])
                    generation = c.LegacyEvidenceGeneration()
                    def measure(label):
                        nonlocal reads
                        reads = 0
                        start = time.monotonic()
                        results = c.legacy_manual_candidates(selected)
                        elapsed = time.monotonic() - start
                        print(json.dumps(dict(journals=size, targets=targets, dense=args.dense,
                            phase=label, seconds=round(elapsed, 6), reads=reads,
                            peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                            held=sum(map(len, results.values())))), flush=True)
                        return results
                    try:
                        with patch.object(c, "_LEGACY_EVIDENCE_GENERATION", generation):
                            if not generation.ensure(directory):
                                raise RuntimeError("Linux inotify unavailable; benchmark unsupported.")
                            if any(measure("cold").values()) or reads < size:
                                raise RuntimeError("Cold scan incomplete or unexpected held evidence.")
                            if any(measure("warm").values()) or reads != 0:
                                raise RuntimeError("Unchanged negative scan was not cached.")
                            marker = write_record(2**128 - 1, {addresses[0]:
                                dict(state="uncertain", enrollment_id="fixture")})
                            try:
                                result = measure("invalidated")
                                if (reads < size + 1 or len(result[addresses[0]]) != 1
                                        or result[addresses[0]][0][2]["state"] != "uncertain"):
                                    raise RuntimeError("New uncertain evidence was not preserved.")
                            finally:
                                marker.unlink()
                    finally:
                        generation.close()


if __name__ == "__main__":
    main()
