"""Read-only NUT compatibility probe; run on an isolated trusted network."""
import argparse
import json
from pathlib import Path
import runpy

module = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                           "src/pveups_modules/nut_transport.py"))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address")
    parser.add_argument("device")
    parser.add_argument("--port", type=int, default=3493)
    args = parser.parse_args()
    try:
        result = module["read_observation"](args.address, args.device, args.port)
    except module["NutReadError"] as exc:
        parser.exit(1, f"NUT probe refused: {exc}\n")
    print(json.dumps(result, sort_keys=True))

if __name__ == "__main__":
    main()
