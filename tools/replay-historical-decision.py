"""Replay a saved recorded decision on an offline, reviewed checkout."""
import argparse
import json
from pathlib import Path
import runpy


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence",type=Path,help="Saved incident detail JSON or observation JSON")
    args=parser.parse_args()
    with args.evidence.open("rb") as stream:
        raw=stream.read(65537)
    if len(raw)>65536:
        parser.error("Evidence exceeds 64 KiB.")
    def unique(pairs):
        data={}
        for k,v in pairs:
            if k in data:
                raise ValueError("Duplicate JSON key.")
            data[k]=v
        return data
    data=json.loads(raw,object_pairs_hook=unique)
    detail = data if isinstance(data,dict) and "observation" in data else None
    if detail is not None:
        data=detail["observation"]
    if data is None:
        print(json.dumps(dict(status="unavailable",scope="node-trigger-only",results={},missing=[])))
        return
    core=runpy.run_path(str(Path(__file__).resolve().parents[1]/"src/pveups.py"))
    try:
        result=core["replay_observation"](data)
        if detail is not None:
            result["delivery"] = core["replay_delivery_evidence"](detail.get("delivery_replay"),
                detail.get("delivery"), result.get("admission"))
    except (ValueError,TypeError,KeyError,RuntimeError) as exc:
        parser.exit(2,"Replay refused: "+str(exc)+"\n")
    print(json.dumps(result,indent=2,allow_nan=False))
    if result["status"]=="mismatch" or any(result.get(k, {}).get("status")=="mismatch" for k in ("planner", "stage", "battery", "clock", "admission", "delivery")):
        raise SystemExit(1)


if __name__=="__main__":
    main()
