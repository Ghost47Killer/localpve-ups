import json
import os
import tempfile


def load_incident(directory):
    p = directory / "incident.json"
    if not p.exists():
        return {"history": {}, "sent": None}
    s = json.loads(p.read_text())
    if not isinstance(s, dict) or not isinstance(s.get("history"), dict) or "sent" not in s:
        raise RuntimeError("Invalid incident state; inspect before restarting.")
    return s


def persist_json(directory, s, filename="incident.json"):
    p = directory / filename
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".incident-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(s, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
        dirfd = os.open(directory, os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
