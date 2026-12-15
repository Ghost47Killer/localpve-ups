import threading
import time
import secrets


class OperationJournal:
    """Separate, atomic operation record; never used as authority to replay a command."""
    def __init__(self, nodes, kind, publish, clock=time.time, operation_id=None):
        self.clock = clock
        self.publish = publish
        self.lock = threading.Lock()
        self.record = dict(id=operation_id or secrets.token_hex(16), kind=kind,
                           started=clock(), updated=clock(), status="running",
                           nodes={n["ip"]: dict(state="pending", name=n.get("name", n["ip"]),
                                                enrollment_id=n.get("enrollment_id")) for n in nodes})
        self.publish(self.record)

    def update(self, address, state, result=None):
        with self.lock:
            if address not in self.record["nodes"]:
                return
            target = self.record["nodes"][address]
            if target.get("state") == state and target.get("result") == result:
                return
            target.update(state=state, result=result)
            self.record["updated"] = self.clock()
            self.publish(self.record)

    def finish(self, results, classify):
        with self.lock:
            answers = {}
            for address, result in results:
                answers.setdefault(address, []).append(result)
            for address, target in self.record["nodes"].items():
                values = answers.get(address, [])
                result = values[0] if len(values) == 1 else None
                target.update(state=classify(result), result=result)
            self.record.update(status="finished", updated=self.clock())
            self.publish(self.record)

    def interrupted(self):
        with self.lock:
            for target in self.record["nodes"].values():
                if target["state"] not in ("accepted", "readiness_failed", "not_sent"):
                    target.update(state="uncertain", result="Operation interrupted; verify independently")
            self.record.update(status="interrupted", updated=self.clock())
            self.publish(self.record)


def operation_summary(record, active=None):
    """Public view excludes enrollment identifiers and any raw configuration."""
    status = record["status"]
    if status == "running" and active is False:
        status = "interrupted_or_unknown"
    return dict(id=record["id"], kind=record["kind"], status=status,
                started=record["started"], updated=record["updated"],
                nodes={a: {k: n.get(k) for k in ("name", "state", "result")}
                       for a, n in record["nodes"].items()})
