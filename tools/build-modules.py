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
WEB = ROOT / "src/pveups-web.py"
MODULES = ROOT / "src/pveups_modules"
NAMES = ("runtime_clock.py", "configuration.py", "decision.py", "historical_replay.py", "delivery.py", "health.py", "state.py", "cluster.py", "operations.py", "stages.py", "deadlines.py", "notifications.py", "notification_events.py", "notification_policy.py", "electrical_telemetry.py", "history.py", "scoped_planner.py", "simulator.py", "receiver_client.py", "controller_maintenance.py", "incident_storage.py", "incident_recovery.py", "incident_admission.py", "incident_evidence.py", "incident_coordinator.py", "ups_drivers.py", "nut_transport.py")
WEB_NAMES = ("topology.py", "stages.py", "notification_admin.py", "history_view.py", "manual_jobs.py", "ui_theme_worker.py", "github_update.py")


def bundled(source, names=NAMES):
    for name in names:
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
    for path, names in ((CORE, NAMES), (WEB, WEB_NAMES)):
        old = path.read_text()
        new = bundled(old, names)
        if args.check:
            if old != new:
                raise SystemExit("Runtime bundle is stale: " + str(path))
        else:
            path.write_text(new)
