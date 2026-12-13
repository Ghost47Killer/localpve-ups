#!/bin/bash
# Read only. Never rewrite or downgrade a saved profile.
set -euo pipefail
clear 2>/dev/null || true
sudo -- /usr/sbin/runuser -u pveups-monitor -- /usr/bin/python3 -I /usr/local/libexec/pveups.py web-test-all-ups
