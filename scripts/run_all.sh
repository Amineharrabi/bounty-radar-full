#!/usr/bin/env bash
# Start all Bounty Radar processes (pipeline + API). Ctrl+C stops everything.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python; [ -x "$PY" ] || PY=.venv/Scripts/python
exec "$PY" scripts/run_all.py "$@"
