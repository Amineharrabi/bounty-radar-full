"""Start every Bounty Radar process (pipeline workers + API) and stop them together on Ctrl+C.

    python scripts/run_all.py            # everything
    python scripts/run_all.py --no-api   # pipeline only
Logs go to logs/<name>.log.
"""
from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROCS = {
    "scope_sync": ["-m", "bounty_radar.pipeline.scope_sync"],
    "ingestor": ["-m", "bounty_radar.pipeline.ingestor"],
    "matcher": ["-m", "bounty_radar.pipeline.matcher"],
    "verifier": ["-m", "bounty_radar.pipeline.verifier"],
    "hit_writer": ["-m", "bounty_radar.pipeline.hit_writer"],
    "notifier": ["-m", "bounty_radar.pipeline.notifier"],
    "live_fanout": ["-m", "bounty_radar.pipeline.live_fanout"],
    "api": ["-m", "uvicorn", "bounty_radar.api.main:app", "--host", "0.0.0.0", "--port", "8000"],
}

RESTART_DELAY = 5            # seconds before restarting a crashed worker
RESTART_MIN_UPTIME = 30      # a crash sooner than this after start counts as a crash loop
RESTART_MAX_FAST_FAILS = 5


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-api", action="store_true")
    ap.add_argument("--only", nargs="*", help="subset of: " + ", ".join(PROCS))
    a = ap.parse_args()
    names = a.only or [n for n in PROCS if not (a.no_api and n == "api")]
    (ROOT / "logs").mkdir(exist_ok=True)
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    running, started, fast_fails = {}, {}, {}

    def start(n):
        log = open(ROOT / "logs" / f"{n}.log", "ab")
        running[n] = subprocess.Popen([sys.executable, *PROCS[n]], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, env=env)
        started[n] = time.monotonic()
        print(f"started {n:12s} pid={running[n].pid}  log=logs/{n}.log")

    for n in names:
        start(n)
        if n == "scope_sync":
            time.sleep(2)
    print("Ctrl+C to stop all.")
    try:
        while True:
            time.sleep(2)
            for n, p in list(running.items()):
                if p.poll() is None:
                    continue
                print(f"!! {n} exited with code {p.returncode}, see logs/{n}.log")
                running.pop(n)
                # Restart crashed workers (a dead verifier silently stops every hit); give up on crash loops.
                fast_fails[n] = fast_fails.get(n, 0) + 1 if time.monotonic() - started[n] < RESTART_MIN_UPTIME else 0
                if fast_fails[n] >= RESTART_MAX_FAST_FAILS:
                    print(f"!! {n} keeps crashing at startup, not restarting it")
                    continue
                time.sleep(RESTART_DELAY)
                start(n)
            if not running:
                break
    except KeyboardInterrupt:
        pass
    finally:
        for p in running.values():
            if p.poll() is None:
                p.terminate()
        for p in running.values():
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    main()
