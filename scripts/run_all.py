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
    "hit_writer": ["-m", "bounty_radar.pipeline.hit_writer"],
    "notifier": ["-m", "bounty_radar.pipeline.notifier"],
    "live_fanout": ["-m", "bounty_radar.pipeline.live_fanout"],
    "api": ["-m", "uvicorn", "bounty_radar.api.main:app", "--host", "0.0.0.0", "--port", "8000"],
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-api", action="store_true")
    ap.add_argument("--only", nargs="*", help="subset of: " + ", ".join(PROCS))
    a = ap.parse_args()
    names = a.only or [n for n in PROCS if not (a.no_api and n == "api")]
    (ROOT / "logs").mkdir(exist_ok=True)
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    running = {}
    for n in names:
        log = open(ROOT / "logs" / f"{n}.log", "ab")
        running[n] = subprocess.Popen([sys.executable, *PROCS[n]], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, env=env)
        print(f"started {n:12s} pid={running[n].pid}  log=logs/{n}.log")
        if n == "scope_sync":
            time.sleep(2)
    print("Ctrl+C to stop all.")
    try:
        while True:
            time.sleep(2)
            for n, p in list(running.items()):
                if p.poll() is not None:
                    print(f"!! {n} exited with code {p.returncode}, see logs/{n}.log")
                    running.pop(n)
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
