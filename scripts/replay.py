"""Re-publish recorded certstream messages (NDJSON from `ingestor --record` / record.py) into ct.certs.

    python scripts/replay.py recording.ndjson [--rate 500]   # certs per second, 0 = as fast as possible
"""
from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path

import orjson

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bounty_radar.db import kafka  # noqa: E402
from bounty_radar.pipeline.ingestor import record_key, to_record  # noqa: E402
from bounty_radar.util import windows_event_loop_policy  # noqa: E402


async def replay(path: str, rate: float) -> None:
    p = kafka.producer()
    await p.start()
    n = 0
    t0 = time.perf_counter()
    try:
        with open(path, "rb") as f:
            for line in f:
                try:
                    rec = to_record(orjson.loads(line))
                except orjson.JSONDecodeError:
                    continue
                if not rec:
                    continue
                rec["seen"] = time.time()  # re-stamp so latency figures stay meaningful
                await p.send("ct.certs", rec, key=record_key(rec))
                n += 1
                if rate and n % 100 == 0:
                    ahead = n / rate - (time.perf_counter() - t0)
                    if ahead > 0:
                        await asyncio.sleep(ahead)
        await p.flush()
    finally:
        await p.stop()
    print(f"replayed {n} certificates in {time.perf_counter() - t0:.1f}s")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--rate", type=float, default=0)
    a = ap.parse_args()
    windows_event_loop_policy()
    asyncio.run(replay(a.file, a.rate))


if __name__ == "__main__":
    main()
