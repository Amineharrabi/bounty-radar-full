"""Record N minutes of raw certstream messages to NDJSON (for offline demos), without touching Kafka.

    python scripts/record.py recording.ndjson --minutes 10
"""
from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path

from websockets.asyncio.client import connect

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bounty_radar.config import settings  # noqa: E402


async def record(path: str, minutes: float, url: str) -> None:
    end = time.monotonic() + minutes * 60
    n = 0
    with open(path, "ab") as f:
        async with connect(url, max_size=None) as ws:
            while time.monotonic() < end:
                try:
                    raw = await asyncio.wait_for(ws.recv(), timeout=max(0.1, end - time.monotonic()))
                except asyncio.TimeoutError:
                    break
                f.write(raw if isinstance(raw, bytes) else raw.encode())
                f.write(b"\n")
                n += 1
    print(f"recorded {n} messages to {path}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--minutes", type=float, default=10)
    ap.add_argument("--url", default=settings.certstream_url)
    a = ap.parse_args()
    asyncio.run(record(a.file, a.minutes, a.url))


if __name__ == "__main__":
    main()
