"""certstream (lite WebSocket) -> Kafka `ct.certs` (README §3.1).

    python -m bounty_radar.pipeline.ingestor [--record FILE] [--url ws://...]
"""
from __future__ import annotations

import argparse
import asyncio
import time

import orjson
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed

from bounty_radar.config import settings
from bounty_radar.db import kafka, redis as rdb
from bounty_radar.util import minute_key, regdomain, setup_logging, windows_event_loop_policy

log = setup_logging("ingestor")


def to_record(msg: dict) -> dict | None:
    """certstream certificate_update message -> compact ct.certs record (verified field paths)."""
    if msg.get("message_type") != "certificate_update":
        return None
    d = msg.get("data") or {}
    leaf = d.get("leaf_cert") or {}
    domains = leaf.get("all_domains") or []
    if not domains:
        return None
    issuer = leaf.get("issuer") or {}
    src = d.get("source") or {}
    return {
        "cert_index": d.get("cert_index"),
        "log": src.get("name"),
        "log_url": src.get("url"),
        "type": d.get("update_type"),
        "seen": d.get("seen"),
        "domains": domains,
        "issuer": issuer.get("O") or issuer.get("CN"),
        "issuer_cn": issuer.get("CN"),
        "not_before": leaf.get("not_before"),
        "not_after": leaf.get("not_after"),
        "fingerprint": leaf.get("fingerprint"),
    }


def record_key(rec: dict) -> str:
    first = rec["domains"][0].lower().lstrip("*.")
    return regdomain(first) or first


class Counter:
    """Batches the per-minute Redis counter instead of one INCR per certificate."""

    def __init__(self, r, prefix: str):
        self.r, self.prefix, self.n, self.total = r, prefix, 0, 0

    async def flush(self):
        if self.n:
            k = f"{self.prefix}:{minute_key()}"
            n, self.n = self.n, 0
            pipe = self.r.pipeline(transaction=False)
            pipe.incrby(k, n)
            pipe.expire(k, 7200)
            pipe.incrby(f"{self.prefix}:total", n)
            await pipe.execute()


async def run(url: str, record_path: str | None) -> None:
    r = rdb.client()
    producer = kafka.producer()
    await producer.start()
    counter = Counter(r, "stats:certs")
    rec_file = open(record_path, "ab") if record_path else None

    async def flusher():
        last = time.monotonic()
        while True:
            await asyncio.sleep(1)
            await counter.flush()
            if time.monotonic() - last > 60:
                log.info("certs produced so far: %d", counter.total)
                last = time.monotonic()

    ft = asyncio.create_task(flusher())
    try:
        # `async for` reconnects automatically with exponential backoff; pings are answered by the library.
        async for ws in connect(url, max_size=None, ping_interval=20, ping_timeout=30, open_timeout=15):
            log.info("connected to %s", url)
            try:
                async for raw in ws:
                    try:
                        msg = orjson.loads(raw)
                    except orjson.JSONDecodeError:
                        continue
                    rec = to_record(msg)
                    if rec is None:
                        continue
                    if rec_file:
                        rec_file.write(raw if isinstance(raw, bytes) else raw.encode())
                        rec_file.write(b"\n")
                    await producer.send("ct.certs", rec, key=record_key(rec))
                    counter.n += 1
                    counter.total += 1
            except ConnectionClosed as e:
                log.warning("connection closed (%s), reconnecting", e)
                continue
    finally:
        ft.cancel()
        await counter.flush()
        await producer.stop()
        if rec_file:
            rec_file.close()
        await r.aclose()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=settings.certstream_url)
    ap.add_argument("--record", help="append raw certstream messages to this NDJSON file")
    a = ap.parse_args()
    windows_event_loop_policy()
    try:
        asyncio.run(run(a.url, a.record))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
