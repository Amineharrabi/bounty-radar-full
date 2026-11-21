"""Consumer group `live` on hits -> Redis PUBLISH hits.live (feeds the SSE endpoints)."""
from __future__ import annotations

import asyncio

import orjson

from bounty_radar.db import kafka, redis as rdb
from bounty_radar.util import setup_logging, windows_event_loop_policy

log = setup_logging("live_fanout")


async def run() -> None:
    r = rdb.client()
    consumer = kafka.consumer("hits", group_id="live", offset_reset="latest", enable_auto_commit=True)
    await consumer.start()
    try:
        async for msg in consumer:
            await r.publish("hits.live", orjson.dumps(msg.value))
    finally:
        await consumer.stop()
        await r.aclose()


def main():
    windows_event_loop_policy()
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
