"""Server-Sent Events fed by Redis pub/sub `hits.live` (published by live_fanout)."""
from __future__ import annotations

from typing import Callable

import orjson
from fastapi import Request


async def hit_event_stream(request: Request, keep: Callable[[dict], bool]):
    ps = request.app.state.redis.pubsub()
    await ps.subscribe("hits.live")
    try:
        yield {"event": "ready", "data": "subscribed to hits.live"}
        while True:
            if await request.is_disconnected():
                break
            msg = await ps.get_message(ignore_subscribe_messages=True, timeout=1.0)
            if not msg:
                continue
            try:
                hit = orjson.loads(msg["data"])
            except orjson.JSONDecodeError:
                continue
            if keep(hit):
                yield {"event": "hit", "id": hit.get("id"), "data": msg["data"]}
    finally:
        await ps.unsubscribe("hits.live")
        await ps.aclose()
