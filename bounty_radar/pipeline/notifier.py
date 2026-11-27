"""Consumer group `notify` on hits + scope.changes -> watchlist webhooks (README §3.5)."""
from __future__ import annotations

import asyncio
import time

import httpx
import orjson

from bounty_radar.db import kafka, mongo, redis as rdb
from bounty_radar.util import minute_key, setup_logging, windows_event_loop_policy
from bounty_radar.webhooks import deliver

log = setup_logging("notifier")
THROTTLE_PER_MIN = 30


def watchlist_matches(wl: dict, item: dict, *, scope_change: bool = False) -> bool:
    if not wl.get("active", True):
        return False
    if scope_change and not wl.get("include_scope_changes"):
        return False
    pids, plats = wl.get("program_ids") or [], wl.get("platforms") or []
    if not ((pids and item["program_id"] in pids) or (plats and item.get("platform") in plats)):
        return False
    if scope_change:
        return True
    # "unverified" = history sources were down for hours; ~97% of such first sightings are renewals.
    # Pushed only to watchlists that opt in; they stay visible in the API and dashboard either way.
    if item.get("novelty") == "unverified" and not wl.get("include_unverified"):
        return False
    if item.get("score", 0) < wl.get("min_score", 0):
        return False
    kws = wl.get("keywords") or []
    return not kws or any(k in item["host"] for k in kws)


class WatchlistCache:
    def __init__(self, db, r):
        self.db, self.r, self.items, self.loaded_at = db, r, [], 0.0

    async def refresh(self):
        self.items = await self.db.watchlists.find({"active": True, "webhook": {"$ne": None}}).to_list(None)
        self.loaded_at = time.monotonic()
        log.info("watchlists loaded: %d with webhooks", len(self.items))

    async def maybe_refresh(self):
        if time.monotonic() - self.loaded_at > 30:
            await self.refresh()

    async def listen(self):
        ps = self.r.pubsub()
        await ps.subscribe("watchlists.updated")
        async for msg in ps.listen():
            if msg.get("type") == "message":
                await self.refresh()


class Notifier:
    def __init__(self, db, r):
        self.db, self.r = db, r
        self.cache = WatchlistCache(db, r)
        self.sem = asyncio.Semaphore(20)
        self.client = httpx.AsyncClient(timeout=10, follow_redirects=False)
        self.tasks: set[asyncio.Task] = set()

    def _spawn(self, coro):
        t = asyncio.create_task(coro)
        self.tasks.add(t)
        t.add_done_callback(self.tasks.discard)

    async def _send(self, wl, event, data, hit_id=None):
        async with self.sem:
            res = await deliver(self.db, wl, event, data, hit_id=hit_id, client=self.client)
            log.info("delivered %s to watchlist %s -> %s %s", event, wl["_id"], res.get("status_code"), res.get("error") or "")

    async def dispatch(self, wl: dict, event: str, data: dict, hit_id: str | None = None):
        k = f"throttle:wh:{wl['_id']}:{minute_key()}"
        n = await self.r.incr(k)
        if n == 1:
            await self.r.expire(k, 120)
        if n > THROTTLE_PER_MIN:  # over budget: batch into the next digest
            await self.r.rpush(f"digest:wh:{wl['_id']}", orjson.dumps(data))
            return
        self._spawn(self._send(wl, event, data, hit_id))

    async def on_hit(self, hit: dict):
        for wl in self.cache.items:
            if watchlist_matches(wl, hit):
                await self.dispatch(wl, "hit", hit, hit_id=hit["id"])

    async def on_scope_change(self, change: dict):
        for wl in self.cache.items:
            if watchlist_matches(wl, change, scope_change=True):
                await self.dispatch(wl, "scope_change", change)

    async def digest_loop(self):
        while True:
            await asyncio.sleep(60)
            by_id = {w["_id"]: w for w in self.cache.items}
            async for key in self.r.scan_iter(match="digest:wh:*"):
                wid = key.rsplit(":", 1)[1]
                pipe = self.r.pipeline()
                pipe.lrange(key, 0, -1)
                pipe.delete(key)
                raw, _ = await pipe.execute()
                if wid in by_id and raw:
                    self._spawn(self._send(by_id[wid], "digest", {"hits": [orjson.loads(x) for x in raw]}))


async def run() -> None:
    r = rdb.client()
    mc = mongo.client()
    db = mongo.database(mc)
    n = Notifier(db, r)
    await n.cache.refresh()
    bg = [asyncio.create_task(n.cache.listen()), asyncio.create_task(n.digest_loop())]
    consumer = kafka.consumer("hits", "scope.changes", group_id="notify", offset_reset="latest")
    await consumer.start()
    try:
        while True:
            batch = await consumer.getmany(timeout_ms=1000, max_records=200)
            await n.cache.maybe_refresh()
            for tp, msgs in batch.items():
                for m in msgs:
                    if tp.topic == "hits":
                        await n.on_hit(m.value)
                    else:
                        await n.on_scope_change(m.value)
            if batch:
                await consumer.commit()
    finally:
        for t in bg:
            t.cancel()
        await consumer.stop()
        await n.client.aclose()
        await r.aclose()
        await mc.close()


def main():
    windows_event_loop_policy()
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
