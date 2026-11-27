"""Shared summary of the "is it really new?" stage, used by GET /stats and GET /admin/overview."""
from __future__ import annotations

import datetime as dt
import time

from bounty_radar.config import settings
from bounty_radar.util import minute_key, utcnow


async def verification_summary(r, db) -> dict:
    now = utcnow()
    keys = [minute_key(now - dt.timedelta(minutes=i)) for i in range(1, 61)]

    async def total(name: str) -> int:
        return sum(int(x or 0) for x in await r.mget([f"stats:{name}:{k}" for k in keys]))

    candidates, new_hits, renewals, unverified = (await total("candidates"), await total("verified_new"),
                                                  await total("renewals"), await total("unverified"))
    paused = []
    for s in [x.strip() for x in settings.history_sources.split(",") if x.strip()]:
        until = await r.get(f"history:blocked:{s}")
        if until and float(until) > time.time():
            paused.append({"source": s, "until": dt.datetime.fromtimestamp(float(until), dt.timezone.utc).isoformat()})
    day = now - dt.timedelta(hours=24)
    by_novelty = {x["_id"] or "unchecked": x["n"] for x in await (await db.hits.aggregate([
        {"$match": {"detected_at": {"$gte": day}}},
        {"$group": {"_id": "$novelty", "n": {"$sum": 1}}}])).to_list(None)}
    parked = await total("parked")
    budget = {s: {"requests": await total(f"history_req:{s}"), "rate_limited": await total(f"history_429:{s}")}
              for s in ("certspotter", "crtsh")}
    oldest = await r.zrange("verify:retry", 0, 0, withscores=True)
    oldest_due = dt.datetime.fromtimestamp(float(oldest[0][1]), dt.timezone.utc).isoformat() if oldest else None
    decided = new_hits + renewals
    return {
        "last_60_min": {"candidates": candidates, "new_hits": new_hits, "renewals": renewals, "unverified": unverified,
                        "parked": parked, "source_requests": budget,
                        "renewal_ratio": round(renewals / decided, 3) if decided else None},
        "hits_by_novelty_24h": by_novelty,
        "retry_queue": await r.zcard("verify:retry"),
        "retry_queue_next_due": oldest_due,
        "paused_sources": paused,
        "sources": settings.history_sources,
        "novelty_window_hours": settings.novelty_window_hours,
    }
