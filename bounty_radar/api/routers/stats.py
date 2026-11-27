from __future__ import annotations

import asyncio
import datetime as dt
import time

import orjson
from fastapi import APIRouter, Request

from bounty_radar.api.deps import render
from bounty_radar.api.verification import verification_summary
from bounty_radar.db import kafka
from bounty_radar.util import minute_key, utcnow

router = APIRouter(tags=["ops"])
_lag_cache: dict = {"at": 0.0, "data": None}


async def _kafka_clients(app):
    if app.state.kafka_admin is None:
        a = kafka.admin()
        await asyncio.wait_for(a.start(), 5)
        app.state.kafka_admin = a
    if app.state.kafka_end is None:
        c = kafka.consumer(group_id=None)
        await asyncio.wait_for(c.start(), 5)
        app.state.kafka_end = c
    return app.state.kafka_admin, app.state.kafka_end


async def consumer_lags(app) -> dict:
    if time.monotonic() - _lag_cache["at"] < 5 and _lag_cache["data"] is not None:
        return _lag_cache["data"]
    try:
        a, c = await _kafka_clients(app)
        data = {
            "matcher": await kafka.consumer_lag(a, c, "matcher", "ct.certs"),
            "verify": await kafka.consumer_lag(a, c, "verify", "hits.candidates"),
            "store": await kafka.consumer_lag(a, c, "store", "hits"),
            "notify": await kafka.consumer_lag(a, c, "notify", "hits"),
            "live": await kafka.consumer_lag(a, c, "live", "hits"),
        }
    except Exception as e:
        data = {"error": f"{type(e).__name__}: {e}"}
    _lag_cache.update(at=time.monotonic(), data=data)
    return data


@router.get("/stats", summary="Throughput, totals, leaderboard, consumer lag")
async def stats(request: Request):
    r = request.app.state.redis
    db = request.app.state.db
    now = utcnow()
    minutes = [now - dt.timedelta(minutes=i) for i in range(60, -1, -1)]
    keys = [minute_key(m) for m in minutes]
    certs = await r.mget([f"stats:certs:{k}" for k in keys])
    hits = await r.mget([f"stats:hits:{k}" for k in keys])
    series = [{"minute": m.strftime("%Y-%m-%dT%H:%MZ"), "certs": int(c or 0), "hits": int(h or 0)}
              for m, c, h in zip(minutes, certs, hits)]
    last_full = series[-2] if len(series) > 1 else series[-1]
    top = await r.zrevrange(f"stats:hot_programs:{now.strftime('%Y%m%d')}", 0, 9, withscores=True)
    week_ago = now - dt.timedelta(days=7)
    per_platform = await (await db.hits.aggregate([
        {"$match": {"detected_at": {"$gte": week_ago}}},
        {"$group": {"_id": {"platform": "$platform",
                            "day": {"$dateToString": {"format": "%Y-%m-%d", "date": "$detected_at"}}},
                    "hits": {"$sum": 1}}},
        {"$sort": {"_id.day": 1, "_id.platform": 1}},
    ])).to_list(None)
    sync = await r.get("scope_sync:last")
    data = {
        "certs_per_minute": last_full["certs"],
        "hits_per_minute": last_full["hits"],
        "certs_last_60_min": sum(s["certs"] for s in series[:-1]),
        "totals": {
            "certs_ingested": int(await r.get("stats:certs:total") or 0),
            "hits": await db.hits.estimated_document_count(),
            "programs": await db.programs.estimated_document_count(),
            "watchlists": await db.watchlists.estimated_document_count(),
            "scope_changes": await db.scope_changes.estimated_document_count(),
        },
        "top_programs_today": [{"program_id": p, "new_hosts": int(s)} for p, s in top],
        "hits_per_platform_per_day": [{"platform": x["_id"]["platform"], "day": x["_id"]["day"], "hits": x["hits"]}
                                      for x in per_platform],
        "consumer_lag": await consumer_lags(request.app),
        "verification": await verification_summary(r, db),
        "last_scope_sync": orjson.loads(sync) if sync else None,
        "series": series,
    }
    return render(request, data, root="stats")
