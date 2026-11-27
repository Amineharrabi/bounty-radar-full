"""Admin API (`/api/v1/admin/*`): one operator token, read-mostly views over the whole system.

Auth: `X-Admin-Token: <ADMIN_TOKEN>` (constant-time compare). Only `GET /admin/stream` also takes
`?token=` because browsers' EventSource cannot send headers. Webhook URLs are secrets: they are only
ever returned masked; webhook secrets, API key hashes and feed tokens are never returned.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import hmac
import math
import re
import time
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

import orjson
from aiokafka import TopicPartition
from fastapi import APIRouter, Depends, Query, Request, Security
from fastapi.responses import Response
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, ConfigDict
from sse_starlette.sse import EventSourceResponse

from bounty_radar import __version__
from bounty_radar.api.verification import verification_summary
from bounty_radar.api.deps import ApiError, clean, decode_cursor, encode_cursor, parse_body, render
from bounty_radar.api.routers import watchlists as hunter_watchlists
from bounty_radar.api.routers.stats import _kafka_clients
from bounty_radar.config import TOPICS, settings
from bounty_radar.db import kafka
from bounty_radar.util import minute_key, utcnow

admin_header = APIKeyHeader(name="X-Admin-Token", auto_error=False, scheme_name="AdminToken",
                            description="Operator token (ADMIN_TOKEN in .env)")

LAG_GROUPS = (("matcher", "ct.certs"), ("verify", "hits.candidates"), ("store", "hits"), ("notify", "hits"), ("live", "hits"))
INFRA_GROUPS = LAG_GROUPS + (("notify", "scope.changes"),)
KEY_PREFIXES = ("seen", "scope", "stats", "ratelimit", "throttle", "history", "verify")
SCAN_CAP = 200_000
CACHE_TTL = 3.0
OK_STATUS = {"status_code": {"$gte": 200, "$lt": 300}}          # find() filter
OK_EXPR = {"$and": [{"$gte": ["$status_code", 200]}, {"$lt": ["$status_code", 300]}]}  # aggregation


# ---------- auth ----------

def _check_token(given: str | None) -> None:
    expected = settings.admin_token
    if not expected:
        raise ApiError(503, "admin_disabled", "Admin API is disabled: set ADMIN_TOKEN in .env")
    if not given or not hmac.compare_digest(given.encode(), expected.encode()):
        raise ApiError(401, "admin_unauthorized", "X-Admin-Token header missing or invalid",
                       headers={"WWW-Authenticate": "AdminToken"})


async def require_admin(token: str | None = Security(admin_header)) -> None:
    _check_token(token)


_protected = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(require_admin)])
_stream = APIRouter(prefix="/admin", tags=["admin"])
router = APIRouter()


# ---------- helpers ----------

def _iso(t: dt.datetime | None) -> str | None:
    if t is None:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t.astimezone(dt.timezone.utc).isoformat()


def mask_url(url: str | None) -> str | None:
    """scheme://host/<first path segment>/…<last 4 chars>. Never the full URL (it embeds the token).

    The first path segment is only shown when at least one more segment follows it: for
    single-segment capability URLs (https://webhook.site/<uuid>, https://ntfy.sh/<topic>) the
    first segment *is* the secret. Query string and fragment are always dropped.
    """
    if not url:
        return None
    try:
        p = urlsplit(url)
        host = p.hostname or ""
        if p.port:
            host = f"{host}:{p.port}"
    except ValueError:
        return "…" + url[-4:]
    segs = [s for s in p.path.split("/") if s]
    first = f"/{segs[0]}" if len(segs) >= 2 else ""
    base = f"{p.scheme}://{p.netloc}{p.path}".rstrip("/")
    return f"{p.scheme}://{host}{first}/…{base[-4:]}"


def _scrub(text: str | None, url: str | None) -> str | None:
    if text and url and url in text:
        return text.replace(url, mask_url(url) or "…")
    return text


def _ci(q: str) -> dict:
    return {"$regex": re.escape(q), "$options": "i"}


def _lock(name: str) -> asyncio.Lock:
    """One lock per (name, event loop): TestClient sessions each run their own loop."""
    key = (name, id(asyncio.get_running_loop()))
    lock = _locks.get(key)
    if lock is None:
        lock = _locks[key] = asyncio.Lock()
    return lock


_locks: dict[tuple[str, int], asyncio.Lock] = {}
_cache: dict[str, tuple[float, Any]] = {}


async def _cached(key: str, fn: Callable[[], Awaitable[Any]], ttl: float = CACHE_TTL) -> Any:
    hit = _cache.get(key)
    if hit and time.monotonic() - hit[0] < ttl:
        return hit[1]
    async with _lock("cache:" + key):
        hit = _cache.get(key)
        if hit and time.monotonic() - hit[0] < ttl:
            return hit[1]
        data = await fn()
        _cache[key] = (time.monotonic(), data)
        return data


def _err(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:200] if str(e) else type(e).__name__


async def _kafka(app):
    async with _lock("kafka"):
        try:
            return await asyncio.wait_for(_kafka_clients(app), 3)
        except BaseException:
            await _reset_kafka(app)
            raise


async def _reset_kafka(app) -> None:
    for name in ("kafka_admin", "kafka_end"):
        obj = getattr(app.state, name, None)
        setattr(app.state, name, None)
        if obj is not None:
            try:
                await asyncio.wait_for(obj.close() if name == "kafka_admin" else obj.stop(), 2)
            except BaseException:
                pass


async def _lag_rows(app, groups) -> list[tuple[str, str, list[dict]]]:
    a, c = await _kafka(app)
    out = []
    for group, topic in groups:
        parts = await asyncio.wait_for(kafka.consumer_lag(a, c, group, topic), 3)
        rows = [{"partition": int(p), "committed": v["committed"], "end": v["end"], "lag": v["lag"]}
                for p, v in sorted(parts.items(), key=lambda kv: int(kv[0]))]
        out.append((group, topic, rows))
    return out


async def consumer_lag(app) -> dict:
    try:
        rows = await _lag_rows(app, LAG_GROUPS)
    except Exception as e:
        await _reset_kafka(app)
        return {"error": _err(e)}
    return {g: {"total": sum(r["lag"] for r in parts), "partitions": parts} for g, _, parts in rows}


# ---------- overview ----------

async def _timed(fn: Callable[[], Awaitable[str]], timeout: float = 2.0) -> dict:
    t0 = time.perf_counter()
    try:
        detail = await asyncio.wait_for(fn(), timeout)
        status = "ok"
    except Exception as e:
        detail, status = _err(e), "down"
    return {"status": status, "latency_ms": round((time.perf_counter() - t0) * 1000, 1), "detail": detail}


async def _health(app) -> dict:
    async def kafka_check():
        a, _ = await _kafka(app)
        return f"{len(await a.list_topics())} topics"

    async def redis_check():
        await app.state.redis.ping()
        return "PONG"

    async def mongo_check():
        await app.state.db.command("ping")
        return "ping ok"

    async def certstream_check():
        p = urlsplit(settings.certstream_url)
        host = p.hostname or "localhost"
        port = p.port or (443 if p.scheme in ("wss", "https") else 80)
        _, writer = await asyncio.open_connection(host, port)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return f"tcp {host}:{port} reachable"

    kafka_h, redis_h, mongo_h, cs_h = await asyncio.gather(
        _timed(kafka_check, 3.0), _timed(redis_check), _timed(mongo_check), _timed(certstream_check))
    if kafka_h["status"] != "ok":
        await _reset_kafka(app)
    return {"kafka": kafka_h, "redis": redis_h, "mongo": mongo_h, "certstream": cs_h}


async def _minute_counters(r, now: dt.datetime) -> tuple[list[dt.datetime], list[int], list[int]]:
    minutes = [now - dt.timedelta(minutes=i) for i in range(60, -1, -1)]
    keys = [minute_key(m) for m in minutes]
    certs, hits = await asyncio.gather(r.mget([f"stats:certs:{k}" for k in keys]),
                                       r.mget([f"stats:hits:{k}" for k in keys]))
    return minutes, [int(c or 0) for c in certs], [int(h or 0) for h in hits]


async def _throughput(r) -> dict:
    (minutes, certs, hits), total = await asyncio.gather(_minute_counters(r, utcnow()), r.get("stats:certs:total"))
    series = [{"minute": m.strftime("%Y-%m-%dT%H:%MZ"), "certs": c, "hits": h} for m, c, h in zip(minutes, certs, hits)]
    return {"certs_per_minute": certs[-2], "hits_per_minute": hits[-2], "certs_total": int(total or 0),
            "series": series}


async def _totals(db, now: dt.datetime) -> dict:
    day, week = now - dt.timedelta(hours=24), now - dt.timedelta(days=7)

    async def rules():
        rows = await (await db.programs.aggregate([{"$group": {
            "_id": None,
            "rules_in": {"$sum": {"$size": {"$ifNull": ["$rules_in", []]}}},
            "rules_out": {"$sum": {"$size": {"$ifNull": ["$rules_out", []]}}},
        }}])).to_list(1)
        return rows[0] if rows else {"rules_in": 0, "rules_out": 0}

    (programs, programs_active, rule_counts, hits, hits_24h, hunters, watchlists, watchlists_active,
     deliveries_24h, deliveries_failed_24h, scope_changes_7d) = await asyncio.gather(
        db.programs.count_documents({}),
        db.programs.count_documents({"active": True}),
        rules(),
        db.hits.estimated_document_count(),
        db.hits.count_documents({"detected_at": {"$gte": day}}),
        db.hunters.count_documents({}),
        db.watchlists.count_documents({}),
        db.watchlists.count_documents({"active": True}),
        db.deliveries.count_documents({"at": {"$gte": day}}),
        db.deliveries.count_documents({"at": {"$gte": day}, "$nor": [OK_STATUS]}),
        db.scope_changes.count_documents({"at": {"$gte": week}}),
    )
    return {"programs": programs, "programs_active": programs_active, "rules_in": rule_counts["rules_in"],
            "rules_out": rule_counts["rules_out"], "hits": hits, "hits_24h": hits_24h, "hunters": hunters,
            "watchlists": watchlists, "watchlists_active": watchlists_active, "deliveries_24h": deliveries_24h,
            "deliveries_failed_24h": deliveries_failed_24h, "scope_changes_7d": scope_changes_7d}


async def _top_programs(db, r, now: dt.datetime) -> list[dict]:
    rows = await r.zrevrange(f"stats:hot_programs:{now.strftime('%Y%m%d')}", 0, 9, withscores=True)
    names = {}
    if rows:
        async for p in db.programs.find({"_id": {"$in": [pid for pid, _ in rows]}}, {"name": 1, "platform": 1}):
            names[p["_id"]] = p
    return [{"program_id": pid, "name": names.get(pid, {}).get("name"),
             "platform": names.get(pid, {}).get("platform"), "new_hosts": int(score)} for pid, score in rows]


async def _hits_by_platform(db, now: dt.datetime) -> list[dict]:
    rows = await (await db.hits.aggregate([
        {"$match": {"detected_at": {"$gte": now - dt.timedelta(days=7)}}},
        {"$group": {"_id": {"platform": "$platform",
                            "day": {"$dateToString": {"format": "%Y-%m-%d", "date": "$detected_at"}}},
                    "hits": {"$sum": 1}}},
        {"$sort": {"_id.day": 1, "_id.platform": 1}},
    ])).to_list(None)
    return [{"day": x["_id"]["day"], "platform": x["_id"]["platform"], "hits": x["hits"]} for x in rows]


async def _score_histogram(db, now: dt.datetime) -> list[dict]:
    rows = await (await db.hits.aggregate([
        {"$match": {"detected_at": {"$gte": now - dt.timedelta(days=7)}}},
        {"$bucket": {"groupBy": "$score", "boundaries": [*range(0, 100, 10), 101], "default": "other",
                     "output": {"count": {"$sum": 1}}}},
    ])).to_list(None)
    counts = {x["_id"]: x["count"] for x in rows}
    return [{"bucket": f"{lo}-{lo + 9}" if lo < 90 else "90-100", "count": counts.get(lo, 0)}
            for lo in range(0, 100, 10)]


async def _latency(db) -> dict:
    docs = await db.hits.find({}, {"latency_ms": 1}).sort("detected_at", -1).limit(500).to_list(500)
    vals = sorted(d["latency_ms"] for d in docs if isinstance(d.get("latency_ms"), (int, float)))
    if not vals:
        return {"p50_ms": None, "p95_ms": None, "max_ms": None, "sample": 0}

    def pct(p: float):
        return vals[max(0, math.ceil(p * len(vals)) - 1)]

    return {"p50_ms": pct(0.50), "p95_ms": pct(0.95), "max_ms": vals[-1], "sample": len(vals)}


async def _overview(app) -> dict:
    db, r = app.state.db, app.state.redis
    now = utcnow()

    async def safe(coro, fallback):
        try:
            return await coro
        except Exception as e:
            return fallback if fallback is not None else {"error": _err(e)}

    async def last_sync():
        try:
            raw = await r.get("scope_sync:last")
            return orjson.loads(raw) if raw else None
        except Exception:
            return None

    health, throughput, totals, lag, sync, top, by_platform, hist, latency, verification = await asyncio.gather(
        _health(app),
        safe(_throughput(r), None),
        safe(_totals(db, now), None),
        consumer_lag(app),
        last_sync(),
        safe(_top_programs(db, r, now), []),
        safe(_hits_by_platform(db, now), []),
        safe(_score_histogram(db, now), []),
        safe(_latency(db), None),
        safe(verification_summary(r, db), None),
    )
    return {"generated_at": _iso(now), "health": health, "throughput": throughput, "totals": totals,
            "consumer_lag": lag, "last_scope_sync": sync,
            "top_programs_today": top, "hits_by_platform_7d": by_platform, "score_histogram": hist,
            "latency": latency, "verification": verification}


@_protected.get("/session", summary="Validate the admin token (login screen)")
async def admin_session(request: Request):
    return render(request, {"ok": True, "version": __version__, "server_time": _iso(utcnow())}, root="session")


@_protected.get("/overview", summary="Everything at a glance: health, throughput, totals, lag, leaderboards")
async def admin_overview(request: Request):
    data = await _cached("overview", lambda: _overview(request.app))
    return render(request, data, root="overview")


# ---------- hits ----------

@_protected.get("/hits", summary="Search all hits (newest first, cursor pagination)")
async def admin_hits(request: Request, q: str | None = None, platform: str | None = None,
                     program_id: str | None = None, min_score: int | None = Query(None, ge=0, le=100),
                     type: str | None = Query(None, pattern="^(host|wildcard_namespace)$"),
                     novelty: str | None = Query(None, pattern="^(new|unverified|unchecked)$"),
                     limit: int = Query(50, ge=1, le=200), cursor: str | None = None):
    filters: dict = {}
    if novelty:
        # "unchecked" = hits stored before the verifier existed (no novelty field)
        filters["novelty"] = {"$exists": False} if novelty == "unchecked" else novelty
    if q:
        filters["host"] = _ci(q)
    if platform:
        filters["platform"] = platform
    if program_id:
        filters["program_id"] = program_id
    if min_score:
        filters["score"] = {"$gte": min_score}
    if type:
        filters["type"] = type
    query = filters
    if cursor:
        t, oid = decode_cursor(cursor)
        page = {"$or": [{"detected_at": {"$lt": t}}, {"detected_at": t, "_id": {"$lt": oid}}]}
        query = {"$and": [filters, page]} if filters else page
    docs = await request.app.state.db.hits.find(query).sort([("detected_at", -1), ("_id", -1)]) \
        .limit(limit + 1).to_list(limit + 1)
    more = len(docs) > limit
    docs = docs[:limit]
    next_cursor = encode_cursor(docs[-1]["detected_at"], docs[-1]["_id"]) if more and docs else None
    return render(request, {"items": [clean(d) for d in docs], "next_cursor": next_cursor}, root="hits")


@_protected.get("/hits/{hit_id}", summary="One hit + its program")
async def admin_hit(hit_id: str, request: Request):
    db = request.app.state.db
    doc = await db.hits.find_one({"_id": hit_id})
    if doc is None:
        raise ApiError(404, "not_found", f"Hit {hit_id} not found")
    prog = await db.programs.find_one({"_id": doc.get("program_id")}, {"name": 1, "url": 1, "platform": 1})
    out = clean(doc)
    out["program"] = ({"id": prog["_id"], "name": prog.get("name"), "url": prog.get("url"),
                       "platform": prog.get("platform")} if prog else None)
    return render(request, out, root="hit")


# ---------- programs ----------

MAX_PAGE = 100_000  # keeps (page - 1) * size far below Mongo's 8-byte int limit

PROGRAM_SORTS = {
    "hits": {"hits_total": -1, "_id": 1},
    "name": {"name": 1, "_id": 1},
    "synced": {"synced_at": -1, "_id": 1},
    "last_hit": {"last_hit_at": -1, "_id": 1},
}


def _scope_change_out(d: dict) -> dict:
    return {"id": str(d["_id"]), "program_id": d.get("program_id"), "program_name": d.get("program_name"),
            "platform": d.get("platform"), "change": d.get("change"), "rule": d.get("rule"), "at": d.get("at")}


@_protected.get("/programs", summary="Programs with rule counts and hit stats")
async def admin_programs(request: Request, q: str | None = None, platform: str | None = None,
                         active: bool | None = None, bounty: bool | None = None,
                         sort: str = Query("hits", pattern="^(hits|name|synced|last_hit)$"),
                         page: int = Query(1, ge=1, le=MAX_PAGE), size: int = Query(25, ge=1, le=100)):
    query: dict = {}
    if q:
        query["$or"] = [{"name": _ci(q)}, {"_id": _ci(q)}]
    if platform:
        query["platform"] = platform
    if active is not None:
        query["active"] = active
    if bounty is not None:
        query["offers_bounty"] = bounty
    db = request.app.state.db
    pipeline = [
        {"$match": query},
        {"$project": {
            "name": 1, "platform": 1, "url": 1, "offers_bounty": 1, "max_bounty": 1, "active": 1, "synced_at": 1,
            "rules_in_count": {"$size": {"$ifNull": ["$rules_in", []]}},
            "rules_out_count": {"$size": {"$ifNull": ["$rules_out", []]}},
            "hits_total": {"$ifNull": ["$stats.hits_total", 0]},
            "last_hit_at": {"$ifNull": ["$stats.last_hit_at", None]},
        }},
        {"$sort": PROGRAM_SORTS[sort]},
        {"$skip": (page - 1) * size},
        {"$limit": size},
    ]
    opts = {"collation": {"locale": "en", "strength": 2}} if sort == "name" else {}
    total, docs = await asyncio.gather(
        db.programs.count_documents(query),
        _agg(db.programs, pipeline, **opts),
    )
    items = [{"id": d["_id"], "name": d.get("name"), "platform": d.get("platform"), "url": d.get("url"),
              "offers_bounty": d.get("offers_bounty"), "max_bounty": d.get("max_bounty"), "active": d.get("active"),
              "rules_in_count": d["rules_in_count"], "rules_out_count": d["rules_out_count"],
              "hits_total": d["hits_total"], "last_hit_at": d.get("last_hit_at"), "synced_at": d.get("synced_at")}
             for d in docs]
    return render(request, {"items": items, "total": total, "page": page, "size": size}, root="programs")


async def _agg(coll, pipeline: list, **kw) -> list[dict]:
    return await (await coll.aggregate(pipeline, **kw)).to_list(None)


@_protected.get("/programs/{pid}", summary="Program details, recent hits and scope history")
async def admin_program(pid: str, request: Request):
    db = request.app.state.db
    doc, hits, changes = await asyncio.gather(
        db.programs.find_one({"_id": pid}),
        db.hits.find({"program_id": pid}).sort([("detected_at", -1), ("_id", -1)]).limit(20).to_list(20),
        db.scope_changes.find({"program_id": pid}).sort("at", -1).limit(20).to_list(20),
    )
    if doc is None:
        raise ApiError(404, "not_found", f"Program {pid} not found")
    return render(request, {"program": clean(doc), "recent_hits": [clean(h) for h in hits],
                            "scope_changes": [_scope_change_out(c) for c in changes]}, root="program_detail")


# ---------- hunters ----------

@_protected.get("/hunters", summary="Registered hunters (never the API key hash)")
async def admin_hunters(request: Request, q: str | None = None, page: int = Query(1, ge=1, le=MAX_PAGE),
                        size: int = Query(25, ge=1, le=100)):
    db = request.app.state.db
    query: dict = {"$or": [{"handle": _ci(q)}, {"email": _ci(q)}]} if q else {}
    total, docs = await asyncio.gather(
        db.hunters.count_documents(query),
        db.hunters.find(query, {"api_key_hash": 0}).sort([("created_at", -1), ("_id", 1)])
        .skip((page - 1) * size).limit(size).to_list(size),
    )
    counts = {}
    if docs:
        rows = await _agg(db.watchlists, [{"$match": {"owner_id": {"$in": [d["_id"] for d in docs]}}},
                                          {"$group": {"_id": "$owner_id", "n": {"$sum": 1}}}])
        counts = {x["_id"]: x["n"] for x in rows}
    items = [{"id": d["_id"], "handle": d.get("handle"), "email": d.get("email"),
              "api_key_prefix": d.get("api_key_prefix"), "created_at": d.get("created_at"),
              "updated_at": d.get("updated_at"), "watchlists_count": counts.get(d["_id"], 0)} for d in docs]
    return render(request, {"items": items, "total": total, "page": page, "size": size}, root="hunters")


@_protected.delete("/hunters/{hunter_id}", status_code=204, summary="Delete a hunter and their watchlists")
async def admin_delete_hunter(hunter_id: str, request: Request):
    db = request.app.state.db
    if await db.hunters.find_one({"_id": hunter_id}, {"_id": 1}) is None:
        raise ApiError(404, "not_found", f"Hunter {hunter_id} not found")
    await db.watchlists.delete_many({"owner_id": hunter_id})
    await db.hunters.delete_one({"_id": hunter_id})
    await request.app.state.redis.publish("watchlists.updated", hunter_id)
    return Response(status_code=204)


# ---------- watchlists ----------

async def _wl_items(db, docs: list[dict]) -> list[dict]:
    if not docs:
        return []
    ids = [d["_id"] for d in docs]
    since = utcnow() - dt.timedelta(hours=24)
    owners, stats = await asyncio.gather(
        db.hunters.find({"_id": {"$in": list({d.get("owner_id") for d in docs})}}, {"handle": 1}).to_list(None),
        _agg(db.deliveries, [
            {"$match": {"watchlist_id": {"$in": ids}}},
            {"$group": {
                "_id": "$watchlist_id",
                "deliveries_24h": {"$sum": {"$cond": [{"$gte": ["$at", since]}, 1, 0]}},
                "failures_24h": {"$sum": {"$cond": [{"$and": [{"$gte": ["$at", since]}, {"$not": [OK_EXPR]}]}, 1, 0]}},
                "last_delivery_at": {"$max": "$at"},
            }},
        ]),
    )
    handles = {h["_id"]: h.get("handle") for h in owners}
    st = {s["_id"]: s for s in stats}
    out = []
    for d in docs:
        wh = d.get("webhook")
        s = st.get(d["_id"], {})
        out.append({
            "id": d["_id"], "owner_id": d.get("owner_id"), "owner_handle": handles.get(d.get("owner_id")),
            "name": d.get("name"), "program_ids": d.get("program_ids") or [], "platforms": d.get("platforms") or [],
            "keywords": d.get("keywords") or [], "min_score": d.get("min_score", 0),
            "include_scope_changes": bool(d.get("include_scope_changes")),
            "webhook": {"url_masked": mask_url(wh.get("url")), "format": wh.get("format")} if wh else None,
            "active": d.get("active", True), "created_at": d.get("created_at"), "updated_at": d.get("updated_at"),
            "deliveries_24h": s.get("deliveries_24h", 0), "failures_24h": s.get("failures_24h", 0),
            "last_delivery_at": s.get("last_delivery_at"),
        })
    return out


@_protected.get("/watchlists", summary="All watchlists (webhook URLs masked) with delivery stats")
async def admin_watchlists(request: Request, owner_id: str | None = None, active: bool | None = None):
    db = request.app.state.db
    query: dict = {}
    if owner_id:
        query["owner_id"] = owner_id
    if active is not None:
        query["active"] = active
    docs = await db.watchlists.find(query).sort([("created_at", -1), ("_id", 1)]).limit(1000).to_list(1000)
    return render(request, {"items": await _wl_items(db, docs)}, root="watchlists")


class AdminWatchlistPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    active: bool


@_protected.patch("/watchlists/{wid}", summary="Pause / resume a watchlist",
                  openapi_extra={"requestBody": {"required": True, "content": {"application/json": {
                      "schema": AdminWatchlistPatch.model_json_schema()}}}})
async def admin_patch_watchlist(wid: str, request: Request):
    db = request.app.state.db
    wl = await db.watchlists.find_one({"_id": wid})
    if wl is None:
        raise ApiError(404, "not_found", f"Watchlist {wid} not found")
    body = await parse_body(request, AdminWatchlistPatch, xml_root="patch")
    if wl.get("active", True) != body.active:  # like the hunter PATCH: bump only on a real change
        await db.watchlists.update_one({"_id": wid}, {"$set": {"active": body.active, "updated_at": utcnow()},
                                                      "$inc": {"version": 1}})
        await request.app.state.redis.publish("watchlists.updated", wid)
        wl = await db.watchlists.find_one({"_id": wid})
        if wl is None:
            raise ApiError(404, "not_found", f"Watchlist {wid} not found")
    return render(request, (await _wl_items(db, [wl]))[0], root="watchlist")


@_protected.post("/watchlists/{wid}/test", status_code=202, summary="Send a test delivery to the webhook")
async def admin_test_watchlist(wid: str, request: Request):
    wl = await request.app.state.db.watchlists.find_one({"_id": wid}, {"owner_id": 1})
    if wl is None:
        raise ApiError(404, "not_found", f"Watchlist {wid} not found")
    # same code path as the hunter-facing POST /watchlists/{id}/test, acting as the owner
    return await hunter_watchlists.test_webhook(wid, request, hunter={"_id": wl["owner_id"]})


# ---------- deliveries / scope changes ----------

@_protected.get("/deliveries", summary="Webhook delivery log + 24 h summary")
async def admin_deliveries(request: Request, watchlist_id: str | None = None,
                           status: str | None = Query(None, pattern="^(ok|failed)$"),
                           limit: int = Query(100, ge=1, le=500)):
    db = request.app.state.db
    base: dict = {"watchlist_id": watchlist_id} if watchlist_id else {}
    query = dict(base)
    if status == "ok":
        query.update(OK_STATUS)
    elif status == "failed":
        query["$nor"] = [OK_STATUS]
    since = utcnow() - dt.timedelta(hours=24)
    docs, by_status = await asyncio.gather(
        db.deliveries.find(query).sort("at", -1).limit(limit).to_list(limit),
        _agg(db.deliveries, [{"$match": {**base, "at": {"$gte": since}}},
                             {"$group": {"_id": "$status_code", "count": {"$sum": 1}}},
                             {"$sort": {"count": -1, "_id": 1}}]),
    )
    wls = {w["_id"]: w for w in await db.watchlists.find(
        {"_id": {"$in": list({d.get("watchlist_id") for d in docs})}}, {"name": 1, "webhook.url": 1}).to_list(None)}
    items = []
    for d in docs:
        wl = wls.get(d.get("watchlist_id"), {})
        items.append({"id": str(d["_id"]), "watchlist_id": d.get("watchlist_id"), "watchlist_name": wl.get("name"),
                      "hit_id": d.get("hit_id"), "event": d.get("event"), "attempt": d.get("attempt"),
                      "status_code": d.get("status_code"),
                      "error": _scrub(d.get("error"), (wl.get("webhook") or {}).get("url")), "at": d.get("at")})
    total = sum(x["count"] for x in by_status)
    ok = sum(x["count"] for x in by_status if isinstance(x["_id"], int) and 200 <= x["_id"] < 300)
    summary = {"total_24h": total, "ok_24h": ok, "failed_24h": total - ok,
               "by_status": [{"status_code": x["_id"], "count": x["count"]} for x in by_status]}
    return render(request, {"items": items, "summary": summary}, root="deliveries")


@_protected.get("/scope-changes", summary="Scope additions/removals across all programs")
async def admin_scope_changes(request: Request, platform: str | None = None,
                              change: str | None = Query(None, pattern="^(added|removed)$"),
                              program_id: str | None = None, limit: int = Query(100, ge=1, le=500)):
    query: dict = {}
    if platform:
        query["platform"] = platform
    if change:
        query["change"] = change
    if program_id:
        query["program_id"] = program_id
    docs = await request.app.state.db.scope_changes.find(query).sort("at", -1).limit(limit).to_list(limit)
    return render(request, {"items": [_scope_change_out(d) for d in docs]}, root="scope_changes")


# ---------- infra ----------

async def _infra_kafka(app) -> dict:
    try:
        a, c = await _kafka(app)
        names = sorted(t for t in await asyncio.wait_for(a.list_topics(), 3) if not t.startswith("__"))
        parts = await asyncio.wait_for(kafka.topic_partitions(a, names), 3)
        tps = [TopicPartition(t, p) for t in names for p in parts.get(t, [])]
        ends = await asyncio.wait_for(c.end_offsets(tps), 3) if tps else {}
        try:
            retention = await asyncio.wait_for(kafka.topic_retention_ms(a, names), 3)
        except Exception:
            retention = {t: TOPICS.get(t, {}).get("retention_ms") for t in names}
        topics = [{"name": t,
                   "partitions": [{"partition": p, "end_offset": ends.get(TopicPartition(t, p), 0)}
                                  for p in parts.get(t, [])],
                   "retention_ms": retention.get(t)} for t in names]
        groups = [{"group": g, "topic": t, "lag_total": sum(r["lag"] for r in rows)}
                  for g, t, rows in await _lag_rows(app, INFRA_GROUPS)]
        return {"topics": topics, "groups": groups}
    except Exception as e:
        await _reset_kafka(app)
        return {"error": _err(e)}


async def _infra_redis(r) -> dict:
    try:
        info, keys_total, scope_version = await asyncio.gather(r.info(), r.dbsize(), r.get("scope:current"))
        counts = dict.fromkeys((*KEY_PREFIXES, "other"), 0)
        cursor, scanned = 0, 0
        while True:
            cursor, keys = await r.scan(cursor, count=1000)
            for k in keys:
                p = k.split(":", 1)[0]
                counts[p if p in KEY_PREFIXES else "other"] += 1
            scanned += len(keys)
            if cursor == 0 or scanned >= SCAN_CAP:
                break
        return {"version": info.get("redis_version"), "used_memory_human": info.get("used_memory_human"),
                "used_memory_peak_human": info.get("used_memory_peak_human"),
                "maxmemory_human": info.get("maxmemory_human"), "connected_clients": info.get("connected_clients"),
                "keys_total": keys_total, "keyspace_by_prefix": counts, "keys_scanned": scanned,
                "sampled": cursor != 0, "scope_version": int(scope_version) if scope_version else None}
    except Exception as e:
        return {"error": _err(e)}


async def _infra_mongo(db) -> dict:
    async def coll(name: str) -> dict:
        c = db[name]
        stats, indexes = await asyncio.gather(
            _agg(c, [{"$collStats": {"storageStats": {}}}]), c.index_information())
        ss = (stats[0] if stats else {}).get("storageStats", {})
        return {"name": name, "count": ss.get("count", 0), "size_bytes": ss.get("size", 0),
                "storage_bytes": ss.get("storageSize", 0),
                "indexes": [{"name": n, "keys": {k: v for k, v in ix.get("key", [])},
                             "ttl_seconds": ix.get("expireAfterSeconds"), "unique": bool(ix.get("unique", False))}
                            for n, ix in indexes.items()]}

    try:
        info, names = await asyncio.gather(db.command("buildInfo"), db.list_collection_names())
        names = sorted(n for n in names if not n.startswith("system."))
        return {"version": info.get("version"), "collections": list(await asyncio.gather(*(coll(n) for n in names)))}
    except Exception as e:
        return {"error": _err(e)}


async def _infra(app) -> dict:
    k, r, m = await asyncio.gather(_infra_kafka(app), _infra_redis(app.state.redis), _infra_mongo(app.state.db))
    return {"kafka": k, "redis": r, "mongo": m}


@_protected.get("/infra", summary="Kafka topics/groups, Redis memory/keyspace, Mongo collections/indexes")
async def admin_infra(request: Request):
    return render(request, await _cached("infra", lambda: _infra(request.app)), root="infra")


@_protected.post("/scope-sync", status_code=202, summary="Ask the scope_sync worker to sync now")
async def admin_scope_sync(request: Request):
    now = _iso(utcnow())
    listeners = await request.app.state.redis.publish("scope_sync.request", orjson.dumps({"requested_at": now}))
    return render(request, {"requested_at": now, "listeners": listeners}, 202, root="scope_sync")


# ---------- live stream ----------

async def _live_stats(r) -> dict:
    _, certs, hits = await _minute_counters(r, utcnow())
    return {"certs_current_minute": certs[-1], "hits_current_minute": hits[-1],
            "certs_per_minute": certs[-2], "hits_per_minute": hits[-2]}


async def _admin_events(request: Request):
    r = request.app.state.redis
    ps = r.pubsub()
    await ps.subscribe("hits.live")
    try:
        yield {"event": "ready", "data": orjson.dumps({"subscribed": "hits.live",
                                                       "server_time": _iso(utcnow())}).decode()}
        next_stats = 0.0
        while True:
            if await request.is_disconnected():
                break
            now = time.monotonic()
            if now >= next_stats:
                next_stats = now + 5
                try:
                    yield {"event": "stats", "data": orjson.dumps(await _live_stats(r)).decode()}
                except Exception:
                    pass
            msg = await ps.get_message(ignore_subscribe_messages=True,
                                       timeout=max(0.05, min(1.0, next_stats - time.monotonic())))
            if not msg:
                continue
            data = msg["data"]
            try:
                hit_id = orjson.loads(data).get("id")
            except (orjson.JSONDecodeError, AttributeError):
                continue
            yield {"event": "hit", "id": hit_id, "data": data}
    finally:
        try:
            await ps.unsubscribe("hits.live")
        finally:
            await ps.aclose()


@_stream.get("/stream", summary="SSE: live hits + stats every 5 s (X-Admin-Token or ?token=)",
             dependencies=[Security(admin_header)])
async def admin_stream(request: Request, token: str | None = None):
    _check_token(request.headers.get("x-admin-token") or token)
    return EventSourceResponse(_admin_events(request), ping=15,
                               headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


router.include_router(_protected)
router.include_router(_stream)
