"""Hourly scope sync: GitHub raw (ETag) -> ijson/json -> MongoDB programs + Redis index + scope.changes.

    python -m bounty_radar.pipeline.scope_sync [--once]

The long-running mode also syncs right away when a message arrives on Redis pub/sub `scope_sync.request`
(sent by `POST /api/v1/admin/scope-sync`).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Awaitable, Callable

import httpx
import ijson
import orjson

from bounty_radar.config import settings
from bounty_radar.db import kafka, mongo, redis as rdb
from bounty_radar.scope.index import activate_version, write_index
from bounty_radar.scope.normalize import ScopeRule
from bounty_radar.scope.platforms import PLATFORMS, normalize_program
from bounty_radar.util import setup_logging, utcnow, windows_event_loop_policy

log = setup_logging("scope_sync")
FILES = {p: f"{p}_data.json" for p in PLATFORMS}


async def download(client: httpx.AsyncClient, name: str, cache: Path) -> tuple[Path, int]:
    """Conditional GET with If-None-Match. Returns (path, http status)."""
    path = cache / name
    etag_path = cache / (name + ".etag")
    headers = {"User-Agent": settings.user_agent}
    if path.exists() and etag_path.exists():
        headers["If-None-Match"] = etag_path.read_text().strip()
    async with client.stream("GET", f"{settings.scope_data_base}/{name}", headers=headers) as resp:
        if resp.status_code == 304:
            return path, 304
        resp.raise_for_status()
        tmp = path.with_suffix(".tmp")
        with open(tmp, "wb") as f:
            async for chunk in resp.aiter_bytes(1 << 16):
                f.write(chunk)
        tmp.replace(path)
        if etag := resp.headers.get("etag"):
            etag_path.write_text(etag)
        return path, resp.status_code


def iter_records(platform: str, path: Path):
    if platform == "hackerone":
        # 18.8 MB: streaming parse, one program at a time (JSON streaming model).
        with open(path, "rb") as f:
            yield from ijson.items(f, "item")
    else:
        # small files: object model
        with open(path, "rb") as f:
            yield from json.load(f)


def _rule_key(d: dict) -> tuple:
    return (d["kind"], d["pattern"])


async def sync_once(r, db, producer, offline: bool = False) -> dict:
    t0 = time.perf_counter()
    cache = Path(settings.data_dir) / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    http_status = {}
    if not offline:
        async with httpx.AsyncClient(timeout=60, follow_redirects=True) as client:
            for p, name in FILES.items():
                try:
                    _, http_status[p] = await download(client, name, cache)
                except httpx.HTTPError as e:
                    log.warning("download %s failed (%s); using cache if present", name, e)
                    http_status[p] = "error"

    stats: Counter = Counter()
    all_rules: list[ScopeRule] = []
    programs_meta: dict[str, dict] = {}
    initial = await db.programs.estimated_document_count() == 0
    changes: list[dict] = []
    now = utcnow()

    for platform, name in FILES.items():
        path = cache / name
        if not path.exists():
            log.warning("no data for %s", platform)
            continue
        for rec in iter_records(platform, path):
            doc, rules = normalize_program(platform, rec, stats)
            pid = doc["_id"]
            rules_in = [x.to_dict() for x in rules if not x.exclude]
            rules_out = [x.to_dict() for x in rules if x.exclude]
            prev = await db.programs.find_one({"_id": pid}, {"rules_in": 1})
            if prev is not None or not initial:
                old = {_rule_key(x): x for x in (prev or {}).get("rules_in", [])}
                new = {_rule_key(x): x for x in rules_in}
                for k in new.keys() - old.keys():
                    changes.append(_change(doc, "added", new[k], now))
                for k in old.keys() - new.keys():
                    changes.append(_change(doc, "removed", old[k], now))
            fields = {k: v for k, v in doc.items() if k != "_id"}
            fields.update(rules_in=rules_in, rules_out=rules_out, synced_at=now)
            await db.programs.update_one(
                {"_id": pid},
                {"$set": fields, "$setOnInsert": {"stats": {"hits_total": 0, "last_hit_at": None}}},
                upsert=True,
            )
            stats["programs"] += 1
            if not doc["active"]:
                stats["programs_inactive"] += 1
                continue  # kept in Mongo, not indexed
            all_rules.extend(rules)
            programs_meta[pid] = {"name": doc["name"], "platform": platform, "url": doc["url"],
                                  "offers_bounty": doc["offers_bounty"]}

    # versioned, atomic index switch
    version = int(await r.incr("scope:version_seq"))
    await write_index(r, version, all_rules, programs_meta)
    old = await activate_version(r, version)

    if changes:
        await db.scope_changes.insert_many([dict(c) for c in changes])
        for c in changes:
            await producer.send("scope.changes", _jsonable(c), key=c["program_id"])
        await producer.flush()

    summary = {
        "at": now.isoformat(), "version": version, "previous_version": old, "http": http_status,
        "programs": stats["programs"], "inactive": stats["programs_inactive"],
        "rules_in": stats["rules_in"], "rules_out": stats["rules_out"], "indexed_rules": len(all_rules),
        "changes": len(changes), "initial": initial, "seconds": round(time.perf_counter() - t0, 2),
        "skipped": {k: v for k, v in stats.items() if k.startswith("skipped")},
    }
    await r.set("scope_sync:last", orjson.dumps(summary))
    log.info("sync done: v%s programs=%s indexed_rules=%s changes=%s http=%s in %ss", version,
             summary["programs"], summary["indexed_rules"], summary["changes"], http_status, summary["seconds"])
    return summary


def _change(doc: dict, change: str, rule: dict, at) -> dict:
    return {"program_id": doc["_id"], "platform": doc["platform"], "program_name": doc["name"],
            "program_url": doc["url"], "change": change,
            "rule": {k: rule[k] for k in ("kind", "pattern", "raw", "rule_id")}, "at": at}


def _jsonable(c: dict) -> dict:
    out = {k: v for k, v in c.items() if k != "_id"}
    out["at"] = c["at"].timestamp()
    return out


REQUEST_CHANNEL = "scope_sync.request"  # published by POST /api/v1/admin/scope-sync
LOCK_KEY = "scope_sync:lock"
LOCK_TTL = 15 * 60
_RELEASE = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) end return 0"


class SyncAlreadyRunning(RuntimeError):
    pass


async def guarded(r, sync: Callable[[], Awaitable[dict]], lock: asyncio.Lock, lock_key: str = LOCK_KEY) -> dict:
    """Never two syncs at once: in-process lock + Redis SET NX lock (covers a parallel `--once`)."""
    if lock.locked():
        raise SyncAlreadyRunning("a sync is already running in this process")
    async with lock:
        token = uuid.uuid4().hex
        if not await r.set(lock_key, token, nx=True, ex=LOCK_TTL):
            raise SyncAlreadyRunning(f"another process holds {lock_key}")
        try:
            return await sync()
        finally:
            try:
                await r.eval(_RELEASE, 1, lock_key, token)
            except Exception:
                log.warning("could not release %s (expires in %ss)", lock_key, LOCK_TTL)


async def listen_requests(r, requested: asyncio.Event, channel: str = REQUEST_CHANNEL) -> None:
    """Set `requested` on every message on `channel`; reconnects if Redis goes away."""
    while True:
        ps = r.pubsub()
        try:
            await ps.subscribe(channel)
            async for msg in ps.listen():
                if msg.get("type") == "message":
                    log.info("sync requested via %s", channel)
                    requested.set()
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.warning("%s listener error (%s); retrying in 5s", channel, e)
            await asyncio.sleep(5)
        finally:
            try:
                await ps.aclose()
            except Exception:
                pass


async def serve(r, sync: Callable[[], Awaitable[dict]], interval: float, *, channel: str = REQUEST_CHANNEL,
                lock_key: str = LOCK_KEY) -> None:
    """Sync now, then every `interval` seconds, or as soon as a request arrives on `channel`.

    Requests that arrive while a sync runs are coalesced into one follow-up sync."""
    requested = asyncio.Event()
    lock = asyncio.Lock()
    listener = asyncio.create_task(listen_requests(r, requested, channel))
    try:
        while True:
            requested.clear()
            try:
                await guarded(r, sync, lock, lock_key)
            except SyncAlreadyRunning as e:
                log.warning("sync skipped: %s", e)
            except Exception:
                log.exception("sync failed")
            try:
                await asyncio.wait_for(requested.wait(), timeout=interval)
            except TimeoutError:
                pass
    finally:
        listener.cancel()
        try:
            await listener
        except (asyncio.CancelledError, Exception):
            pass


async def run(once: bool, offline: bool) -> None:
    r = rdb.client()
    mc = mongo.client()
    db = mongo.database(mc)
    await mongo.ensure_indexes(db)
    producer = kafka.producer()
    await producer.start()
    try:
        if once:
            await guarded(r, lambda: sync_once(r, db, producer, offline), asyncio.Lock())
        else:
            await serve(r, lambda: sync_once(r, db, producer, offline), settings.scope_sync_interval)
    finally:
        await producer.stop()
        await r.aclose()
        await mc.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--offline", action="store_true", help="use cached files only")
    a = ap.parse_args()
    windows_event_loop_policy()
    asyncio.run(run(a.once, a.offline))


if __name__ == "__main__":
    main()
