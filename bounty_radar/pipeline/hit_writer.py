"""Consumer group `store` on hits -> MongoDB (idempotent) + hot-programs leaderboard (README §3.4)."""
from __future__ import annotations

import asyncio

from pymongo.errors import BulkWriteError

from bounty_radar.db import kafka, mongo, redis as rdb
from bounty_radar.util import day_key, setup_logging, ts_to_dt, windows_event_loop_policy

log = setup_logging("hit_writer")


def to_doc(hit: dict) -> dict:
    doc = dict(hit)
    doc["_id"] = doc.pop("id")
    doc["seen_at"] = ts_to_dt(hit.get("seen_at"))
    doc["detected_at"] = ts_to_dt(hit.get("detected_at"))
    return doc


async def store(db, r, hits: list[dict]) -> int:
    docs = [to_doc(h) for h in hits]
    failed: set[int] = set()
    try:
        await db.hits.insert_many(docs, ordered=False)
    except BulkWriteError as e:
        for err in e.details.get("writeErrors", []):
            if err.get("code") != 11000:  # duplicate key = replay, ignore
                log.error("insert error: %s", err.get("errmsg"))
            failed.add(err["index"])
    inserted = [d for i, d in enumerate(docs) if i not in failed]
    if inserted:
        pipe = r.pipeline(transaction=False)
        for d in inserted:
            k = f"stats:hot_programs:{day_key(d['detected_at'])}"
            pipe.zincrby(k, 1, d["program_id"])
            pipe.expire(k, 8 * 86400)
        await pipe.execute()
        for d in inserted:
            await db.programs.update_one({"_id": d["program_id"]},
                                         {"$inc": {"stats.hits_total": 1},
                                          "$max": {"stats.last_hit_at": d["detected_at"]}})
    return len(inserted)


async def run() -> None:
    r = rdb.client()
    mc = mongo.client()
    db = mongo.database(mc)
    await mongo.ensure_indexes(db)
    consumer = kafka.consumer("hits", group_id="store", offset_reset="earliest")
    await consumer.start()
    try:
        while True:
            batch = await consumer.getmany(timeout_ms=1000, max_records=500)
            hits = [m.value for msgs in batch.values() for m in msgs]
            if hits:
                n = await store(db, r, hits)
                log.info("stored %d/%d hits (%d duplicates ignored)", n, len(hits), len(hits) - n)
                await consumer.commit()
    finally:
        await consumer.stop()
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
