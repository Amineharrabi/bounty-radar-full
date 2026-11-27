from __future__ import annotations

from pymongo import ASCENDING, DESCENDING, AsyncMongoClient, IndexModel

from bounty_radar.config import settings


def client(timeout_ms: int = 5000) -> AsyncMongoClient:
    return AsyncMongoClient(settings.mongo_url, serverSelectionTimeoutMS=timeout_ms, tz_aware=True)


def database(c: AsyncMongoClient):
    return c[settings.mongo_db]


async def ensure_indexes(db) -> None:
    await db.programs.create_indexes([
        IndexModel([("platform", ASCENDING)]),
        IndexModel([("name", "text")]),
    ])
    await db.hits.create_indexes([
        IndexModel([("dedupe_key", ASCENDING)], unique=True),
        IndexModel([("program_id", ASCENDING), ("detected_at", DESCENDING)]),
        IndexModel([("score", DESCENDING), ("detected_at", DESCENDING)]),
        IndexModel([("detected_at", DESCENDING), ("_id", DESCENDING)]),
        IndexModel([("detected_at", ASCENDING)], expireAfterSeconds=30 * 86400, name="ttl_detected_at"),
    ])
    await db.hits.create_indexes([IndexModel([("novelty", ASCENDING), ("detected_at", DESCENDING)])])
    await db.renewals.create_indexes([
        IndexModel([("detected_at", ASCENDING)], expireAfterSeconds=7 * 86400, name="ttl_detected_at"),
        IndexModel([("program_id", ASCENDING), ("detected_at", DESCENDING)]),
    ])
    await db.scope_changes.create_indexes([
        IndexModel([("at", DESCENDING)]),
        IndexModel([("program_id", ASCENDING)]),
    ])
    await db.hunters.create_indexes([
        IndexModel([("handle", ASCENDING)], unique=True),
        IndexModel([("api_key_hash", ASCENDING)], unique=True),
    ])
    await db.watchlists.create_indexes([
        IndexModel([("owner_id", ASCENDING)]),
        IndexModel([("owner_id", ASCENDING), ("name", ASCENDING)], unique=True),
        IndexModel([("feed_token", ASCENDING)], unique=True),
    ])
    await db.deliveries.create_indexes([
        IndexModel([("watchlist_id", ASCENDING), ("at", DESCENDING)]),
        IndexModel([("at", ASCENDING)], expireAfterSeconds=7 * 86400, name="ttl_at"),
    ])
