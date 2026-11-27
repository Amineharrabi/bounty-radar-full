"""Consumer group `verify` on hits.candidates -> certificate history check -> `hits` (new hostnames only).

The matcher emits every first-seen in-scope host as a *candidate*. Most of them are certificate renewals of
hosts that have existed for months, so each candidate is checked against CT history (bounty_radar/history.py):

    new        -> produced to `hits` with novelty="new" (+10 score, "first certificate for this exact name")
    renewal    -> not a hit: stored in MongoDB `renewals` (TTL 7 days) and counted in stats:renewals:*
                  (mass-SAN certificates cost one lookup: history.py caches the other names of the older
                  certificates it finds, so only names that never appeared before get their own lookup)
    unknown    -> every history source is rate limited / down: parked in the Redis sorted set
                  `verify:retry` (score = next attempt) and retried; after VERIFY_MAX_WAIT_HOURS it is produced
                  to `hits` with novelty="unverified" so a real new host is never lost.

Offsets are committed only after each candidate is either produced, stored as a renewal, or parked in Redis
(at-least-once; hit_writer's unique dedupe_key absorbs replays). A candidate that fails unexpectedly is parked
for a retry instead of killing the process. Retries are claimed with a lease (the member's score is pushed
forward) and removed only once handled, so a crash or an error mid-retry never loses a candidate.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import time

import orjson
from aiokafka.errors import CommitFailedError
from pymongo.errors import DuplicateKeyError

from bounty_radar.config import settings
from bounty_radar.db import kafka, mongo, redis as rdb
from bounty_radar.history import HistoryChecker, Verdict
from bounty_radar.util import minute_key, setup_logging, ts_to_dt, windows_event_loop_policy

log = setup_logging("verifier")
RETRY_KEY = "verify:retry"
RETRY_BACKOFF = (120, 300, 600, 1200, 1800)  # seconds, then every 30 min until max wait
RETRY_LEASE = 300     # seconds a claimed retry stays invisible; it comes back if the claimer dies or fails
BATCH = 10            # candidates per poll: worst case is a few slow lookups, far below max_poll_interval


def cert_name(c: dict) -> str:
    return ("*." if c.get("type") == "wildcard_namespace" else "") + c["host"]


def promote(c: dict, v: Verdict) -> dict:
    """Candidate -> hit document with its novelty verdict."""
    hit = dict(c)
    hit.pop("verify_attempts", None)
    hit["novelty"] = "new" if v.novelty == "new" else "unverified"
    hit["history"] = {"source": v.source, "earlier_certs": v.earlier_certs,
                      "first_cert_not_before": v.first_cert_not_before, "detail": v.detail,
                      "checked_at": time.time()}
    if v.novelty == "new":
        hit["score"] = min(100, int(hit.get("score", 0)) + 10)
        hit["score_reasons"] = list(hit.get("score_reasons", [])) + ["first certificate for this exact name +10"]
    return hit


class Verifier:
    def __init__(self, r, db, producer, checker: HistoryChecker):
        self.r, self.db, self.producer, self.checker = r, db, producer, checker
        self.counts = {"new": 0, "renewal": 0, "unverified": 0, "parked": 0}

    async def _incr(self, name: str, n: int = 1):
        k = f"stats:{name}:{minute_key()}"
        await self.r.incrby(k, n)
        await self.r.expire(k, 7200)

    async def emit(self, c: dict, v: Verdict):
        hit = promote(c, v)
        await (await self.producer.send("hits", hit, key=hit["program_id"]))
        await self._incr("hits")
        await self._incr("verified_new" if hit["novelty"] == "new" else "unverified")
        self.counts[hit["novelty"]] += 1
        log.info("HIT %s %s [%s] score=%s (%s)", hit["novelty"].upper(), cert_name(c), c["program_id"],
                 hit["score"], v.detail)

    async def renewal(self, c: dict, v: Verdict):
        doc = {"_id": c["dedupe_key"], "host": c["host"], "type": c.get("type"), "program_id": c["program_id"],
               "platform": c.get("platform"), "score": c.get("score"), "source": v.source,
               "earlier_certs": v.earlier_certs, "first_cert_not_before": v.first_cert_not_before,
               "detected_at": ts_to_dt(c.get("detected_at"))}
        try:
            await self.db.renewals.insert_one(doc)
        except DuplicateKeyError:
            pass
        await self._incr("renewals")
        self.counts["renewal"] += 1
        log.info("renewal %s [%s] (%s via %s)", cert_name(c), c["program_id"], v.detail, v.source)

    async def park(self, c: dict, v: Verdict):
        attempts = int(c.get("verify_attempts", 0)) + 1
        c = {**c, "verify_attempts": attempts}
        delay = RETRY_BACKOFF[min(attempts - 1, len(RETRY_BACKOFF) - 1)]
        await self.r.zadd(RETRY_KEY, {orjson.dumps(c): time.time() + delay})
        await self._incr("parked")
        self.counts["parked"] += 1
        log.info("parked %s [%s] attempt %d, retry in %ds: %s", cert_name(c), c["program_id"], attempts, delay,
                 v.detail)

    async def handle(self, c: dict):
        detected = dt.datetime.fromtimestamp(float(c.get("detected_at") or time.time()), dt.timezone.utc)
        v = await self.checker.check(cert_name(c), detected)
        if v.novelty == "new":
            await self.emit(c, v)
        elif v.novelty == "renewal":
            await self.renewal(c, v)
        elif time.time() - detected.timestamp() > settings.verify_max_wait_hours * 3600:
            await self.emit(c, v)  # give up waiting: deliver as "unverified" rather than lose it
        else:
            await self.park(c, v)

    async def handle_safely(self, c: dict):
        """handle(), but an unexpected error parks the candidate for a retry. Raises only if parking fails too
        (the caller must then not commit/remove it)."""
        try:
            await self.handle(c)
        except Exception as e:
            log.exception("verifying %s failed; parking it", c.get("dedupe_key"))
            await self.park(c, Verdict("unknown", None, 0, None, f"error: {type(e).__name__}"))

    async def drain_once(self) -> int:
        """Retry parked candidates whose time has come, highest score first. Returns how many were handled."""
        now = time.time()
        due = await self.r.zrangebyscore(RETRY_KEY, 0, now, start=0, num=200)
        handled = 0
        for raw in sorted(due, key=lambda x: -int(orjson.loads(x).get("score", 0))):
            score = await self.r.zscore(RETRY_KEY, raw)
            if score is None or score > time.time():
                continue  # already handled or claimed meanwhile
            # Claim with a lease instead of removing it: if handling fails or the process dies, it reappears.
            await self.r.zadd(RETRY_KEY, {raw: time.time() + RETRY_LEASE}, xx=True)
            try:
                await self.handle(orjson.loads(raw))
            except Exception:
                log.exception("retry of a parked candidate failed; it stays queued (lease %ds)", RETRY_LEASE)
                continue
            await self.r.zrem(RETRY_KEY, raw)
            handled += 1
        return handled

    async def drain_retries(self):
        while True:
            await asyncio.sleep(15)
            try:
                await self.drain_once()
            except Exception:
                log.exception("retry drain failed")


async def run() -> None:
    r = rdb.client()
    mc = mongo.client()
    db = mongo.database(mc)
    await mongo.ensure_indexes(db)
    checker = HistoryChecker(r)
    # earliest: a candidate skipped here is lost for good (the matcher's seen:{key} stops it being re-offered)
    consumer = kafka.consumer("hits.candidates", group_id="verify", offset_reset="earliest",
                              max_poll_records=BATCH, max_poll_interval_ms=900_000)
    producer = kafka.producer(linger_ms=10)
    await consumer.start()
    await producer.start()
    v = Verifier(r, db, producer, checker)
    retries = asyncio.create_task(v.drain_retries())
    log.info("verifier started: sources=%s window=%sh max_wait=%sh", checker.sources,
             settings.novelty_window_hours, settings.verify_max_wait_hours)
    last_log = time.monotonic()
    try:
        while True:
            batch = await consumer.getmany(timeout_ms=1000, max_records=BATCH)
            for _tp, msgs in batch.items():
                for msg in msgs:
                    await v.handle_safely(msg.value)
            if batch:
                try:
                    await consumer.commit()
                except CommitFailedError:
                    # Rebalanced while handling: the new owner re-reads these; duplicates are absorbed downstream.
                    log.warning("offset commit failed after a rebalance; batch will be redelivered")
            if time.monotonic() - last_log > 60:
                log.info("verified: %s, retry queue=%d, paused sources=%s", v.counts,
                         await r.zcard(RETRY_KEY), list((await checker.blocked_until()).keys()))
                last_log = time.monotonic()
    finally:
        retries.cancel()
        await consumer.stop()
        await producer.stop()
        await checker.aclose()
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
