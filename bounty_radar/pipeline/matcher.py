"""Consumer group `matcher` on ct.certs -> scope match + dedupe + scoring -> `hits.candidates`.

Candidates are first sightings; pipeline/verifier.py checks CT history and forwards only new hostnames to `hits`.
"""
from __future__ import annotations

import asyncio
import hashlib
import time
import uuid

from bounty_radar.config import settings
from bounty_radar.db import kafka, redis as rdb
from bounty_radar.scope.index import load_index
from bounty_radar.scope.match import Match, match_cert
from bounty_radar.scope.scoring import score_hit
from bounty_radar.util import minute_key, setup_logging, windows_event_loop_policy

log = setup_logging("matcher")


def build_hit(m: Match, cert: dict, program: dict, now: float) -> dict:
    rule = m.rule
    score, reasons = score_hit(m.host, rule.regdomain, offers_bounty=program.get("offers_bounty", False),
                               bounty_eligible=rule.bounty_eligible, wildcard=m.is_wildcard_cert)
    seen = cert.get("seen")
    return {
        "id": uuid.uuid4().hex,
        "dedupe_key": m.dedupe_key,
        "host": m.host,
        "type": "wildcard_namespace" if m.is_wildcard_cert else "host",
        "program_id": rule.program_id,
        "program_name": program.get("name"),
        "program_url": program.get("url"),
        "platform": rule.platform,
        "matched_rule": {"rule_id": rule.rule_id, "kind": rule.kind, "pattern": rule.pattern, "raw": rule.raw},
        "score": score,
        "score_reasons": reasons,
        "cert": {
            "issuer": cert.get("issuer"), "not_before": cert.get("not_before"), "not_after": cert.get("not_after"),
            "fingerprint": cert.get("fingerprint"), "log": cert.get("log"), "cert_index": cert.get("cert_index"),
            "entry_type": cert.get("type"),
        },
        "cert_domains": (cert.get("domains") or [])[:50],
        "seen_at": seen,
        "detected_at": now,
        "latency_ms": int((now - seen) * 1000) if seen else None,
    }


EMPTY_SHA1 = "DA:39:A3:EE:5E:6B:4B:0D:32:55:BF:EF:95:60:18:90:AF:D8:07:09"  # certstream's precert "fingerprint"


def cert_key(cert: dict) -> str:
    """Stable id of a certificate's content. Not certstream's fingerprint: for precerts it is the SHA-1 of empty
    input, shared by unrelated certificates. Names + not_before + issuer also merge a precert with its final
    certificate and the same certificate logged to several CT logs."""
    domains = sorted({d.lower().rstrip(".") for d in cert.get("domains") or [] if d})
    if not domains:
        fp = cert.get("fingerprint")
        return fp if fp and fp != EMPTY_SHA1 else f"{cert.get('log')}|{cert.get('cert_index')}"
    basis = "|".join(domains) + f"#{cert.get('not_before')}#{cert.get('issuer')}"
    return hashlib.sha1(basis.encode()).hexdigest()


class Matcher:
    def __init__(self, r):
        self.r = r
        self.index = None

    async def reload(self):
        idx = await load_index(self.r)
        self.index = idx
        log.info("scope index loaded: %s", idx.stats())

    async def watch_updates(self):
        ps = self.r.pubsub()
        await ps.subscribe("scope.updated")
        async for msg in ps.listen():
            if msg.get("type") == "message":
                await self.reload()

    async def process(self, cert: dict) -> list[dict]:
        matches = match_cert(self.index, cert.get("domains") or [])
        hits = []
        ttl = settings.dedupe_ttl_days * 86400
        for m in matches:
            # "new" = first time this program|host is seen in the last 30 days
            if await self.r.set(f"seen:{m.dedupe_key}", 1, nx=True, ex=ttl):
                hits.append(build_hit(m, cert, self.index.programs.get(m.rule.program_id, {}), time.time()))
        # Which certificate a candidate came from, and how many candidates it carried (mass-SAN certificates)
        key = cert_key(cert)
        for h in hits:
            h["cert_key"], h["cert_candidates"] = key, len(hits)
        return hits


async def run() -> None:
    r = rdb.client()
    matcher = Matcher(r)
    await matcher.reload()
    watcher = asyncio.create_task(matcher.watch_updates())
    consumer = kafka.consumer("ct.certs", group_id="matcher", offset_reset="latest")
    producer = kafka.producer(linger_ms=10)
    await consumer.start()
    await producer.start()
    n_certs = n_hits = 0
    last_log = time.monotonic()
    try:
        while True:
            batch = await consumer.getmany(timeout_ms=1000, max_records=1000)
            futures = []
            for _tp, msgs in batch.items():
                for msg in msgs:
                    n_certs += 1
                    for hit in await matcher.process(msg.value):
                        futures.append(await producer.send("hits.candidates", hit, key=hit["program_id"]))
                        n_hits += 1
                        log.info("candidate %s [%s] score=%s", hit["host"], hit["program_id"], hit["score"])
            if futures:
                await asyncio.gather(*futures)  # produced successfully ...
                k = f"stats:candidates:{minute_key()}"
                await r.incrby(k, len(futures))
                await r.expire(k, 7200)
            if batch:
                await consumer.commit()  # ... then commit (at-least-once)
            if time.monotonic() - last_log > 60:
                log.info("processed certs=%d candidates=%d", n_certs, n_hits)
                last_log = time.monotonic()
    finally:
        watcher.cancel()
        await consumer.stop()
        await producer.stop()
        await r.aclose()


def main():
    windows_event_loop_policy()
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
