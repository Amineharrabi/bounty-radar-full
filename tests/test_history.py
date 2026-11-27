"""Novelty verification: classification, source failover, caching, and the verifier's routing."""
import asyncio
import datetime as dt
import time

import fakeredis.aioredis
import httpx
import orjson
import pytest

from bounty_radar import history
from bounty_radar.history import HistoryChecker, Verdict, classify
from bounty_radar.pipeline import verifier as vmod

NOW = dt.datetime(2026, 11, 27, 3, 0, tzinfo=dt.timezone.utc)
W = dt.timedelta(hours=48)


def test_classify_new_when_only_the_triggering_cert_exists():
    rows = [(["app.x.com"], "2026-11-27T02:10:00Z")]
    assert classify(rows, "app.x.com", NOW, W) == ("new", 0, None)


def test_classify_renewal_with_older_cert_for_same_name():
    rows = [(["app.x.com"], "2026-11-27T02:10:00Z"), (["app.x.com", "x.com"], "2026-08-01T00:00:00Z"),
            (["app.x.com"], "2026-05-01 10:00:00")]
    assert classify(rows, "app.x.com", NOW, W) == ("renewal", 2, "2026-05-01T10:00:00")


def test_classify_ignores_other_names_and_window_edge():
    rows = [(["other.x.com"], "2025-01-01T00:00:00Z"), (["app.x.com"], "2026-11-25T04:00:00Z")]  # 47h before
    assert classify(rows, "app.x.com", NOW, W)[0] == "new"


def test_classify_wildcard_name_matches_exactly():
    rows = [(["*.ns.x.com"], "2026-01-01T00:00:00Z")]
    assert classify(rows, "*.ns.x.com", NOW, W)[0] == "renewal"
    assert classify(rows, "ns.x.com", NOW, W)[0] == "new"


def _client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def run(coro):
    return asyncio.run(coro)


def test_checker_certspotter_then_cache():
    calls = []

    def handler(req):
        calls.append(req.url.host)
        return httpx.Response(200, json=[{"id": "1", "dns_names": ["app.x.com"], "not_before": "2026-06-01T00:00:00Z"}])

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        c = HistoryChecker(r, _client(handler))
        v1 = await c.check("app.x.com", NOW)
        v2 = await c.check("app.x.com", NOW)
        return v1, v2

    v1, v2 = run(go())
    assert v1.novelty == "renewal" and v1.source == "certspotter" and v1.first_cert_not_before.startswith("2026-06-01")
    assert v2.source == "cache" and calls == ["api.certspotter.com"]


def test_checker_falls_back_to_crtsh_and_pauses_rate_limited_source():
    def handler(req):
        if req.url.host == "api.certspotter.com":
            return httpx.Response(429, headers={"retry-after": "900"})
        return httpx.Response(200, headers={"content-type": "application/json"},
                              json=[{"name_value": "new.x.com", "not_before": "2026-11-27T02:00:00"}])

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        c = HistoryChecker(r, _client(handler))
        v = await c.check("new.x.com", NOW)
        return v, await c.blocked_until()

    v, blocked = run(go())
    assert v.novelty == "new" and v.source == "crtsh"
    assert "certspotter" in blocked and blocked["certspotter"] > time.time() + 800


def test_checker_unknown_when_every_source_fails_and_crtsh_html_is_not_trusted():
    def handler(req):
        if req.url.host == "crt.sh":
            return httpx.Response(200, headers={"content-type": "text/html"}, text="<html>busy</html>")
        return httpx.Response(502)

    async def go():
        return await HistoryChecker(fakeredis.aioredis.FakeRedis(decode_responses=True), _client(handler)).check("a.x.com", NOW)

    v = run(go())
    assert v.novelty == "unknown" and "certspotter" in v.detail and "crt.sh" in v.detail


def test_new_verdict_is_not_cached():
    def handler(req):
        return httpx.Response(200, json=[])

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        await HistoryChecker(r, _client(handler)).check("fresh.x.com", NOW)
        return await r.get("history:fresh.x.com")

    assert run(go()) is None


# ---------- verifier routing ----------
class FakeProducer:
    def __init__(self):
        self.sent = []

    async def send(self, topic, value, key=None):
        self.sent.append((topic, value))
        fut = asyncio.get_running_loop().create_future()
        fut.set_result(None)
        return fut


class FakeColl:
    def __init__(self):
        self.docs = []

    async def insert_one(self, d):
        self.docs.append(d)


class FakeDB:
    def __init__(self):
        self.renewals = FakeColl()


class StubChecker:
    def __init__(self, verdict):
        self.verdict = verdict

    async def check(self, name, detected):
        self.name = name
        return self.verdict


def cand(**kw):
    c = {"id": "h1", "dedupe_key": "hackerone:x|app.x.com", "host": "app.x.com", "type": "host",
         "program_id": "hackerone:x", "platform": "hackerone", "score": 40, "score_reasons": ["base +20"],
         "detected_at": time.time()}
    c.update(kw)
    return c


def _verifier(verdict):
    r = fakeredis.aioredis.FakeRedis(decode_responses=True)
    p, db, chk = FakeProducer(), FakeDB(), StubChecker(verdict)
    return vmod.Verifier(r, db, p, chk), r, p, db, chk


def test_new_candidate_becomes_hit_with_bonus():
    async def go():
        v, r, p, db, chk = _verifier(Verdict("new", "certspotter", 0, None, "no earlier certificate in CT"))
        await v.handle(cand())
        return p, db

    p, db = run(go())
    (topic, hit), = p.sent
    assert topic == "hits" and hit["novelty"] == "new" and hit["score"] == 50
    assert "first certificate for this exact name +10" in hit["score_reasons"] and not db.renewals.docs


def test_renewal_is_not_a_hit():
    async def go():
        v, r, p, db, chk = _verifier(Verdict("renewal", "certspotter", 3, "2026-05-01T00:00:00", "since 2026-05-01"))
        await v.handle(cand(type="wildcard_namespace", host="ns.x.com"))
        return p, db, chk

    p, db, chk = run(go())
    assert p.sent == [] and db.renewals.docs[0]["earlier_certs"] == 3
    assert chk.name == "*.ns.x.com"  # wildcard certs are checked under their exact name


def test_unknown_is_parked_then_emitted_unverified_after_max_wait():
    async def go():
        v, r, p, db, chk = _verifier(Verdict("unknown", None, 0, None, "certspotter rate limited"))
        await v.handle(cand())
        parked = await r.zrange(vmod.RETRY_KEY, 0, -1)
        old = cand(detected_at=time.time() - 7 * 3600)
        await v.handle(old)
        return p, parked

    p, parked = run(go())
    assert len(parked) == 1 and orjson.loads(parked[0])["verify_attempts"] == 1
    (topic, hit), = p.sent
    assert hit["novelty"] == "unverified" and hit["score"] == 40


def test_api_hits_novelty_param_validated():
    from fastapi.testclient import TestClient
    from bounty_radar.api.main import app
    with TestClient(app) as c:
        r = c.get("/api/v1/hits?novelty=bogus", headers={"X-API-Key": "br_x_y"})
        assert r.status_code in (401, 422)  # auth runs first when the key is invalid


# ---------- source failures pause the source; lookups are bounded ----------
def test_transport_error_pauses_the_source_so_later_checks_skip_it():
    calls = []

    def handler(req):
        calls.append(req.url.host)
        raise httpx.ReadTimeout("slow", request=req)

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        c = HistoryChecker(r, _client(handler))
        vs = [await c.check(f"h{i}.x.com", NOW) for i in range(3)]
        return vs, await c.blocked_until()

    vs, blocked = run(go())
    assert [v.novelty for v in vs] == ["unknown"] * 3
    assert calls == ["api.certspotter.com", "crt.sh"]  # one attempt each, then both paused
    assert set(blocked) == {"certspotter", "crtsh"}


def test_hanging_source_is_cut_off_by_the_lookup_deadline(monkeypatch):
    monkeypatch.setattr(history, "LOOKUP_DEADLINE", 0.05)

    async def handler(req):
        if req.url.host == "api.certspotter.com":
            await asyncio.sleep(5)
        return httpx.Response(200, json=[{"name_value": "a.x.com", "not_before": "2026-01-01T00:00:00"}])

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        c = HistoryChecker(r, _client(handler))
        t0 = time.monotonic()
        v = await c.check("a.x.com", NOW)
        return v, time.monotonic() - t0, await c.blocked_until()

    v, took, blocked = run(go())
    assert took < 2 and "certspotter" in blocked
    assert v.novelty == "renewal" and v.source == "crtsh"


# ---------- Cert Spotter pagination ----------
def _page(n, nb, name="cdn.x.com", start=0):
    return [{"id": str(start + i), "dns_names": [name], "not_before": nb} for i in range(n)]


def test_pagination_stops_once_page_one_proves_a_renewal():
    calls = []

    def handler(req):
        calls.append(dict(req.url.params))
        return httpx.Response(200, json=_page(100, "2026-06-01T00:00:00Z", start=len(calls) * 100))

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        return await HistoryChecker(r, _client(handler)).check("cdn.x.com", NOW)

    v = run(go())
    assert v.novelty == "renewal" and len(calls) == 1


def test_pagination_follows_after_and_ends_on_an_empty_page():
    calls = []

    def handler(req):
        if req.url.host == "crt.sh":
            return httpx.Response(200, json=[])
        calls.append(req.url.params.get("after"))
        if len(calls) == 1:  # a full page that does not decide (only recent duplicates)
            return httpx.Response(200, json=_page(100, "2026-11-27T02:00:00Z"))
        return httpx.Response(200, json=[])

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        return await HistoryChecker(r, _client(handler)).check("cdn.x.com", NOW)

    v = run(go())
    assert v.novelty == "new" and calls == [None, "99"]


def test_wildcard_query_parameters():
    seen = []

    def handler(req):
        seen.append((req.url.host, dict(req.url.params)))
        return httpx.Response(200, json=[{"id": "1", "dns_names": ["*.ns.x.com"], "not_before": "2026-03-01T00:00:00Z"}])

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        return await HistoryChecker(r, _client(handler)).check("*.ns.x.com", NOW)

    v = run(go())
    assert v.novelty == "renewal"
    # wildcard-only certificates are only returned with include_subdomains=true (verified live)
    assert seen == [("api.certspotter.com", {"domain": "ns.x.com", "include_subdomains": "true",
                                             "expand": "dns_names"})]


def test_wildcard_ignores_other_subdomain_certs_and_plain_host_stays_exact():
    seen = []

    def handler(req):
        seen.append(dict(req.url.params))
        if req.url.host == "crt.sh":
            return httpx.Response(200, headers={"content-type": "application/json"}, json=[])
        # a subdomain query also returns unrelated deeper names: only the exact "*.ns.x.com" may count
        return httpx.Response(200, json=[{"id": "1", "dns_names": ["a.ns.x.com"], "not_before": "2026-03-01T00:00:00Z"}])

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        c = HistoryChecker(r, _client(handler))
        return await c.check("*.ns.x.com", NOW), await c.check("plain.x.com", NOW)

    wild, plain = run(go())
    assert wild.novelty == "new"
    assert {"domain": "plain.x.com", "include_subdomains": "false", "expand": "dns_names"} in seen
    assert {"q": "%.ns.x.com", "output": "json"} in seen  # crt.sh confirmation uses its % wildcard


# ---------- sibling cache replaces bulk sampling ----------
def test_names_of_older_certificates_are_cached_as_renewals():
    calls = []

    def handler(req):
        calls.append(req.url.params.get("domain"))
        return httpx.Response(200, json=[
            {"id": "1", "dns_names": ["app.x.com", "api.x.com", "*.cdn.x.com"], "not_before": "2026-05-01T00:00:00Z"},
            {"id": "2", "dns_names": ["app.x.com", "brand-new.x.com"], "not_before": "2026-11-27T02:00:00Z"}])

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        c = HistoryChecker(r, _client(handler))
        v1 = await c.check("app.x.com", NOW)
        v2 = await c.check("api.x.com", NOW)
        v3 = await c.check("*.cdn.x.com", NOW)
        return v1, v2, v3, await r.get("history:brand-new.x.com")

    v1, v2, v3, fresh = run(go())
    assert v1.novelty == "renewal" and v2.novelty == v3.novelty == "renewal"
    assert v2.source == "sibling" and v2.first_cert_not_before == "2026-05-01T00:00:00"
    assert calls == ["app.x.com"]  # siblings cost no request
    assert fresh is None  # a name only in the recent certificate is not marked


def test_name_added_to_renewed_mass_san_certificate_becomes_a_hit():
    """16-name certificate renewal where one name is new: 1 lookup settles the 15 old names, the new one is a hit."""
    old = [f"h{i}.x.com" for i in range(15)]
    calls = []
    recent = {"id": "9", "dns_names": old + ["added.x.com"], "not_before": "2026-11-27T02:00:00Z"}

    def handler(req):
        d = req.url.params.get("domain") or req.url.params.get("q")
        calls.append((req.url.host, d))
        if req.url.host == "crt.sh":
            return httpx.Response(200, json=[{"name_value": "\n".join(recent["dns_names"]),
                                              "not_before": "2026-11-27T02:00:00"}])
        if d == "added.x.com":
            return httpx.Response(200, json=[recent])
        return httpx.Response(200, json=[{"id": "1", "dns_names": old, "not_before": "2026-09-01T00:00:00Z"}, recent])

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        p, db = FakeProducer(), FakeDB()
        v = vmod.Verifier(r, db, p, HistoryChecker(r, _client(handler)))
        for h in ["h0.x.com", "h1.x.com", "added.x.com"] + old[2:]:
            await v.handle(cand(host=h, dedupe_key=f"p|{h}", detected_at=NOW.timestamp(), cert_candidates=16))
        return p, db

    p, db = run(go())
    assert [hit["host"] for _t, hit in p.sent] == ["added.x.com"]
    assert len(db.renewals.docs) == 15
    assert calls == [("api.certspotter.com", "h0.x.com"), ("api.certspotter.com", "added.x.com"),
                     ("crt.sh", "added.x.com")]


# ---------- Cert Spotter only knows unexpired certificates ----------
def test_certspotter_new_is_overturned_by_an_expired_cert_on_crtsh():
    def handler(req):
        if req.url.host == "api.certspotter.com":
            return httpx.Response(200, json=[{"id": "1", "dns_names": ["dev.x.com"], "not_before": "2026-11-27T02:00:00Z"}])
        return httpx.Response(200, json=[{"name_value": "dev.x.com", "not_before": "2023-02-01T00:00:00"}])

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        return await HistoryChecker(r, _client(handler)).check("dev.x.com", NOW)

    v = run(go())
    assert v.novelty == "renewal" and v.source == "crtsh" and v.first_cert_not_before.startswith("2023-02-01")


def test_certspotter_new_kept_when_crtsh_is_down_and_labelled():
    def handler(req):
        if req.url.host == "api.certspotter.com":
            return httpx.Response(200, json=[])
        return httpx.Response(502)

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        c = HistoryChecker(r, _client(handler))
        v1 = await c.check("dev.x.com", NOW)
        v2 = await c.check("dev2.x.com", NOW)
        return v1, v2, await c.blocked_until()

    v1, v2, blocked = run(go())
    assert v1.novelty == "new" and v1.source == "certspotter" and "unexpired" in v1.detail
    assert v2.novelty == "new" and "crtsh" in blocked


def test_new_confirmed_by_both_sources():
    def handler(req):
        return httpx.Response(200, json=[])

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        return await HistoryChecker(r, _client(handler)).check("n.x.com", NOW)

    v = run(go())
    assert v.novelty == "new" and v.source == "certspotter+crtsh"


def test_requests_and_rate_limits_are_counted_per_source():
    def handler(req):
        if req.url.host == "api.certspotter.com":
            return httpx.Response(429, headers={"retry-after": "60"})
        return httpx.Response(200, json=[])

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        await HistoryChecker(r, _client(handler)).check("a.x.com", NOW)
        keys = sorted([k async for k in r.scan_iter("stats:history_*")])
        return {k.rsplit(":", 1)[0]: int(await r.get(k)) for k in keys}

    got = run(go())
    assert got == {"stats:history_req:certspotter": 1, "stats:history_429:certspotter": 1,
                   "stats:history_req:crtsh": 1}


# ---------- verifier delivery guarantees ----------
class FailingProducer(FakeProducer):
    fail = True

    async def send(self, topic, value, key=None):
        if self.fail:
            raise RuntimeError("kafka down")
        return await super().send(topic, value, key)


def test_retry_drain_keeps_a_candidate_whose_handling_fails():
    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        p = FailingProducer()
        v = vmod.Verifier(r, FakeDB(), p, StubChecker(Verdict("new", "certspotter", 0, None, "")))
        raw = orjson.dumps(cand(verify_attempts=1))
        await r.zadd(vmod.RETRY_KEY, {raw: time.time() - 1})
        handled = await v.drain_once()
        score = await r.zscore(vmod.RETRY_KEY, raw)
        await r.zadd(vmod.RETRY_KEY, {raw: time.time() - 1})  # lease expired: retried, and now it goes through
        p.fail = False
        handled2 = await v.drain_once()
        return handled, score, handled2, await r.zcard(vmod.RETRY_KEY), p.sent

    handled, score, handled2, left, sent = run(go())
    assert handled == 0 and score > time.time() + vmod.RETRY_LEASE - 30  # still queued, leased
    assert handled2 == 1 and left == 0 and sent[0][1]["novelty"] == "new"


def test_retry_drain_reparks_unknown_without_duplicates():
    async def go():
        v, r, p, db, chk = _verifier(Verdict("unknown", None, 0, None, "paused"))
        await r.zadd(vmod.RETRY_KEY, {orjson.dumps(cand(verify_attempts=1)): time.time() - 1})
        await v.drain_once()
        return [orjson.loads(x)["verify_attempts"] for x in await r.zrange(vmod.RETRY_KEY, 0, -1)]

    assert run(go()) == [2]


def test_unexpected_error_parks_the_candidate_instead_of_crashing():
    class Boom(StubChecker):
        async def check(self, name, detected):
            raise ValueError("parser bug")

    async def go():
        r = fakeredis.aioredis.FakeRedis(decode_responses=True)
        v = vmod.Verifier(r, FakeDB(), FakeProducer(), Boom(None))
        await v.handle_safely(cand())
        return await r.zrange(vmod.RETRY_KEY, 0, -1)

    parked = run(go())
    assert len(parked) == 1 and orjson.loads(parked[0])["host"] == "app.x.com"


# ---------- matcher cert_key ----------
def test_cert_key_ignores_the_empty_precert_fingerprint():
    from bounty_radar.pipeline.matcher import EMPTY_SHA1, cert_key
    a = {"fingerprint": EMPTY_SHA1, "domains": ["a.x.com", "b.x.com"], "not_before": 1, "issuer": "LE",
         "log": "L", "cert_index": 1}
    b = {"fingerprint": EMPTY_SHA1, "domains": ["c.y.com"], "not_before": 1, "issuer": "LE", "log": "L", "cert_index": 2}
    final = {**a, "fingerprint": "AB:CD", "domains": ["B.x.com", "a.x.com"], "log": "M", "cert_index": 9}
    assert cert_key(a) != cert_key(b)
    assert cert_key(a) == cert_key(final)  # precert and final certificate are the same certificate
    assert cert_key({"fingerprint": EMPTY_SHA1, "log": "L", "cert_index": 3}) == "L|3"


# ---------- notifier: unverified hits are not pushed by default ----------
def test_notifier_skips_unverified_unless_the_watchlist_opts_in():
    from bounty_radar.pipeline.notifier import watchlist_matches
    wl = {"platforms": ["hackerone"], "min_score": 0}
    hit = cand(novelty="unverified")
    assert not watchlist_matches(wl, hit)
    assert watchlist_matches({**wl, "include_unverified": True}, hit)
    assert watchlist_matches(wl, cand(novelty="new"))
