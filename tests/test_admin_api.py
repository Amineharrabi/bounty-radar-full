"""Admin API integration tests against real MongoDB + Redis (docker compose). Skipped if they are not reachable."""
import asyncio
import datetime as dt
import socket
import uuid

import pytest
from fastapi.testclient import TestClient

from bounty_radar.api.main import app
from bounty_radar.api.routers import admin
from bounty_radar.config import settings
from bounty_radar.db import redis as rdb
from bounty_radar.pipeline import scope_sync


def _up(port):
    try:
        socket.create_connection(("localhost", port), timeout=0.5).close()
        return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(not (_up(27017) and _up(6379)), reason="needs MongoDB and Redis (docker compose up)")

TOKEN = "test-admin-token-" + uuid.uuid4().hex
A = {"X-Admin-Token": TOKEN}
RUN = uuid.uuid4().hex[:8]
PID = f"test:admin-{RUN}"
HUNTER = f"admin-test-hunter-{RUN}"
WL = f"admin-test-wl-{RUN}"
WL_NOHOOK = f"admin-test-wl2-{RUN}"
HIT = f"admintest{RUN}"
HOST = f"Staging-{RUN}.admin-test.example.com".lower()
# values that must never appear in any admin response
WEBHOOK_URL = f"https://discord.com/api/webhooks/987654/SuperSecretWebhookToken{RUN}wxyz"
WEBHOOK_SECRET = f"whsec-{uuid.uuid4().hex}"
FEED_TOKEN = f"feed-{uuid.uuid4().hex}"
KEY_HASH = uuid.uuid4().hex * 2
SECRETS = (WEBHOOK_URL, WEBHOOK_SECRET, FEED_TOKEN, KEY_HASH, "SuperSecretWebhookToken")


@pytest.fixture(autouse=True)
def admin_token(monkeypatch):
    monkeypatch.setattr(settings, "admin_token", TOKEN)


async def _seed(db):
    now = dt.datetime.now(dt.timezone.utc)
    await db.programs.update_one({"_id": PID}, {"$set": {
        "name": f"Admin test program {RUN}", "platform": "hackerone", "active": True, "offers_bounty": True,
        "max_bounty": 500.0, "url": "https://example.com/admin-test", "synced_at": now,
        "rules_in": [{"kind": "suffix", "pattern": "admin-test.example.com", "raw": "*.admin-test.example.com",
                      "rule_id": "r1"}],
        "rules_out": [], "stats": {"hits_total": 1, "last_hit_at": now}}}, upsert=True)
    await db.hunters.insert_one({"_id": HUNTER, "handle": HUNTER, "email": "admin-test@example.com",
                                 "api_key_hash": KEY_HASH, "api_key_prefix": "abcd1234",
                                 "created_at": now, "updated_at": now})
    common = {"owner_id": HUNTER, "program_ids": [PID], "platforms": [], "keywords": ["staging"], "min_score": 10,
              "include_scope_changes": True, "active": True, "created_at": now, "updated_at": now, "version": 1}
    await db.watchlists.insert_many([
        {"_id": WL, "name": "with-hook", **common, "feed_token": FEED_TOKEN,
         "webhook": {"url": WEBHOOK_URL, "format": "discord", "secret": WEBHOOK_SECRET}},
        {"_id": WL_NOHOOK, "name": "no-hook", **common, "feed_token": FEED_TOKEN + "-2", "webhook": None},
    ])
    await db.hits.insert_one({
        "_id": HIT, "dedupe_key": f"{PID}|{HOST}", "host": HOST, "type": "host", "program_id": PID,
        "program_name": f"Admin test program {RUN}", "platform": "hackerone",
        "matched_rule": {"kind": "suffix", "pattern": "admin-test.example.com", "raw": "*.admin-test.example.com",
                         "rule_id": "r1"},
        "score": 77, "score_reasons": ["base +20"], "cert": {"issuer": "Test CA", "log": "test"},
        "cert_domains": [HOST], "seen_at": now, "detected_at": now, "latency_ms": 42})
    await db.deliveries.insert_many([
        {"watchlist_id": WL, "hit_id": HIT, "event": "hit", "attempt": 1, "status_code": 204, "error": None,
         "at": now},
        {"watchlist_id": WL, "hit_id": HIT, "event": "hit", "attempt": 1, "status_code": 500,
         "error": f"upstream said no for {WEBHOOK_URL}", "at": now - dt.timedelta(minutes=1)},
    ])
    await db.scope_changes.insert_one({"program_id": PID, "platform": "hackerone",
                                       "program_name": f"Admin test program {RUN}",
                                       "program_url": "https://example.com/admin-test", "change": "added",
                                       "rule": {"kind": "suffix", "pattern": "admin-test.example.com",
                                                "raw": "*.admin-test.example.com", "rule_id": "r1"}, "at": now})


async def _cleanup(db):
    await db.programs.delete_one({"_id": PID})
    await db.hunters.delete_many({"_id": {"$regex": f"^admin-test-hunter-{RUN}"}})
    await db.watchlists.delete_many({"_id": {"$regex": f"^admin-test-wl.*{RUN}"}})
    await db.hits.delete_one({"_id": HIT})
    await db.deliveries.delete_many({"watchlist_id": {"$in": [WL, WL_NOHOOK]}})
    await db.scope_changes.delete_many({"program_id": PID})


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        db = app.state.db
        c.portal.call(_cleanup, db)
        c.portal.call(_seed, db)
        try:
            yield c
        finally:
            c.portal.call(_cleanup, db)


def _no_secrets(text: str):
    for s in SECRETS:
        assert s not in text, "secret leaked in admin response"


# ---------- auth ----------

def test_auth_required(client):
    r = client.get("/api/v1/admin/session")
    assert r.status_code == 401 and r.json()["error"]["code"] == "admin_unauthorized"
    r = client.get("/api/v1/admin/overview", headers={"X-Admin-Token": TOKEN + "x"})
    assert r.status_code == 401 and r.json()["error"]["code"] == "admin_unauthorized"
    r = client.get("/api/v1/admin/session", headers=A)
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["version"] and r.json()["server_time"]


def test_query_token_only_on_stream(client, monkeypatch):
    for path in ("/api/v1/admin/session", "/api/v1/admin/overview", "/api/v1/admin/hits"):
        r = client.get(path, params={"token": TOKEN})
        assert r.status_code == 401, path
    assert client.get("/api/v1/admin/stream").status_code == 401
    assert client.get("/api/v1/admin/stream", params={"token": "nope"}).status_code == 401

    async def one_event(request):
        yield {"event": "ready", "data": "ok"}

    monkeypatch.setattr(admin, "_admin_events", one_event)
    r = client.get("/api/v1/admin/stream", params={"token": TOKEN})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
    assert "event: ready" in r.text
    r = client.get("/api/v1/admin/stream", headers=A)
    assert r.status_code == 200 and "event: ready" in r.text


def test_disabled_when_no_token(client, monkeypatch):
    monkeypatch.setattr(settings, "admin_token", "")
    for path in ("/api/v1/admin/session", "/api/v1/admin/stream"):
        r = client.get(path, headers={"X-Admin-Token": ""})
        assert r.status_code == 503 and r.json()["error"]["code"] == "admin_disabled", path


def test_openapi_tag(client):
    paths = client.get("/openapi.json").json()["paths"]
    admin_paths = [p for p in paths if p.startswith("/api/v1/admin/")]
    assert len(admin_paths) >= 15
    assert all(op["tags"] == ["admin"] for p in admin_paths for op in paths[p].values())


# ---------- overview ----------

def test_overview_shape(client):
    r = client.get("/api/v1/admin/overview", headers=A)
    assert r.status_code == 200, r.text
    d = r.json()
    assert set(d) >= {"generated_at", "health", "throughput", "totals", "consumer_lag", "last_scope_sync",
                      "top_programs_today", "hits_by_platform_7d", "score_histogram", "latency"}
    assert set(d["health"]) == {"kafka", "redis", "mongo", "certstream"}
    for h in d["health"].values():
        assert h["status"] in ("ok", "down") and "latency_ms" in h and "detail" in h
    assert d["health"]["redis"]["status"] == d["health"]["mongo"]["status"] == "ok"
    t = d["throughput"]
    assert len(t["series"]) == 61 and set(t["series"][0]) == {"minute", "certs", "hits"}
    assert {"certs_per_minute", "hits_per_minute", "certs_total"} <= set(t)
    assert set(d["totals"]) == {"programs", "programs_active", "rules_in", "rules_out", "hits", "hits_24h",
                                "hunters", "watchlists", "watchlists_active", "deliveries_24h",
                                "deliveries_failed_24h", "scope_changes_7d"}
    assert d["totals"]["programs"] >= 1 and d["totals"]["hunters"] >= 1
    assert [b["bucket"] for b in d["score_histogram"]] == [f"{i}-{i + 9}" for i in range(0, 90, 10)] + ["90-100"]
    assert {"p50_ms", "p95_ms", "max_ms", "sample"} == set(d["latency"])
    lag = d["consumer_lag"]
    if "error" not in lag:
        assert set(lag) == {"matcher", "verify", "store", "notify", "live"}
        for g in lag.values():
            assert set(g) == {"total", "partitions"}
            assert all(set(p) == {"partition", "committed", "end", "lag"} for p in g["partitions"])
    ver = d["verification"]
    assert {"last_60_min", "hits_by_novelty_24h", "retry_queue", "paused_sources", "novelty_window_hours"} <= set(ver)
    assert {"candidates", "new_hits", "renewals", "unverified", "parked", "source_requests",
            "renewal_ratio"} == set(ver["last_60_min"])
    assert set(ver["last_60_min"]["source_requests"]) == {"certspotter", "crtsh"} and "retry_queue_next_due" in ver
    _no_secrets(r.text)


# ---------- hits ----------

def test_hits_search_and_detail(client):
    r = client.get("/api/v1/admin/hits", headers=A, params={"q": f"STAGING-{RUN}"})
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    assert [h["id"] for h in items] == [HIT] and "next_cursor" in r.json()
    h = items[0]
    assert {"id", "host", "type", "program_id", "platform", "matched_rule", "score", "score_reasons", "cert",
            "cert_domains", "seen_at", "detected_at", "latency_ms"} <= set(h)
    # regex metacharacters are escaped, not interpreted
    r = client.get("/api/v1/admin/hits", headers=A, params={"q": "(.*"})
    assert r.status_code == 200 and r.json()["items"] == []
    r = client.get("/api/v1/admin/hits", headers=A, params={"program_id": PID, "min_score": 70, "type": "host"})
    assert [x["id"] for x in r.json()["items"]] == [HIT]
    assert client.get("/api/v1/admin/hits", headers=A, params={"min_score": 101}).status_code == 422
    assert client.get("/api/v1/admin/hits", headers=A, params={"limit": 201}).status_code == 422
    assert client.get("/api/v1/admin/hits", headers=A, params={"cursor": "%%%"}).status_code == 400

    r = client.get(f"/api/v1/admin/hits/{HIT}", headers=A)
    assert r.status_code == 200 and r.json()["program"] == {
        "id": PID, "name": f"Admin test program {RUN}", "url": "https://example.com/admin-test",
        "platform": "hackerone"}
    assert client.get("/api/v1/admin/hits/does-not-exist", headers=A).status_code == 404


def test_hits_cursor_pagination(client):
    r1 = client.get("/api/v1/admin/hits", headers=A, params={"limit": 1})
    assert r1.status_code == 200 and len(r1.json()["items"]) == 1
    cur = r1.json()["next_cursor"]
    if cur:
        r2 = client.get("/api/v1/admin/hits", headers=A, params={"limit": 1, "cursor": cur})
        assert r2.status_code == 200 and r2.json()["items"][0]["id"] != r1.json()["items"][0]["id"]


# ---------- programs ----------

def test_programs_list_and_detail(client):
    r = client.get("/api/v1/admin/programs", headers=A, params={"q": f"admin-{RUN}"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["total"] == 1 and d["page"] == 1 and d["size"] == 25
    p = d["items"][0]
    assert set(p) == {"id", "name", "platform", "url", "offers_bounty", "max_bounty", "active", "rules_in_count",
                      "rules_out_count", "hits_total", "last_hit_at", "synced_at"}
    assert p["id"] == PID and p["rules_in_count"] == 1 and p["rules_out_count"] == 0 and p["hits_total"] == 1
    for sort in ("hits", "name", "synced", "last_hit"):
        r = client.get("/api/v1/admin/programs", headers=A, params={"sort": sort, "size": 5, "active": "true"})
        assert r.status_code == 200 and len(r.json()["items"]) <= 5
    assert client.get("/api/v1/admin/programs", headers=A, params={"sort": "nope"}).status_code == 422
    assert client.get("/api/v1/admin/programs", headers=A, params={"size": 101}).status_code == 422
    r = client.get("/api/v1/admin/programs", headers=A, params={"q": "[", "bounty": "false", "platform": "bugcrowd"})
    assert r.status_code == 200

    r = client.get(f"/api/v1/admin/programs/{PID}", headers=A)
    assert r.status_code == 200
    d = r.json()
    assert d["program"]["id"] == PID and d["program"]["rules_in"] and "stats" in d["program"]
    assert [h["id"] for h in d["recent_hits"]] == [HIT]
    assert d["scope_changes"][0]["change"] == "added" and set(d["scope_changes"][0]) == {
        "id", "program_id", "program_name", "platform", "change", "rule", "at"}
    assert client.get("/api/v1/admin/programs/nope:nope", headers=A).status_code == 404


# ---------- hunters / watchlists ----------

def test_hunters_list(client):
    r = client.get("/api/v1/admin/hunters", headers=A, params={"q": HUNTER})
    assert r.status_code == 200
    d = r.json()
    assert d["total"] == 1 and {"total", "page", "size", "items"} <= set(d)
    assert d["items"][0] == {**d["items"][0], "id": HUNTER, "handle": HUNTER, "api_key_prefix": "abcd1234",
                             "watchlists_count": 2}
    assert set(d["items"][0]) == {"id", "handle", "email", "api_key_prefix", "created_at", "updated_at",
                                  "watchlists_count"}
    _no_secrets(r.text)


def test_watchlists_masked(client):
    r = client.get("/api/v1/admin/watchlists", headers=A, params={"owner_id": HUNTER})
    assert r.status_code == 200
    items = {w["id"]: w for w in r.json()["items"]}
    assert set(items) == {WL, WL_NOHOOK}
    w = items[WL]
    assert set(w) == {"id", "owner_id", "owner_handle", "name", "program_ids", "platforms", "keywords", "min_score",
                      "include_scope_changes", "webhook", "active", "created_at", "updated_at", "deliveries_24h",
                      "failures_24h", "last_delivery_at"}
    assert w["owner_handle"] == HUNTER
    assert w["webhook"] == {"url_masked": "https://discord.com/api/…wxyz", "format": "discord"}
    assert w["deliveries_24h"] == 2 and w["failures_24h"] == 1 and w["last_delivery_at"]
    assert items[WL_NOHOOK]["webhook"] is None
    _no_secrets(r.text)
    r = client.get("/api/v1/admin/watchlists", headers=A | {"Accept": "application/xml"},
                   params={"owner_id": HUNTER})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/xml")
    assert b"<watchlists>" in r.content and "https://discord.com/api/…wxyz".encode() in r.content
    _no_secrets(r.text)


def test_mask_url():
    assert admin.mask_url("https://discord.com/api/webhooks/1/abcdefgh") == "https://discord.com/api/…efgh"
    assert admin.mask_url("https://user:pw@hooks.slack.com:8443/services/T0/B0/XYZ1") == \
        "https://hooks.slack.com:8443/services/…XYZ1"
    assert admin.mask_url(None) is None
    # single-segment capability URLs: the only segment is the secret and must not be shown
    secret = "6f1c2a3b-9d4e-4f5a-8b7c-1234567890ab"
    masked = admin.mask_url(f"https://webhook.site/{secret}")
    assert secret not in masked and masked == "https://webhook.site/…90ab"
    assert admin.mask_url("https://ntfy.sh/my-private-topic-xyz") == "https://ntfy.sh/…-xyz"
    # query string and fragment are dropped before masking
    masked = admin.mask_url("https://example.com/hooks/abcd1234?token=TopSecretQ#frag")
    assert "TopSecretQ" not in masked and "frag" not in masked and masked == "https://example.com/hooks/…1234"
    assert admin.mask_url("https://example.com/?k=SecretInQuery") == "https://example.com/….com"


def test_page_upper_bound(client):
    for path in ("/api/v1/admin/programs", "/api/v1/admin/hunters"):
        r = client.get(path, params={"page": "99999999999999999999"}, headers=A)
        assert r.status_code == 422, (path, r.status_code, r.text)
        assert r.json()["error"]["code"] == "validation_failed"


def test_patch_active_toggle(client):
    db = app.state.db
    before = client.portal.call(db.watchlists.find_one, {"_id": WL})
    r = client.patch(f"/api/v1/admin/watchlists/{WL}", headers=A, json={"active": False})
    assert r.status_code == 200, r.text
    assert r.json()["active"] is False and r.json()["webhook"]["url_masked"].endswith("…wxyz")
    _no_secrets(r.text)
    after = client.portal.call(db.watchlists.find_one, {"_id": WL})
    assert after["version"] == before["version"] + 1 and after["updated_at"] > before["updated_at"]
    # same value again: no version bump
    assert client.patch(f"/api/v1/admin/watchlists/{WL}", headers=A, json={"active": False}).status_code == 200
    assert client.portal.call(db.watchlists.find_one, {"_id": WL})["version"] == after["version"]
    r = client.get("/api/v1/admin/watchlists", headers=A, params={"owner_id": HUNTER, "active": "false"})
    assert [w["id"] for w in r.json()["items"]] == [WL]
    assert client.patch(f"/api/v1/admin/watchlists/{WL}", headers=A, json={"active": True}).json()["active"] is True
    assert client.patch(f"/api/v1/admin/watchlists/{WL}", headers=A, json={"active": "maybe"}).status_code == 422
    assert client.patch(f"/api/v1/admin/watchlists/{WL}", headers=A, json={"name": "x"}).status_code == 422
    assert client.patch(f"/api/v1/admin/watchlists/{WL}", headers=A | {"Content-Type": "application/xml"},
                        content=b"<patch><active>false</active></patch>").status_code == 415
    assert client.patch("/api/v1/admin/watchlists/nope", headers=A, json={"active": True}).status_code == 404


def test_watchlist_test_delivery(client, monkeypatch):
    assert client.post(f"/api/v1/admin/watchlists/{WL_NOHOOK}/test", headers=A).status_code == 422
    assert client.post("/api/v1/admin/watchlists/nope/test", headers=A).status_code == 404
    # point the webhook at a private address: the shared delivery code path blocks it (no network call)
    db = app.state.db
    client.portal.call(db.watchlists.update_one, {"_id": WL_NOHOOK}, {"$set": {"webhook": {
        "url": "https://127.0.0.1/hook/abcd", "format": "generic", "secret": WEBHOOK_SECRET}}})
    monkeypatch.setattr(settings, "allow_private_webhooks", False)
    try:
        r = client.post(f"/api/v1/admin/watchlists/{WL_NOHOOK}/test", headers=A)
        assert r.status_code == 202, r.text
        assert r.json()["delivery"]["watchlist_id"] == WL_NOHOOK and r.json()["delivery"]["error"].startswith("blocked")
        _no_secrets(r.text)
    finally:
        client.portal.call(db.watchlists.update_one, {"_id": WL_NOHOOK}, {"$set": {"webhook": None}})


def test_delete_hunter_cascade(client):
    db = app.state.db
    hid, wid = f"{HUNTER}-del", f"admin-test-wl-del-{RUN}"
    now = dt.datetime.now(dt.timezone.utc)
    client.portal.call(db.hunters.insert_one, {"_id": hid, "handle": hid, "api_key_hash": uuid.uuid4().hex,
                                               "api_key_prefix": "deadbeef", "created_at": now, "updated_at": now})
    client.portal.call(db.watchlists.insert_one, {"_id": wid, "owner_id": hid, "name": "x", "program_ids": [PID],
                                                  "feed_token": uuid.uuid4().hex, "active": True, "version": 1,
                                                  "created_at": now, "updated_at": now})
    assert client.delete(f"/api/v1/admin/hunters/{hid}", headers=A).status_code == 204
    assert client.portal.call(db.hunters.find_one, {"_id": hid}) is None
    assert client.portal.call(db.watchlists.find_one, {"_id": wid}) is None
    assert client.delete(f"/api/v1/admin/hunters/{hid}", headers=A).status_code == 404
    assert client.delete(f"/api/v1/admin/hunters/{hid}").status_code == 401


# ---------- deliveries / scope changes / infra ----------

def test_deliveries(client):
    r = client.get("/api/v1/admin/deliveries", headers=A, params={"watchlist_id": WL})
    assert r.status_code == 200
    d = r.json()
    codes = [x["status_code"] for x in d["items"] if x["hit_id"] == HIT]
    assert sorted(codes) == [204, 500]
    assert set(d["items"][0]) >= {"id", "watchlist_id", "watchlist_name", "hit_id", "attempt", "status_code",
                                  "error", "at"}
    assert d["items"][0]["watchlist_name"] == "with-hook"
    s = d["summary"]
    assert s["total_24h"] >= 2 and s["ok_24h"] >= 1 and s["failed_24h"] >= 1
    assert s["total_24h"] == s["ok_24h"] + s["failed_24h"]
    assert {"status_code": 500, "count": 1} in s["by_status"]
    _no_secrets(r.text)  # the error text that echoed the URL is scrubbed
    ok = client.get("/api/v1/admin/deliveries", headers=A, params={"watchlist_id": WL, "status": "ok"}).json()
    failed = client.get("/api/v1/admin/deliveries", headers=A, params={"watchlist_id": WL, "status": "failed"}).json()
    assert all(200 <= x["status_code"] < 300 for x in ok["items"])
    assert all(not (x["status_code"] and 200 <= x["status_code"] < 300) for x in failed["items"])
    assert client.get("/api/v1/admin/deliveries", headers=A, params={"status": "meh"}).status_code == 422
    assert client.get("/api/v1/admin/deliveries", headers=A, params={"limit": 501}).status_code == 422


def test_scope_changes(client):
    r = client.get("/api/v1/admin/scope-changes", headers=A, params={"program_id": PID, "change": "added"})
    assert r.status_code == 200
    items = r.json()["items"]
    assert len(items) == 1 and set(items[0]) == {"id", "program_id", "program_name", "platform", "change", "rule",
                                                 "at"}
    assert client.get("/api/v1/admin/scope-changes", headers=A,
                      params={"program_id": PID, "change": "removed"}).json()["items"] == []
    assert client.get("/api/v1/admin/scope-changes", headers=A, params={"change": "x"}).status_code == 422


def test_infra(client):
    r = client.get("/api/v1/admin/infra", headers=A)
    assert r.status_code == 200, r.text
    d = r.json()
    rd = d["redis"]
    assert {"version", "used_memory_human", "used_memory_peak_human", "maxmemory_human", "connected_clients",
            "keys_total", "keyspace_by_prefix", "sampled", "scope_version"} <= set(rd)
    assert set(rd["keyspace_by_prefix"]) == {"seen", "scope", "stats", "ratelimit", "throttle", "history", "verify", "other"}
    m = d["mongo"]
    names = {c["name"]: c for c in m["collections"]}
    assert m["version"] and {"hits", "programs", "watchlists"} <= set(names)
    ttl = {ix["name"]: ix for ix in names["hits"]["indexes"]}["ttl_detected_at"]
    assert ttl["ttl_seconds"] == 30 * 86400 and ttl["keys"] == {"detected_at": 1} and ttl["unique"] is False
    k = d["kafka"]
    if "error" not in k:
        assert {t["name"] for t in k["topics"]} >= {"ct.certs", "hits", "scope.changes"}
        assert all({"group", "topic", "lag_total"} == set(g) for g in k["groups"])


def test_xml_negotiation(client):
    r = client.get("/api/v1/admin/session", headers=A | {"Accept": "application/xml"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/xml")
    assert b"<session>" in r.content and b"<ok>true</ok>" in r.content
    r = client.get("/api/v1/admin/session", headers={"Accept": "application/xml"})
    assert r.status_code == 401 and b"<code>admin_unauthorized</code>" in r.content
    assert client.get("/api/v1/admin/session", headers=A | {"Accept": "text/csv"}).status_code == 406


def test_scope_sync_request(client, monkeypatch):
    sent = []

    async def fake_publish(channel, message):
        sent.append((channel, message))
        return 1

    monkeypatch.setattr(app.state.redis, "publish", fake_publish)
    r = client.post("/api/v1/admin/scope-sync", headers=A)
    assert r.status_code == 202 and r.json()["requested_at"]
    assert sent and sent[0][0] == "scope_sync.request"


def test_admin_ui_mount(client):
    r = client.get("/admin", follow_redirects=False)
    assert r.status_code in (307, 308) and r.headers["location"] == "/admin/"


# ---------- scope_sync listener ----------

async def test_scope_sync_serve_runs_on_request():
    r = rdb.client()
    channel, lock_key = f"test.scope_sync.request.{RUN}", f"test:scope_sync:lock:{RUN}"
    calls = []

    async def fake_sync():
        calls.append(1)
        return {}

    task = asyncio.create_task(scope_sync.serve(r, fake_sync, 3600, channel=channel, lock_key=lock_key))
    try:
        for _ in range(100):
            if calls and (await r.pubsub_numsub(channel))[0][1] == 1:
                break
            await asyncio.sleep(0.05)
        assert len(calls) == 1
        await r.publish(channel, "{}")
        for _ in range(100):
            if len(calls) == 2:
                break
            await asyncio.sleep(0.05)
        assert len(calls) == 2
        # a lock held elsewhere -> sync skipped, loop keeps running
        await r.set(lock_key, "someone-else", ex=30)
        await r.publish(channel, "{}")
        await asyncio.sleep(0.5)
        assert len(calls) == 2 and not task.done()
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        await r.delete(lock_key)
        await r.aclose()


async def test_scope_sync_guard_rejects_concurrent():
    r = rdb.client()
    lock_key = f"test:scope_sync:lock2:{RUN}"
    lock = asyncio.Lock()
    gate = asyncio.Event()

    async def slow():
        await gate.wait()
        return {"ok": True}

    try:
        first = asyncio.create_task(scope_sync.guarded(r, slow, lock, lock_key))
        await asyncio.sleep(0.1)
        with pytest.raises(scope_sync.SyncAlreadyRunning):
            await scope_sync.guarded(r, slow, lock, lock_key)
        with pytest.raises(scope_sync.SyncAlreadyRunning):  # other process
            await scope_sync.guarded(r, slow, asyncio.Lock(), lock_key)
        gate.set()
        assert await first == {"ok": True}
        assert await r.get(lock_key) is None
    finally:
        await r.delete(lock_key)
        await r.aclose()
