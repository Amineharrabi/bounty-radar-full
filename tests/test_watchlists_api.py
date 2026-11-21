"""Integration tests against real MongoDB + Redis (docker compose). Skipped if they are not reachable."""
import socket
import uuid

import pytest
from fastapi.testclient import TestClient

from bounty_radar.api.main import app


def _up(port):
    try:
        socket.create_connection(("localhost", port), timeout=0.5).close()
        return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(not (_up(27017) and _up(6379)), reason="needs MongoDB and Redis (docker compose up)")
WEBHOOK = "https://discord.com/api/webhooks/0/test"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        db = app.state.db
        c.portal.call(lambda: db.programs.update_one(
            {"_id": "test:prog"}, {"$set": {"name": "Test program", "platform": "hackerone", "active": True,
                                           "offers_bounty": True, "url": "https://example.com",
                                           "rules_in": [], "rules_out": []}}, upsert=True))
        yield c


@pytest.fixture(scope="module")
def hunter(client):
    r = client.post("/api/v1/hunters", json={"handle": f"t-{uuid.uuid4().hex[:10]}"})
    assert r.status_code == 201 and r.headers["location"] == "/api/v1/hunters/me"
    key = r.json()["api_key"]
    yield {"X-API-Key": key, "handle": r.json()["handle"]}
    client.delete("/api/v1/hunters/me", headers={"X-API-Key": key})


def H(h):
    return {"X-API-Key": h["X-API-Key"]}


BODY = {"name": "wl", "program_ids": ["test:prog"], "keywords": ["Staging"], "min_score": 40,
        "webhook": {"url": WEBHOOK, "format": "discord"}}


def test_hunter_conflict_and_auth(client, hunter):
    assert client.post("/api/v1/hunters", json={"handle": hunter["handle"]}).status_code == 409
    assert client.get("/api/v1/hunters/me", headers={"X-API-Key": "br_x_y"}).status_code == 401
    assert client.get("/api/v1/hunters/me", headers=H(hunter)).json()["handle"] == hunter["handle"]


def test_watchlist_crud_semantics(client, hunter):
    r = client.post("/api/v1/watchlists", json=BODY, headers=H(hunter))
    assert r.status_code == 201, r.text
    wid = r.json()["id"]
    assert r.headers["location"] == f"/api/v1/watchlists/{wid}"
    assert r.json()["webhook"]["secret"] and r.json()["keywords"] == ["staging"]
    etag = r.headers["etag"]

    assert client.post("/api/v1/watchlists", json=BODY, headers=H(hunter)).status_code == 409
    assert client.post("/api/v1/watchlists", json=BODY | {"name": "x", "program_ids": ["nope:nope"]},
                       headers=H(hunter)).status_code == 422
    assert client.post("/api/v1/watchlists", json={"name": "x"}, headers=H(hunter)).status_code == 422
    assert client.post("/api/v1/watchlists", content=b"{bad", headers=H(hunter) | {
        "Content-Type": "application/json"}).status_code == 400
    assert client.post("/api/v1/watchlists", json=BODY | {"name": "ssrf", "webhook": {"url": "https://127.0.0.1/x"}},
                       headers=H(hunter)).status_code == 422

    r = client.get(f"/api/v1/watchlists/{wid}", headers=H(hunter) | {"If-None-Match": etag})
    assert r.status_code == 304

    put = BODY | {"min_score": 60}
    r1 = client.put(f"/api/v1/watchlists/{wid}", json=put, headers=H(hunter))
    r2 = client.put(f"/api/v1/watchlists/{wid}", json=put, headers=H(hunter))
    assert r1.status_code == r2.status_code == 200 and r1.json() == r2.json()  # idempotent
    assert client.put(f"/api/v1/watchlists/{wid}", json=put, headers=H(hunter) | {"If-Match": etag}).status_code == 412

    r = client.patch(f"/api/v1/watchlists/{wid}", json={"active": False}, headers=H(hunter))
    assert r.status_code == 200 and r.json()["active"] is False and r.json()["min_score"] == 60

    r = client.get(f"/api/v1/watchlists/{wid}", headers=H(hunter) | {"Accept": "application/xml"})
    assert r.status_code == 200 and b'<watchlist id="' in r.content

    r = client.get(f"/api/v1/watchlists/{wid}/export", headers=H(hunter))
    assert r.status_code == 200 and b"<watchlist" in r.content

    assert client.delete(f"/api/v1/watchlists/{wid}", headers=H(hunter)).status_code == 204
    assert client.delete(f"/api/v1/watchlists/{wid}", headers=H(hunter)).status_code == 404
    assert client.get(f"/api/v1/watchlists/{wid}", headers=H(hunter)).status_code == 404


def test_xml_bodies(client, hunter):
    xml = b"""<watchlist><name>xml-wl</name><program_ids><program_id>test:prog</program_id></program_ids>
    <min_score>10</min_score></watchlist>"""
    hx = H(hunter) | {"Content-Type": "application/xml", "Accept": "application/xml"}
    r = client.post("/api/v1/watchlists", content=xml, headers=hx)
    assert r.status_code == 201, r.text
    assert client.post("/api/v1/watchlists", content=b"<watchlist><name>", headers=hx).status_code == 400
    assert client.post("/api/v1/watchlists", content=b"<watchlist><nom>x</nom></watchlist>", headers=hx).status_code == 422
    bulk = b"""<watchlists><watchlist><name>b1</name><platforms><platform>hackerone</platform></platforms></watchlist>
    <watchlist><name>b2</name></watchlist></watchlists>"""
    r = client.post("/api/v1/watchlists/import", content=bulk, headers=H(hunter) | {"Content-Type": "application/xml"})
    assert r.status_code == 201 and len(r.json()["created"]) == 1 and len(r.json()["errors"]) == 1


def test_other_hunter_gets_403(client, hunter):
    wid = client.post("/api/v1/watchlists", json=BODY | {"name": "mine"}, headers=H(hunter)).json()["id"]
    other = client.post("/api/v1/hunters", json={"handle": f"o-{uuid.uuid4().hex[:10]}"}).json()["api_key"]
    try:
        assert client.get(f"/api/v1/watchlists/{wid}", headers={"X-API-Key": other}).status_code == 403
    finally:
        client.delete("/api/v1/hunters/me", headers={"X-API-Key": other})
