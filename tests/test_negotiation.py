import datetime as dt
import xml.etree.ElementTree as ET

import pytest
from fastapi.testclient import TestClient

from bounty_radar.api.main import app
from bounty_radar.xml.negotiation import JSON, XML, choose, singular, to_xml


@pytest.mark.parametrize("accept,expected", [
    (None, JSON),
    ("", JSON),
    ("*/*", JSON),
    ("application/json", JSON),
    ("application/xml", XML),
    ("text/xml", XML),
    ("application/xml;q=0.9, application/json;q=0.5", XML),
    ("application/json;q=0.1, application/xml", XML),
    ("text/html, */*;q=0.8", JSON),
    ("text/csv", None),
    ("application/json;q=0", None),
])
def test_choose(accept, expected):
    assert choose(accept) == expected


def test_singular():
    assert [singular(k) for k in ("program_ids", "keywords", "rules_in", "entries", "data")] == \
        ["program_id", "keyword", "rule", "entry", "item"]


def test_to_xml_mapping_rules():
    data = {"id": "w1", "name": "n", "program_ids": ["a", "b"], "webhook": None, "active": True,
            "at": dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc), "nested": {"x": 1}, "bad key": 2}
    root = ET.fromstring(to_xml(data, "watchlist"))
    assert root.tag == "watchlist" and root.get("id") == "w1"
    assert [e.text for e in root.find("program_ids")] == ["a", "b"]
    assert root.find("webhook") is None  # null -> absent
    assert root.findtext("active") == "true"
    assert root.findtext("at").startswith("2026-01-01T00:00:00")
    assert root.find("nested").findtext("x") == "1"
    assert root.find("entry").get("key") == "bad key"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def test_about_json_and_xml(client):
    r = client.get("/api/v1/about")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert r.json()["name"] == "Bounty Radar"
    r = client.get("/api/v1/about", headers={"Accept": "application/xml"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/xml")
    assert ET.fromstring(r.content).tag == "about"


def test_406(client):
    r = client.get("/api/v1/about", headers={"Accept": "text/csv"})
    assert r.status_code == 406 and r.json()["error"]["code"] == "not_acceptable"


def test_xml_errors(client):
    r = client.get("/api/v1/nope", headers={"Accept": "application/xml"})
    assert r.status_code == 404
    root = ET.fromstring(r.content)
    assert root.tag == "error" and root.findtext("code") == "not_found"


def test_401_without_key(client):
    r = client.get("/api/v1/hunters/me")
    assert r.status_code == 401 and r.json()["error"]["code"] == "missing_api_key"


def test_415(client):
    r = client.post("/api/v1/hunters", content=b"handle=x", headers={"Content-Type": "text/plain"})
    assert r.status_code == 415
