from pathlib import Path

import pytest
from lxml import etree

from bounty_radar.models import WatchlistIn
from bounty_radar.xml.dom_parser import XmlBodyError, parse_watchlist_xml, schema, watchlist_export_xml
from bounty_radar.xml.sax_import import parse_bulk

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_dom_parse_valid_sample():
    d = parse_watchlist_xml((SAMPLES / "watchlist.xml").read_bytes())
    wl = WatchlistIn.model_validate(d)
    assert wl.name == "fintech-high-value"
    assert wl.program_ids and wl.platforms == ["hackerone"]
    assert wl.keywords == ["staging", "admin"] and wl.min_score == 50
    assert wl.webhook.format == "discord" and wl.include_scope_changes is True


def test_malformed_is_400():
    with pytest.raises(XmlBodyError) as e:
        parse_watchlist_xml(b"<watchlist><name>x</watchlist>")
    assert e.value.status == 400 and e.value.code == "malformed_xml"


def test_xsd_invalid_is_422():
    body = b"<watchlist><name>x</name><min_score>500</min_score><colour>red</colour></watchlist>"
    with pytest.raises(XmlBodyError) as e:
        parse_watchlist_xml(body)
    assert e.value.status == 422 and e.value.details


def test_billion_laughs_rejected_dom_and_sax():
    body = (SAMPLES / "billion_laughs.xml").read_bytes()
    with pytest.raises(XmlBodyError) as e:
        parse_watchlist_xml(body)
    assert e.value.status == 400 and e.value.code == "forbidden_xml"
    with pytest.raises(XmlBodyError) as e:
        parse_bulk(body, lambda _: None)
    assert e.value.status == 400


def test_xxe_rejected():
    body = b'<?xml version="1.0"?><!DOCTYPE w [<!ENTITY x SYSTEM "file:///etc/passwd">]><watchlist><name>&x;</name></watchlist>'
    with pytest.raises(XmlBodyError) as e:
        parse_watchlist_xml(body)
    assert e.value.status == 400


def test_sax_bulk_import():
    items = []
    n = parse_bulk((SAMPLES / "watchlists_bulk.xml").read_bytes(), items.append)
    assert n == len(items) == 3
    models = [WatchlistIn.model_validate(i) for i in items]
    assert models[0].platforms == ["hackerone"] and models[1].webhook.format == "slack"
    assert models[2].keywords == ["jenkins", "grafana", "kibana"]


def test_bulk_file_valid_against_xsd():
    doc = etree.parse(str(SAMPLES / "watchlists_bulk.xml"))
    assert schema().validate(doc), schema().error_log


def test_export_roundtrip_validates():
    wl = {"id": "abc", "name": "n", "program_ids": ["hackerone:x"], "platforms": ["bugcrowd"], "keywords": ["dev"],
          "min_score": 10, "include_scope_changes": False, "active": True,
          "webhook": {"url": "https://example.com/hook", "format": "generic"}}
    xml = watchlist_export_xml(wl)
    assert schema().validate(etree.fromstring(xml))
    back = WatchlistIn.model_validate(parse_watchlist_xml(xml))
    assert back.program_ids == ["hackerone:x"] and back.webhook.url == "https://example.com/hook"
