"""Content negotiation (Accept -> JSON or XML) and the JSON <-> XML mapping rules.

Mapping rules (documented for the report):
  * the root element is named after the resource (watchlist, program, hit, error, ...);
  * a JSON object -> child elements, one per key;
  * an "id" scalar -> an `id` attribute on the element;
  * a JSON list -> a wrapper element named after the key, containing one repeated child per item,
    named with the singular form (program_ids -> program_id, keywords -> keyword, ...);
  * null -> the element is absent; booleans -> true/false; datetimes -> ISO 8601;
  * keys that are not valid XML names -> <entry key="...">.
"""
from __future__ import annotations

import datetime as dt
import re
import xml.etree.ElementTree as ET

import orjson

JSON = "application/json"
XML = "application/xml"
ATOM = "application/atom+xml"

_NAME_OK = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_SINGULAR_SPECIAL = {"rules_in": "rule", "rules_out": "rule", "items": "item", "data": "item",
                     "series": "point", "children": "child", "addresses": "address", "statuses": "status"}


def parse_accept(header: str | None) -> list[tuple[str, float]]:
    out = []
    for i, part in enumerate((header or "").split(",")):
        bits = [b.strip() for b in part.split(";")]
        if not bits[0]:
            continue
        q = 1.0
        for b in bits[1:]:
            if b.startswith("q="):
                try:
                    q = float(b[2:])
                except ValueError:
                    q = 0.0
        out.append((bits[0].lower(), q, -i))
    out.sort(key=lambda t: (t[1], t[2]), reverse=True)
    return [(m, q) for m, q, _ in out]


def choose(accept: str | None, offers: tuple[str, ...] = (JSON, XML)) -> str | None:
    """Pick the best media type we can produce, or None (-> 406)."""
    if not accept or not accept.strip():
        return offers[0]
    for media, q in parse_accept(accept):
        if q <= 0:
            continue
        if media in ("*/*", "application/*"):
            return offers[0]
        if media == "text/xml" and XML in offers:
            return XML
        if media == "text/*" and XML in offers:
            return XML
        if media in offers:
            return media
    return None


def singular(key: str) -> str:
    if key in _SINGULAR_SPECIAL:
        return _SINGULAR_SPECIAL[key]
    if key.endswith("ies"):
        return key[:-3] + "y"
    if key.endswith("s") and len(key) > 1:
        return key[:-1]
    return "item"


def _scalar(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, dt.datetime):
        return v.isoformat()
    return str(v)


def _child(parent: ET.Element, key: str) -> ET.Element:
    if _NAME_OK.match(key) and not key.lower().startswith("xml"):
        return ET.SubElement(parent, key)
    el = ET.SubElement(parent, "entry")
    el.set("key", key)
    return el


def _build(parent: ET.Element, key: str, value) -> None:
    if value is None:
        return
    if isinstance(value, dict):
        _fill(_child(parent, key), value)
    elif isinstance(value, (list, tuple)):
        wrapper = _child(parent, key)
        item = singular(key)
        for v in value:
            _build(wrapper, item, v)
    else:
        _child(parent, key).text = _scalar(value)


def _fill(el: ET.Element, d: dict) -> None:
    for k, v in d.items():
        if k == "id" and v is not None and not isinstance(v, (dict, list)):
            el.set("id", _scalar(v))
        else:
            _build(el, k, v)


def to_xml(data, root: str = "response") -> bytes:
    if isinstance(data, (list, tuple)):
        el = ET.Element(root)
        for v in data:
            _build(el, singular(root), v)
    elif isinstance(data, dict):
        el = ET.Element(root)
        _fill(el, data)
    else:
        el = ET.Element(root)
        el.text = _scalar(data)
    ET.indent(el)
    return ET.tostring(el, encoding="utf-8", xml_declaration=True)


def to_json(data) -> bytes:
    return orjson.dumps(data, option=orjson.OPT_NON_STR_KEYS)
