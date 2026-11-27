"""XML request bodies: well-formedness (defusedxml DOM) -> 400, XSD validity (lxml) -> 422, DOM walk -> dict."""
from __future__ import annotations

from pathlib import Path
from xml.dom import Node
from xml.parsers.expat import ExpatError

from defusedxml import DefusedXmlException
from defusedxml.minidom import parseString
from lxml import etree

SCHEMA_PATH = Path(__file__).parent / "schemas" / "watchlist.xsd"
_schema: etree.XMLSchema | None = None


class XmlBodyError(Exception):
    def __init__(self, status: int, code: str, message: str, details=None):
        super().__init__(message)
        self.status, self.code, self.message, self.details = status, code, message, details


def schema() -> etree.XMLSchema:
    global _schema
    if _schema is None:
        _schema = etree.XMLSchema(etree.parse(str(SCHEMA_PATH)))
    return _schema


def parse_dom(body: bytes):
    """defusedxml forbids entity declarations (billion laughs) and external entities (XXE)."""
    try:
        return parseString(body)
    except DefusedXmlException as e:
        raise XmlBodyError(400, "forbidden_xml", f"XML rejected by defusedxml: {type(e).__name__}") from e
    except (ExpatError, ValueError, UnicodeDecodeError) as e:
        raise XmlBodyError(400, "malformed_xml", f"XML is not well-formed: {e}") from e


def validate_xsd(body: bytes) -> None:
    # Only reached after defusedxml accepted the document; parser hardened anyway.
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    doc = etree.fromstring(body, parser=parser)
    s = schema()
    if not s.validate(doc):
        errors = [f"line {e.line}: {e.message}" for e in s.error_log]
        raise XmlBodyError(422, "xsd_validation_failed", "XML body is not valid against watchlist.xsd", errors)


def _children(el):
    return [c for c in el.childNodes if c.nodeType == Node.ELEMENT_NODE]


def _text(el) -> str:
    return "".join(c.data for c in el.childNodes if c.nodeType in (Node.TEXT_NODE, Node.CDATA_SECTION_NODE)).strip()


def _bool(s: str) -> bool:
    return s.strip().lower() in ("true", "1")


LIST_FIELDS = {"program_ids": "program_id", "platforms": "platform", "keywords": "keyword"}


def watchlist_element_to_dict(el) -> dict:
    """DOM tree walking (childNodes / tagName / getElementsByTagName) -> plain dict for pydantic."""
    out: dict = {}
    for c in _children(el):
        tag = c.tagName
        if tag in LIST_FIELDS:
            out[tag] = [_text(x) for x in c.getElementsByTagName(LIST_FIELDS[tag])]
        elif tag == "webhook":
            wh = {}
            for w in _children(c):
                wh[w.tagName] = _text(w)
            out["webhook"] = wh
        elif tag in ("include_scope_changes", "include_unverified", "active"):
            out[tag] = _bool(_text(c))
        elif tag == "min_score":
            t = _text(c)
            out[tag] = int(t) if t.lstrip("-").isdigit() else t
        else:
            out[tag] = _text(c)
    return out


def parse_watchlist_xml(body: bytes, *, validate: bool = True) -> dict:
    doc = parse_dom(body)
    root = doc.documentElement
    if root.tagName != "watchlist":
        raise XmlBodyError(422, "xsd_validation_failed", "root element must be <watchlist>")
    if validate:
        validate_xsd(body)
    return watchlist_element_to_dict(root)


def watchlist_export_xml(wl: dict) -> bytes:
    """Build an XSD-valid <watchlist> (input fields only) with the DOM API."""
    from xml.dom.minidom import Document

    doc = Document()
    root = doc.createElement("watchlist")
    root.setAttribute("id", wl["id"])
    doc.appendChild(root)

    def add(parent, tag, text):
        e = doc.createElement(tag)
        e.appendChild(doc.createTextNode(text))
        parent.appendChild(e)
        return e

    add(root, "name", wl["name"])
    for tag, item in LIST_FIELDS.items():
        wrap = doc.createElement(tag)
        for v in wl.get(tag) or []:
            add(wrap, item, v)
        root.appendChild(wrap)
    add(root, "min_score", str(wl.get("min_score", 0)))
    add(root, "include_scope_changes", "true" if wl.get("include_scope_changes") else "false")
    add(root, "include_unverified", "true" if wl.get("include_unverified") else "false")
    if wl.get("webhook"):
        wh = doc.createElement("webhook")
        add(wh, "url", wl["webhook"]["url"])
        add(wh, "format", wl["webhook"].get("format", "generic"))
        root.appendChild(wh)
    add(root, "active", "true" if wl.get("active", True) else "false")
    return doc.toprettyxml(indent="  ", encoding="utf-8")
