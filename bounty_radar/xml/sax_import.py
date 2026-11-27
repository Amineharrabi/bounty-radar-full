"""Bulk watchlist import with SAX: streaming events, no tree built in memory (README §7)."""
from __future__ import annotations

from xml.sax import SAXParseException
from xml.sax.handler import ContentHandler

from defusedxml import DefusedXmlException
from defusedxml.sax import parseString

from bounty_radar.xml.dom_parser import XmlBodyError

MAX_ITEMS = 10_000
_LIST_ITEMS = {"program_id": "program_ids", "platform": "platforms", "keyword": "keywords"}


class WatchlistSaxHandler(ContentHandler):
    """startElement / characters / endElement state machine; emits one dict per <watchlist>."""

    def __init__(self, on_item):
        super().__init__()
        self.on_item = on_item
        self.stack: list[str] = []
        self.buf: list[str] = []
        self.cur: dict | None = None
        self.count = 0
        self.root: str | None = None

    def startElement(self, name, attrs):
        if self.root is None:
            self.root = name
            if name not in ("watchlists", "watchlist"):
                raise XmlBodyError(422, "invalid_root", "root element must be <watchlists>")
        self.stack.append(name)
        self.buf = []
        if name == "watchlist":
            self.count += 1
            if self.count > MAX_ITEMS:
                raise XmlBodyError(422, "too_many_items", f"at most {MAX_ITEMS} watchlists per import")
            self.cur = {}
        elif name == "webhook" and self.cur is not None:
            self.cur["webhook"] = {}

    def characters(self, content):
        self.buf.append(content)

    def endElement(self, name):
        text = "".join(self.buf).strip()
        self.buf = []
        self.stack.pop()
        parent = self.stack[-1] if self.stack else None
        cur = self.cur
        if cur is None:
            return
        if name == "watchlist":
            self.on_item(cur)
            self.cur = None
        elif name in _LIST_ITEMS:
            cur.setdefault(_LIST_ITEMS[name], []).append(text)
        elif name in _LIST_ITEMS.values():
            cur.setdefault(name, [])
        elif parent == "webhook" and name in ("url", "format"):
            cur["webhook"][name] = text
        elif name in ("include_scope_changes", "include_unverified", "active"):
            cur[name] = text.lower() in ("true", "1")
        elif name == "min_score":
            cur[name] = int(text) if text.lstrip("-").isdigit() else text
        elif name == "name":
            cur[name] = text


def parse_bulk(body: bytes, on_item) -> int:
    handler = WatchlistSaxHandler(on_item)
    try:
        parseString(body, handler)
    except DefusedXmlException as e:
        raise XmlBodyError(400, "forbidden_xml", f"XML rejected by defusedxml: {type(e).__name__}") from e
    except SAXParseException as e:
        raise XmlBodyError(400, "malformed_xml", f"XML is not well-formed: {e}") from e
    return handler.count
