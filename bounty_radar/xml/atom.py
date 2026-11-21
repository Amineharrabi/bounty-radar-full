"""Atom 1.0 feeds built by hand with the DOM API (createElementNS)."""
from __future__ import annotations

import datetime as dt
import uuid
from xml.dom.minidom import Document

ATOM_NS = "http://www.w3.org/2005/Atom"


def _iso(t: dt.datetime | None) -> str:
    t = t or dt.datetime.now(dt.timezone.utc)
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def build_feed(*, title: str, feed_id: str, self_url: str, alt_url: str, entries: list[dict],
               subtitle: str | None = None) -> bytes:
    doc = Document()
    feed = doc.createElementNS(ATOM_NS, "feed")
    feed.setAttribute("xmlns", ATOM_NS)
    doc.appendChild(feed)

    def el(parent, tag, text=None, **attrs):
        e = doc.createElementNS(ATOM_NS, tag)
        for k, v in attrs.items():
            e.setAttribute(k, v)
        if text is not None:
            e.appendChild(doc.createTextNode(text))
        parent.appendChild(e)
        return e

    el(feed, "title", title)
    if subtitle:
        el(feed, "subtitle", subtitle)
    el(feed, "id", feed_id)
    el(feed, "updated", _iso(max((e["updated"] for e in entries), default=None)))
    el(feed, "link", rel="self", href=self_url, type="application/atom+xml")
    el(feed, "link", rel="alternate", href=alt_url)
    author = el(feed, "author")
    el(author, "name", "Bounty Radar")
    el(feed, "generator", "Bounty Radar")
    for e in entries:
        entry = el(feed, "entry")
        el(entry, "title", e["title"])
        el(entry, "id", e["id"])
        el(entry, "updated", _iso(e["updated"]))
        if e.get("link"):
            el(entry, "link", rel="alternate", href=e["link"])
        for c in e.get("categories", []):
            el(entry, "category", term=c)
        el(entry, "summary", e.get("summary", ""), type="text")
    return doc.toxml(encoding="utf-8")


def hit_entry(h: dict, base: str) -> dict:
    try:
        eid = uuid.UUID(h["id"]).urn
    except (ValueError, KeyError):
        eid = f"tag:bountyradar,2026:hit:{h.get('id')}"
    kind = "namespace" if h.get("type") == "wildcard_namespace" else "host"
    return {
        "id": eid,
        "title": f"New in-scope {kind}: {h['host']} ({h.get('program_name') or h['program_id']})",
        "updated": h.get("detected_at"),
        "link": h.get("program_url") or f"{base}/api/v1/hits/{h['id']}",
        "categories": [h.get("platform", ""), f"score-{h.get('score', 0)}"],
        "summary": f"{h['host']} matched {h['matched_rule']['kind']} rule {h['matched_rule']['raw']} "
                   f"(score {h.get('score')}: {'; '.join(h.get('score_reasons', []))}). "
                   f"Certificate from {h.get('cert', {}).get('issuer')} via {h.get('cert', {}).get('log')}. "
                   "Check the program policy before testing.",
    }


def scope_change_entry(c: dict) -> dict:
    return {
        "id": f"tag:bountyradar,2026:scope-change:{c['id']}",
        "title": f"Scope {c['change']}: {c['rule']['pattern']} ({c.get('program_name') or c['program_id']})",
        "updated": c.get("at"),
        "link": c.get("program_url"),
        "categories": [c.get("platform", ""), f"scope-{c['change']}"],
        "summary": f"{c['change'].capitalize()} {c['rule']['kind']} rule '{c['rule']['raw']}' on {c['program_id']}.",
    }
