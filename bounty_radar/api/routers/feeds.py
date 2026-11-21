from __future__ import annotations

import secrets

from fastapi import APIRouter, Request
from fastapi.responses import Response

from bounty_radar.api.deps import API, ApiError, clean
from bounty_radar.config import settings
from bounty_radar.xml.atom import build_feed, hit_entry, scope_change_entry
from bounty_radar.xml.negotiation import ATOM

router = APIRouter(tags=["feeds"])
FEED_HEADERS = {"Cache-Control": "public, max-age=60"}
ATOM_RESP = {200: {"content": {ATOM: {}}}}


def _atom(body: bytes) -> Response:
    return Response(body, media_type=ATOM, headers=FEED_HEADERS)


def _base() -> str:
    return settings.public_base_url.rstrip("/")


@router.get("/feeds/programs/{pid}.atom", responses=ATOM_RESP, summary="Atom: hits + scope changes for a program")
async def program_feed(pid: str, request: Request):
    db = request.app.state.db
    prog = await db.programs.find_one({"_id": pid}, {"name": 1, "url": 1})
    if prog is None:
        raise ApiError(404, "not_found", f"Program {pid} not found")
    hits = await db.hits.find({"program_id": pid}).sort("detected_at", -1).limit(50).to_list(50)
    changes = await db.scope_changes.find({"program_id": pid}).sort("at", -1).limit(20).to_list(20)
    entries = [hit_entry(clean(h), _base()) for h in hits] + [scope_change_entry(clean(c) | {"id": str(c["_id"])})
                                                             for c in changes]
    entries.sort(key=lambda e: e["updated"], reverse=True)
    return _atom(build_feed(title=f"Bounty Radar: {prog['name']}", feed_id=f"tag:bountyradar,2026:program:{pid}",
                            self_url=f"{_base()}{API}/feeds/programs/{pid}.atom", alt_url=prog.get("url") or _base(),
                            subtitle="New in-scope hosts from Certificate Transparency logs", entries=entries))


@router.get("/feeds/watchlists/{wid}.atom", responses=ATOM_RESP, summary="Atom: a hunter's personal feed (?token=)")
async def watchlist_feed(wid: str, request: Request, token: str = ""):
    db = request.app.state.db
    wl = await db.watchlists.find_one({"_id": wid})
    if wl is None or not token or not secrets.compare_digest(token, wl["feed_token"]):
        raise ApiError(404 if wl is None else 401, "not_found" if wl is None else "invalid_token",
                       "Watchlist not found" if wl is None else "Invalid feed token")
    from bounty_radar.api.routers.watchlists import _watchlist_hit_query
    hits = await db.hits.find(_watchlist_hit_query(wl)).sort("detected_at", -1).limit(50).to_list(50)
    entries = [hit_entry(clean(h), _base()) for h in hits]
    return _atom(build_feed(title=f"Bounty Radar watchlist: {wl['name']}", feed_id=f"tag:bountyradar,2026:watchlist:{wid}",
                            self_url=f"{_base()}{API}/feeds/watchlists/{wid}.atom", alt_url=_base(), entries=entries))


@router.get("/feeds/scope-changes.atom", responses=ATOM_RESP, summary="Atom: all scope changes")
async def scope_changes_feed(request: Request):
    docs = await request.app.state.db.scope_changes.find().sort("at", -1).limit(100).to_list(100)
    entries = [scope_change_entry(clean(c) | {"id": str(c["_id"])}) for c in docs]
    return _atom(build_feed(title="Bounty Radar: scope changes", feed_id="tag:bountyradar,2026:scope-changes",
                            self_url=f"{_base()}{API}/feeds/scope-changes.atom", alt_url=_base(),
                            subtitle="New and removed scope rules on public bug bounty programs", entries=entries))
