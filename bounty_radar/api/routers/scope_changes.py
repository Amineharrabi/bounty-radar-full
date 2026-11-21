from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Query, Request

from bounty_radar.api.deps import clean, render

router = APIRouter(tags=["programs"])


@router.get("/scope-changes", summary="Scope expansions/reductions across all platforms")
async def list_scope_changes(request: Request, since: dt.datetime | None = None, platform: str | None = None,
                             change: str | None = Query(None, pattern="^(added|removed)$"),
                             limit: int = Query(100, ge=1, le=500)):
    q: dict = {}
    if since:
        q["at"] = {"$gte": since if since.tzinfo else since.replace(tzinfo=dt.timezone.utc)}
    if platform:
        q["platform"] = platform
    if change:
        q["change"] = change
    docs = await request.app.state.db.scope_changes.find(q).sort("at", -1).limit(limit).to_list(limit)
    return render(request, {"items": [clean(d) | {"id": str(d["_id"])} for d in docs]}, root="scope_changes")
