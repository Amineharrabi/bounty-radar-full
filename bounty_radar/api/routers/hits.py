from __future__ import annotations

import datetime as dt
import re

from fastapi import APIRouter, Depends, Query, Request
from sse_starlette.sse import EventSourceResponse

from bounty_radar.api.deps import ApiError, clean, current_hunter, paginate_hits, render
from bounty_radar.api.sse import hit_event_stream

router = APIRouter(tags=["hits"])


@router.get("/hits", summary="Search hits (cursor pagination, requires a key)")
async def list_hits(request: Request, hunter=Depends(current_hunter), program_id: str | None = None,
                    platform: str | None = None, min_score: int = Query(0, ge=0, le=100), q: str | None = None,
                    since: dt.datetime | None = None, type: str | None = Query(None, pattern="^(host|wildcard_namespace)$"),
                    novelty: str | None = Query(None, pattern="^(new|unverified)$"),
                    cursor: str | None = None, limit: int = Query(50, ge=1, le=200)):
    query: dict = {}
    if program_id:
        query["program_id"] = program_id
    if platform:
        query["platform"] = platform
    if min_score:
        query["score"] = {"$gte": min_score}
    if q:
        query["host"] = {"$regex": re.escape(q.lower())}
    if since:
        query["detected_at"] = {"$gte": since if since.tzinfo else since.replace(tzinfo=dt.timezone.utc)}
    if type:
        query["type"] = type
    if novelty:
        query["novelty"] = novelty
    return await paginate_hits(request, query, limit, cursor)


@router.get("/hits/stream", summary="SSE: global live firehose of hits (public)")
async def hits_stream(request: Request, min_score: int = Query(0, ge=0, le=100), platform: str | None = None):
    def keep(h: dict) -> bool:
        return h.get("score", 0) >= min_score and (not platform or h.get("platform") == platform)

    return EventSourceResponse(hit_event_stream(request, keep), ping=15,
                               headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.get("/hits/{hit_id}", summary="Single hit")
async def get_hit(hit_id: str, request: Request, hunter=Depends(current_hunter)):
    doc = await request.app.state.db.hits.find_one({"_id": hit_id})
    if doc is None:
        raise ApiError(404, "not_found", f"Hit {hit_id} not found")
    return render(request, clean(doc), root="hit")
