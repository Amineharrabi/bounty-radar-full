from __future__ import annotations

import math

from fastapi import APIRouter, Query, Request
from fastapi.responses import Response

from bounty_radar.api.deps import (ApiError, clean, etag_of, link_header, not_modified, paginate_hits, render,
                                   url_with)
from bounty_radar.scope.platforms import PLATFORMS
from bounty_radar.util import utcnow

router = APIRouter(tags=["programs"])
LIST_PROJECTION = {"rules_in": 0, "rules_out": 0}


@router.get("/programs", summary="List programs (page/size, Link headers)")
async def list_programs(request: Request, platform: str | None = None, q: str | None = None,
                        bounty: bool | None = None, active: bool | None = None,
                        page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200)):
    query: dict = {}
    if platform:
        if platform not in PLATFORMS:
            raise ApiError(422, "validation_failed", f"platform must be one of {', '.join(PLATFORMS)}")
        query["platform"] = platform
    if q:
        query["$text"] = {"$search": q}
    if bounty is not None:
        query["offers_bounty"] = bounty
    if active is not None:
        query["active"] = active
    db = request.app.state.db
    total = await db.programs.count_documents(query)
    docs = await db.programs.find(query, LIST_PROJECTION).sort("_id", 1).skip((page - 1) * size).limit(size).to_list(size)
    pages = max(1, math.ceil(total / size))
    links = {"first": url_with(request, page=1), "last": url_with(request, page=pages)}
    if page < pages:
        links["next"] = url_with(request, page=page + 1)
    if page > 1:
        links["prev"] = url_with(request, page=page - 1)
    items = [clean(d) for d in docs]
    return render(request, {"items": items, "page": page, "size": size, "total": total, "pages": pages},
                  root="programs", headers={"Link": link_header(links)})


@router.get("/programs/hot", summary="Leaderboard: programs with the most new hosts on a day")
async def hot_programs(request: Request, date: str | None = Query(None, pattern=r"^\d{8}$|^\d{4}-\d{2}-\d{2}$"),
                       limit: int = Query(20, ge=1, le=100)):
    day = (date or utcnow().strftime("%Y%m%d")).replace("-", "")
    rows = await request.app.state.redis.zrevrange(f"stats:hot_programs:{day}", 0, limit - 1, withscores=True)
    names = {}
    if rows:
        async for p in request.app.state.db.programs.find({"_id": {"$in": [r[0] for r in rows]}},
                                                          {"name": 1, "platform": 1, "url": 1}):
            names[p["_id"]] = p
    items = [{"program_id": pid, "name": names.get(pid, {}).get("name"), "platform": names.get(pid, {}).get("platform"),
              "url": names.get(pid, {}).get("url"), "new_hosts": int(score)} for pid, score in rows]
    return render(request, {"date": day, "items": items}, root="hot_programs")


async def _program(request: Request, pid: str) -> dict:
    doc = await request.app.state.db.programs.find_one({"_id": pid})
    if doc is None:
        raise ApiError(404, "not_found", f"Program {pid} not found")
    return doc


@router.get("/programs/{pid}", summary="Program details + normalized rules + stats (ETag / 304)")
async def get_program(pid: str, request: Request):
    data = clean(await _program(request, pid))
    tag = etag_of(data)
    if not_modified(request, tag):
        return Response(status_code=304, headers={"ETag": tag})
    return render(request, data, root="program", headers={"ETag": tag, "Cache-Control": "public, max-age=60"})


@router.get("/programs/{pid}/hits", summary="Hits for a program")
async def program_hits(pid: str, request: Request, cursor: str | None = None, limit: int = Query(50, ge=1, le=200)):
    await _program(request, pid)
    return await paginate_hits(request, {"program_id": pid}, limit, cursor)


@router.get("/programs/{pid}/scope-changes", summary="Scope history of a program")
async def program_scope_changes(pid: str, request: Request, limit: int = Query(100, ge=1, le=500)):
    await _program(request, pid)
    docs = await request.app.state.db.scope_changes.find({"program_id": pid}).sort("at", -1).limit(limit).to_list(limit)
    return render(request, {"items": [clean(d) | {"id": str(d["_id"])} for d in docs]}, root="scope_changes")
