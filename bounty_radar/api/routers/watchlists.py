from __future__ import annotations

import re
import secrets
import uuid

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from pydantic import ValidationError
from pymongo.errors import DuplicateKeyError
from sse_starlette.sse import EventSourceResponse

from bounty_radar.api.deps import (API, ApiError, check_if_match, clean, current_hunter, not_modified,
                                   paginate_hits, parse_body, render)
from bounty_radar.api.openapi import body_doc, xml_body_doc
from bounty_radar.api.sse import hit_event_stream
from bounty_radar.config import settings
from bounty_radar.models import WatchlistIn, WatchlistPatch
from bounty_radar.pipeline.notifier import watchlist_matches
from bounty_radar.security import UnsafeWebhook, check_webhook_url, hash_key
from bounty_radar.util import utcnow
from bounty_radar.webhooks import deliver
from bounty_radar.xml.dom_parser import XmlBodyError, watchlist_export_xml
from bounty_radar.xml.sax_import import parse_bulk

router = APIRouter(tags=["watchlists"])

XML_EXAMPLE = """<watchlist>
  <name>fintech-high-value</name>
  <program_ids><program_id>hackerone:verisk_vdp</program_id></program_ids>
  <platforms><platform>hackerone</platform></platforms>
  <keywords><keyword>staging</keyword><keyword>admin</keyword></keywords>
  <min_score>50</min_score>
  <include_scope_changes>true</include_scope_changes>
  <webhook><url>https://discord.com/api/webhooks/123/abc</url><format>discord</format></webhook>
  <active>true</active>
</watchlist>"""


def etag(wl: dict) -> str:
    return f'"{wl["_id"][:12]}-v{wl["version"]}"'


def wl_out(wl: dict, *, with_secret: bool = False) -> dict:
    out = clean(wl, drop=("owner_id",))
    if wl.get("webhook"):
        out["webhook"] = {"url": wl["webhook"]["url"], "format": wl["webhook"]["format"]}
        if with_secret:
            out["webhook"]["secret"] = wl["webhook"]["secret"]
    out["feed_url"] = f"{settings.public_base_url}{API}/feeds/watchlists/{wl['_id']}.atom?token={wl['feed_token']}"
    out.pop("feed_token", None)
    return out


async def _validate_refs(request: Request, body: WatchlistIn) -> None:
    if body.program_ids:
        db = request.app.state.db
        found = {d["_id"] async for d in db.programs.find({"_id": {"$in": body.program_ids}}, {"_id": 1})}
        missing = [p for p in body.program_ids if p not in found]
        if missing:
            raise ApiError(422, "unknown_program", "Some program_ids do not exist", {"missing": missing})
    if body.webhook:
        try:
            await check_webhook_url(body.webhook.url)
        except UnsafeWebhook as e:
            raise ApiError(422, "unsafe_webhook", str(e))


def _fields(body: WatchlistIn, old_webhook: dict | None = None) -> dict:
    d = body.model_dump()
    if body.webhook:
        secret = (old_webhook or {}).get("secret") or secrets.token_urlsafe(24)
        d["webhook"] = {"url": body.webhook.url, "format": body.webhook.format, "secret": secret}
    return d


async def _owned(request: Request, wid: str, hunter: dict) -> dict:
    wl = await request.app.state.db.watchlists.find_one({"_id": wid})
    if wl is None:
        raise ApiError(404, "not_found", f"Watchlist {wid} not found")
    if wl["owner_id"] != hunter["_id"]:
        raise ApiError(403, "forbidden", "This watchlist belongs to another hunter")
    return wl


async def _changed(request: Request, wid: str) -> None:
    await request.app.state.redis.publish("watchlists.updated", wid)


async def _insert(request: Request, hunter: dict, body: WatchlistIn) -> dict:
    now = utcnow()
    doc = {"_id": uuid.uuid4().hex, "owner_id": hunter["_id"], **_fields(body),
           "feed_token": secrets.token_urlsafe(18), "created_at": now, "updated_at": now, "version": 1}
    try:
        await request.app.state.db.watchlists.insert_one(doc)
    except DuplicateKeyError:
        raise ApiError(409, "duplicate_name", f"You already have a watchlist named '{body.name}'")
    return doc


@router.post("/watchlists", status_code=201, openapi_extra=body_doc(WatchlistIn, xml_example=XML_EXAMPLE),
             summary="Create a watchlist (JSON or XML body)")
async def create_watchlist(request: Request, hunter=Depends(current_hunter)):
    body = await parse_body(request, WatchlistIn)
    await _validate_refs(request, body)
    doc = await _insert(request, hunter, body)
    await _changed(request, doc["_id"])
    return render(request, wl_out(doc, with_secret=True), 201, "watchlist",
                  {"Location": f"{API}/watchlists/{doc['_id']}", "ETag": etag(doc)})


@router.get("/watchlists", summary="List my watchlists")
async def list_watchlists(request: Request, hunter=Depends(current_hunter)):
    docs = await request.app.state.db.watchlists.find({"owner_id": hunter["_id"]}).sort("created_at", 1).to_list(500)
    return render(request, {"items": [wl_out(d) for d in docs], "total": len(docs)}, root="watchlists")


@router.post("/watchlists/import", status_code=201,
             openapi_extra=xml_body_doc("<watchlists><watchlist>...</watchlist>...</watchlists> parsed with SAX"),
             summary="Bulk import from XML (SAX streaming parser)")
async def import_watchlists(request: Request, hunter=Depends(current_hunter)):
    ct = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
    if ct not in ("application/xml", "text/xml"):
        raise ApiError(415, "unsupported_media_type", "Bulk import requires Content-Type: application/xml")
    raw = await request.body()
    parsed: list[dict] = []
    try:
        parse_bulk(raw, parsed.append)
    except XmlBodyError as e:
        raise ApiError(e.status, e.code, e.message, e.details)
    created, errors = [], []
    for i, item in enumerate(parsed):
        try:
            body = WatchlistIn.model_validate(item)
            await _validate_refs(request, body)
            doc = await _insert(request, hunter, body)
            created.append(doc["_id"])
        except ValidationError as e:
            errors.append({"index": i, "name": item.get("name"), "error": "; ".join(x["msg"] for x in e.errors())})
        except ApiError as e:
            errors.append({"index": i, "name": item.get("name"), "error": e.message})
    if created:
        await _changed(request, "bulk")
    status = 201 if created else 422
    return render(request, {"created": created, "errors": errors, "total": len(parsed)}, status, "import")


@router.get("/watchlists/{wid}", summary="Get a watchlist (ETag / 304)")
async def get_watchlist(wid: str, request: Request, hunter=Depends(current_hunter)):
    wl = await _owned(request, wid, hunter)
    tag = etag(wl)
    if not_modified(request, tag):
        return Response(status_code=304, headers={"ETag": tag})
    return render(request, wl_out(wl), root="watchlist", headers={"ETag": tag})


async def _apply(request: Request, wl: dict, body: WatchlistIn) -> dict:
    new = _fields(body, wl.get("webhook"))
    current = {k: wl.get(k) for k in new}
    if new != current:  # bump version only on a real change -> identical PUTs give identical bodies
        new.update(updated_at=utcnow(), version=wl["version"] + 1)
        try:
            await request.app.state.db.watchlists.update_one({"_id": wl["_id"], "version": wl["version"]},
                                                             {"$set": new})
        except DuplicateKeyError:
            raise ApiError(409, "duplicate_name", f"You already have a watchlist named '{body.name}'")
        wl.update(new)
        await _changed(request, wl["_id"])
    return wl


@router.put("/watchlists/{wid}", openapi_extra=body_doc(WatchlistIn, xml_example=XML_EXAMPLE),
            summary="Full replacement (idempotent). Optional If-Match")
async def put_watchlist(wid: str, request: Request, hunter=Depends(current_hunter)):
    wl = await _owned(request, wid, hunter)
    check_if_match(request, etag(wl))
    body = await parse_body(request, WatchlistIn)
    await _validate_refs(request, body)
    wl = await _apply(request, wl, body)
    return render(request, wl_out(wl), root="watchlist", headers={"ETag": etag(wl)})


@router.patch("/watchlists/{wid}", openapi_extra=body_doc(WatchlistPatch, xml=False), summary="Partial update")
async def patch_watchlist(wid: str, request: Request, hunter=Depends(current_hunter)):
    wl = await _owned(request, wid, hunter)
    check_if_match(request, etag(wl))
    patch = await parse_body(request, WatchlistPatch, xml_root="patch")
    merged = {k: wl.get(k) for k in WatchlistIn.model_fields}
    if merged.get("webhook"):
        merged["webhook"] = {"url": wl["webhook"]["url"], "format": wl["webhook"]["format"]}
    merged.update(patch.model_dump(exclude_unset=True))
    try:
        body = WatchlistIn.model_validate(merged)
    except ValidationError as e:
        raise ApiError(422, "validation_failed", "Resulting watchlist is invalid",
                       [{"loc": list(x["loc"]), "msg": x["msg"]} for x in e.errors()])
    if "program_ids" in patch.model_fields_set or "webhook" in patch.model_fields_set:
        await _validate_refs(request, body)
    wl = await _apply(request, wl, body)
    return render(request, wl_out(wl), root="watchlist", headers={"ETag": etag(wl)})


@router.delete("/watchlists/{wid}", status_code=204, summary="Delete (idempotent by state: repeat -> 404)")
async def delete_watchlist(wid: str, request: Request, hunter=Depends(current_hunter)):
    wl = await _owned(request, wid, hunter)
    check_if_match(request, etag(wl))
    await request.app.state.db.watchlists.delete_one({"_id": wid})
    await _changed(request, wid)
    return Response(status_code=204)


@router.post("/watchlists/{wid}/test", status_code=202, summary="Send a fake hit to the webhook")
async def test_webhook(wid: str, request: Request, hunter=Depends(current_hunter)):
    wl = await _owned(request, wid, hunter)
    if not wl.get("webhook"):
        raise ApiError(422, "no_webhook", "This watchlist has no webhook")
    fake = {"id": uuid.uuid4().hex, "host": "staging-api.example.com", "type": "host",
            "program_id": "test:example", "program_name": "Bounty Radar test", "platform": "test",
            "program_url": "https://example.com", "score": 80, "score_reasons": ["test delivery"],
            "matched_rule": {"kind": "suffix", "pattern": "example.com", "raw": "*.example.com", "rule_id": "test"},
            "cert": {"issuer": "Test CA", "log": "test"}}
    result = await deliver(request.app.state.db, wl, "hit", fake, hit_id=fake["id"], retry=False)
    return render(request, {"delivery": result, "test_hit": fake}, 202, "test")


def _watchlist_hit_query(wl: dict) -> dict:
    ors = []
    if wl.get("program_ids"):
        ors.append({"program_id": {"$in": wl["program_ids"]}})
    if wl.get("platforms"):
        ors.append({"platform": {"$in": wl["platforms"]}})
    q: dict = {"$or": ors or [{"_id": None}], "score": {"$gte": wl.get("min_score", 0)}}
    if wl.get("keywords"):
        q["host"] = {"$regex": "|".join(re.escape(k) for k in wl["keywords"])}
    return q


@router.get("/watchlists/{wid}/hits", summary="Stored hits matching this watchlist")
async def watchlist_hits(wid: str, request: Request, hunter=Depends(current_hunter),
                         cursor: str | None = None, limit: int = Query(50, ge=1, le=200)):
    wl = await _owned(request, wid, hunter)
    return await paginate_hits(request, _watchlist_hit_query(wl), limit, cursor)


@router.get("/watchlists/{wid}/deliveries", summary="Webhook delivery log")
async def watchlist_deliveries(wid: str, request: Request, hunter=Depends(current_hunter),
                               limit: int = Query(50, ge=1, le=200)):
    await _owned(request, wid, hunter)
    docs = await request.app.state.db.deliveries.find({"watchlist_id": wid}).sort("at", -1).limit(limit).to_list(limit)
    items = [clean(d) | {"id": str(d["_id"])} for d in docs]
    return render(request, {"items": items}, root="deliveries")


@router.get("/watchlists/{wid}/export", summary="XML export valid against watchlist.xsd",
            responses={200: {"content": {"application/xml": {}}}})
async def export_watchlist(wid: str, request: Request, hunter=Depends(current_hunter)):
    wl = await _owned(request, wid, hunter)
    return Response(watchlist_export_xml(wl_out(wl)), media_type="application/xml",
                    headers={"Content-Disposition": f'attachment; filename="watchlist-{wid}.xml"'})


@router.get("/watchlists/{wid}/stream", summary="SSE: live hits for this watchlist (?token=feed_token or X-API-Key)")
async def watchlist_stream(wid: str, request: Request, token: str | None = None):
    db = request.app.state.db
    wl = await db.watchlists.find_one({"_id": wid})
    if wl is None:
        raise ApiError(404, "not_found", f"Watchlist {wid} not found")
    key = request.headers.get("x-api-key")
    owner = await db.hunters.find_one({"_id": wl["owner_id"]})
    authed = (token and secrets.compare_digest(token, wl["feed_token"])) or (
        key and owner and hash_key(key) == owner["api_key_hash"])
    if not authed:
        raise ApiError(401, "unauthorized", "Provide ?token=<feed_token> or X-API-Key")
    view = dict(wl, active=True)
    return EventSourceResponse(hit_event_stream(request, lambda h: watchlist_matches(view, h)), ping=15,
                               headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


