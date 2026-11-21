"""Shared API plumbing: errors, negotiated rendering, body parsing, auth + rate limit, ETags, pagination."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import time
from typing import Any, TypeVar

import orjson
from fastapi import Request
from fastapi.responses import Response
from pydantic import BaseModel, ValidationError

from bounty_radar.config import settings
from bounty_radar.security import hash_key, parse_key_prefix
from bounty_radar.xml.dom_parser import XmlBodyError, parse_watchlist_xml
from bounty_radar.xml.negotiation import JSON, XML, to_json, to_xml

API = "/api/v1"
M = TypeVar("M", bound=BaseModel)


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, details: Any = None, headers: dict | None = None):
        super().__init__(message)
        self.status, self.code, self.message, self.details, self.headers = status, code, message, details, headers


def media(request: Request) -> str:
    return getattr(request.state, "media", JSON)


def render(request: Request, data: Any, status: int = 200, root: str = "response",
           headers: dict | None = None) -> Response:
    if media(request) == XML:
        return Response(to_xml(data, root), status_code=status, headers=headers, media_type=XML)
    return Response(to_json(data), status_code=status, headers=headers, media_type=JSON)


def error_body(code: str, message: str, details: Any = None) -> dict:
    return {"error": {"code": code, "message": message, "details": details}}


def render_error(request: Request, status: int, code: str, message: str, details: Any = None,
                 headers: dict | None = None) -> Response:
    if media(request) == XML:
        return Response(to_xml(error_body(code, message, details)["error"], "error"), status_code=status,
                        headers=headers, media_type=XML)
    return Response(to_json(error_body(code, message, details)), status_code=status, headers=headers,
                    media_type=JSON)


def _content_type(request: Request) -> str:
    return (request.headers.get("content-type") or "").split(";")[0].strip().lower()


def _validation_details(e: ValidationError) -> list[dict]:
    return [{"loc": list(x["loc"]), "msg": x["msg"], "type": x["type"]} for x in e.errors()]


async def parse_body(request: Request, model: type[M], *, xml_root: str = "watchlist", xsd: bool = True) -> M:
    """application/json (object model) or application/xml (DOM + XSD). 400 / 415 / 422."""
    ct = _content_type(request)
    raw = await request.body()
    if ct == "application/json" or ct.endswith("+json"):
        try:
            data = orjson.loads(raw)
        except orjson.JSONDecodeError as e:
            raise ApiError(400, "malformed_json", f"Body is not valid JSON: {e}")
    elif ct in ("application/xml", "text/xml"):
        if xml_root != "watchlist":
            raise ApiError(415, "unsupported_media_type", "XML bodies are only accepted for watchlists")
        try:
            data = parse_watchlist_xml(raw, validate=xsd)
        except XmlBodyError as e:
            raise ApiError(e.status, e.code, e.message, e.details)
    else:
        raise ApiError(415, "unsupported_media_type", "Content-Type must be application/json or application/xml",
                       {"received": ct or None})
    if not isinstance(data, dict):
        raise ApiError(422, "validation_failed", "Body must be an object")
    try:
        return model.model_validate(data)
    except ValidationError as e:
        raise ApiError(422, "validation_failed", "Request body failed validation", _validation_details(e))


async def current_hunter(request: Request) -> dict:
    """X-API-Key auth + fixed-window rate limit (120 req/min per key)."""
    key = request.headers.get("x-api-key")
    if not key:
        raise ApiError(401, "missing_api_key", "X-API-Key header required", headers={"WWW-Authenticate": "ApiKey"})
    prefix = parse_key_prefix(key)
    db = request.app.state.db
    hunter = await db.hunters.find_one({"api_key_hash": hash_key(key)}) if prefix else None
    if not hunter:
        raise ApiError(401, "invalid_api_key", "API key is invalid", headers={"WWW-Authenticate": "ApiKey"})
    await rate_limit(request, hunter["api_key_prefix"])
    request.state.hunter = hunter
    return hunter


async def rate_limit(request: Request, ident: str) -> None:
    r = request.app.state.redis
    now = int(time.time())
    window = now // 60
    k = f"ratelimit:{ident}:{window}"
    pipe = r.pipeline(transaction=False)
    pipe.incr(k)
    pipe.expire(k, 60)
    n, _ = await pipe.execute()
    limit = settings.rate_limit_per_min
    request.state.rate_headers = {"X-RateLimit-Limit": str(limit), "X-RateLimit-Remaining": str(max(0, limit - n))}
    if n > limit:
        retry = 60 - now % 60
        raise ApiError(429, "rate_limited", f"Rate limit of {limit} requests/minute exceeded",
                       headers={"Retry-After": str(retry), "X-RateLimit-Limit": str(limit),
                                "X-RateLimit-Remaining": "0"})


# ---------- ETags ----------

def etag_of(data: Any) -> str:
    return '"' + hashlib.sha1(orjson.dumps(data, option=orjson.OPT_SORT_KEYS | orjson.OPT_NON_STR_KEYS)).hexdigest()[:20] + '"'


def _etag_list(header: str | None) -> list[str]:
    return [t.strip().removeprefix("W/") for t in (header or "").split(",") if t.strip()]


def not_modified(request: Request, etag: str) -> bool:
    inm = _etag_list(request.headers.get("if-none-match"))
    return "*" in inm or etag in inm


def check_if_match(request: Request, etag: str) -> None:
    im = request.headers.get("if-match")
    if im is None:
        return
    tags = _etag_list(im)
    if "*" not in tags and etag not in tags:
        raise ApiError(412, "precondition_failed", "If-Match does not match the current ETag",
                       {"current_etag": etag})


# ---------- representation helpers ----------

def clean(doc: dict | None, drop: tuple[str, ...] = ()) -> dict | None:
    if doc is None:
        return None
    out = {k: v for k, v in doc.items() if k not in drop}
    if "_id" in out:
        out = {"id": str(out.pop("_id")), **out}
    return out


def encode_cursor(t: dt.datetime, oid: str) -> str:
    return base64.urlsafe_b64encode(f"{t.isoformat()}|{oid}".encode()).decode().rstrip("=")


def decode_cursor(c: str) -> tuple[dt.datetime, str]:
    try:
        raw = base64.urlsafe_b64decode(c + "=" * (-len(c) % 4)).decode()
        t, oid = raw.split("|", 1)
        return dt.datetime.fromisoformat(t), oid
    except Exception:
        raise ApiError(400, "invalid_cursor", "cursor is not valid")


def link_header(links: dict[str, str]) -> str:
    return ", ".join(f'<{url}>; rel="{rel}"' for rel, url in links.items())


def url_with(request: Request, **params) -> str:
    q = dict(request.query_params)
    for k, v in params.items():
        if v is None:
            q.pop(k, None)
        else:
            q[k] = str(v)
    base = settings.public_base_url.rstrip("/") + request.url.path
    from urllib.parse import urlencode
    return base + ("?" + urlencode(q) if q else "")


async def paginate_hits(request: Request, query: dict, limit: int, cursor: str | None) -> Response:
    db = request.app.state.db
    limit = max(1, min(limit, 200))
    q = dict(query)
    if cursor:
        t, oid = decode_cursor(cursor)
        q["$or"] = [{"detected_at": {"$lt": t}}, {"detected_at": t, "_id": {"$lt": oid}}]
        if "$or" in query:  # keep caller's $or
            q = {"$and": [query, {"$or": q.pop("$or")}]}
    docs = await db.hits.find(q).sort([("detected_at", -1), ("_id", -1)]).limit(limit + 1).to_list(limit + 1)
    more = len(docs) > limit
    docs = docs[:limit]
    next_cursor = encode_cursor(docs[-1]["detected_at"], docs[-1]["_id"]) if more and docs else None
    headers = {}
    if next_cursor:
        headers["Link"] = link_header({"next": url_with(request, cursor=next_cursor)})
    return render(request, {"items": [clean(d) for d in docs], "next_cursor": next_cursor, "limit": limit},
                  root="hits", headers=headers)
