"""FastAPI application: `uvicorn bounty_radar.api.main:app --port 8000`."""
from __future__ import annotations

import logging
import re
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from bounty_radar import __version__
from bounty_radar.api.deps import API, ApiError, render_error
from bounty_radar.api.routers import (admin, feeds, health, hits, hunters, programs, scope_changes, stats,
                                     watchlists)
from bounty_radar.db import mongo, redis as rdb
from bounty_radar.xml.negotiation import JSON, XML, choose

log = logging.getLogger("api")
ADMIN_UI = Path(__file__).resolve().parent.parent / "admin_ui"
_TOKEN_QS = re.compile(r"(?i)\b(token=)[^&\s\"]+")


class _RedactTokenQuery(logging.Filter):
    """Access logs must not contain ?token= values (admin token on /admin/stream, feed tokens)."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(_TOKEN_QS.sub(r"\1[redacted]", a) if isinstance(a, str) else a for a in record.args)
        return True


logging.getLogger("uvicorn.access").addFilter(_RedactTokenQuery())


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.mongo = mongo.client(timeout_ms=3000)
    app.state.db = mongo.database(app.state.mongo)
    app.state.redis = rdb.client()
    app.state.kafka_admin = None
    app.state.kafka_end = None
    try:
        await mongo.ensure_indexes(app.state.db)
    except Exception as e:  # API still starts; /health reports the outage
        log.warning("could not ensure Mongo indexes: %s", e)
    yield
    for name in ("kafka_admin", "kafka_end"):
        obj = getattr(app.state, name)
        if obj is not None:
            try:
                await (obj.close() if name == "kafka_admin" else obj.stop())
            except Exception:
                pass
    await app.state.redis.aclose()
    await app.state.mongo.close()


app = FastAPI(
    title="Bounty Radar API",
    version=__version__,
    description=(
        "Real-time alerts when a new hostname inside a public bug bounty program's scope appears in "
        "Certificate Transparency logs. Every resource is available as JSON (default) or XML "
        "(`Accept: application/xml`). Authenticate with `X-API-Key: br_<prefix>_<secret>`."
    ),
    lifespan=lifespan,
    openapi_tags=[
        {"name": "hunters", "description": "Accounts and API keys"},
        {"name": "watchlists", "description": "Alert subscriptions (core CRUD resource)"},
        {"name": "programs", "description": "Public bounty programs and their normalized scopes"},
        {"name": "hits", "description": "New in-scope hosts detected in CT logs"},
        {"name": "feeds", "description": "Atom 1.0 feeds"},
        {"name": "ops", "description": "Stats, health, attribution"},
        {"name": "admin", "description": "Operator dashboard API. Header `X-Admin-Token: <ADMIN_TOKEN>` "
                                         "(`GET /admin/stream` also accepts `?token=`). UI at `/admin/`"},
    ],
)


def _negotiation_exempt(path: str) -> bool:
    return (not path.startswith(API)) or path.endswith(".atom") or path.endswith("/stream")


@app.middleware("http")
async def negotiate(request: Request, call_next):
    path = request.url.path
    if not _negotiation_exempt(path):
        chosen = choose(request.headers.get("accept"), (JSON, XML))
        if chosen is None:
            request.state.media = JSON
            return render_error(request, 406, "not_acceptable",
                                "This resource is available as application/json or application/xml",
                                {"accept": request.headers.get("accept")})
        request.state.media = chosen
    response = await call_next(request)
    for k, v in (getattr(request.state, "rate_headers", None) or {}).items():
        response.headers.setdefault(k, v)
    if path.startswith(API):
        response.headers.setdefault("Vary", "Accept")
    return response


@app.exception_handler(ApiError)
async def api_error_handler(request: Request, exc: ApiError):
    return render_error(request, exc.status, exc.code, exc.message, exc.details, exc.headers)


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    details = [{"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in exc.errors()]
    return render_error(request, 422, "validation_failed", "Request validation failed", details)


@app.exception_handler(StarletteHTTPException)
async def http_error_handler(request: Request, exc: StarletteHTTPException):
    code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
    return render_error(request, exc.status_code, code, str(exc.detail), headers=getattr(exc, "headers", None))


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("unhandled error")
    return render_error(request, 500, "internal_error", "Internal server error")


for r in (hunters, watchlists, programs, hits, scope_changes, feeds, stats, health, admin):
    app.include_router(r.router, prefix=API)


@app.get("/admin", include_in_schema=False)
async def admin_redirect():
    return RedirectResponse("/admin/", status_code=307)


# Static single-page dashboard (outside /api: no content negotiation). check_dir=False: the UI may not be built yet.
app.mount("/admin", StaticFiles(directory=ADMIN_UI, html=True, check_dir=False), name="admin_ui")


@app.get("/", include_in_schema=False)
async def root():
    return {"name": "Bounty Radar", "docs": "/docs", "openapi": "/openapi.json", "api": API}
