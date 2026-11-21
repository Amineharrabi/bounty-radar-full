from __future__ import annotations

import asyncio

from fastapi import APIRouter, Request

from bounty_radar import __version__
from bounty_radar.api.deps import render
from bounty_radar.api.routers.stats import _kafka_clients

router = APIRouter(tags=["ops"])


async def _check(coro) -> dict:
    try:
        await asyncio.wait_for(coro, 3)
        return {"status": "ok"}
    except Exception as e:
        return {"status": "down", "error": f"{type(e).__name__}: {e}"[:200]}


async def _kafka(app):
    a, _ = await _kafka_clients(app)
    await a.list_topics()


@router.get("/health", summary="Kafka, Redis and MongoDB checks (200 or 503)")
async def health(request: Request):
    app = request.app
    checks = {
        "mongodb": await _check(app.state.db.command("ping")),
        "redis": await _check(app.state.redis.ping()),
        "kafka": await _check(_kafka(app)),
    }
    ok = all(c["status"] == "ok" for c in checks.values())
    if not ok and checks["kafka"]["status"] != "ok":
        app.state.kafka_admin = None  # retry the connection next time
    return render(request, {"status": "ok" if ok else "degraded", "version": __version__, "dependencies": checks},
                  200 if ok else 503, root="health")


@router.get("/about", summary="Attribution of data sources")
async def about(request: Request):
    return render(request, {
        "name": "Bounty Radar",
        "version": __version__,
        "description": "Passive monitoring of Certificate Transparency logs for new hosts inside public bug bounty "
                       "scopes. Never probes, resolves or scans target hosts.",
        "sources": [
            {"name": "Certificate Transparency logs", "url": "https://certificate.transparency.dev/",
             "note": "Public CT logs operated by Google, Let's Encrypt, Cloudflare, DigiCert, Sectigo and others"},
            {"name": "certstream-server-go", "url": "https://github.com/d-Rickyy-b/certstream-server-go",
             "license": "MIT", "note": "Self-hosted aggregator of classic (RFC 6962) and tiled (static-ct-api) logs"},
            {"name": "arkadiyt/bounty-targets-data", "url": "https://github.com/arkadiyt/bounty-targets-data",
             "license": "MIT", "note": "Public program scopes from HackerOne, Bugcrowd, Intigriti, YesWeHack"},
        ],
        "ethics": "Only public programs' in-scope assets are alerted on; out-of-scope rules always win. "
                  "Read each program's policy before testing.",
    }, root="about")
