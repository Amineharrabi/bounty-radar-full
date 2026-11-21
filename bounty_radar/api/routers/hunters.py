from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pymongo.errors import DuplicateKeyError

from bounty_radar.api.deps import API, ApiError, current_hunter, parse_body, render
from bounty_radar.api.openapi import body_doc
from bounty_radar.models import HunterIn, HunterUpdate
from bounty_radar.security import new_api_key
from bounty_radar.util import utcnow

router = APIRouter(tags=["hunters"])


def hunter_out(h: dict) -> dict:
    return {"id": h["_id"], "handle": h["handle"], "email": h.get("email"),
            "api_key_prefix": h["api_key_prefix"], "created_at": h["created_at"], "updated_at": h["updated_at"]}


@router.post("/hunters", status_code=201, openapi_extra=body_doc(HunterIn, xml=False),
             summary="Register a hunter (returns the API key once)")
async def create_hunter(request: Request):
    body = await parse_body(request, HunterIn, xml_root="hunter")
    key, prefix, khash = new_api_key()
    now = utcnow()
    doc = {"_id": uuid.uuid4().hex, "handle": body.handle, "email": body.email, "api_key_hash": khash,
           "api_key_prefix": prefix, "created_at": now, "updated_at": now}
    try:
        await request.app.state.db.hunters.insert_one(doc)
    except DuplicateKeyError:
        raise ApiError(409, "handle_taken", f"Handle '{body.handle}' is already registered")
    out = hunter_out(doc) | {"api_key": key}
    return render(request, out, 201, "hunter", {"Location": f"{API}/hunters/me"})


@router.get("/hunters/me", summary="Current hunter")
async def get_me(request: Request, hunter=Depends(current_hunter)):
    return render(request, hunter_out(hunter), root="hunter")


@router.put("/hunters/me", openapi_extra=body_doc(HunterUpdate, xml=False), summary="Replace mutable fields")
async def put_me(request: Request, hunter=Depends(current_hunter)):
    body = await parse_body(request, HunterUpdate, xml_root="hunter")
    if body.email != hunter.get("email"):
        hunter["email"], hunter["updated_at"] = body.email, utcnow()
        await request.app.state.db.hunters.update_one(
            {"_id": hunter["_id"]}, {"$set": {"email": body.email, "updated_at": hunter["updated_at"]}})
    return render(request, hunter_out(hunter), root="hunter")


@router.post("/hunters/me/rotate-key", summary="Issue a new key; the old one stops working")
async def rotate_key(request: Request, hunter=Depends(current_hunter)):
    key, prefix, khash = new_api_key()
    now = utcnow()
    await request.app.state.db.hunters.update_one(
        {"_id": hunter["_id"]}, {"$set": {"api_key_hash": khash, "api_key_prefix": prefix, "updated_at": now}})
    hunter.update(api_key_prefix=prefix, updated_at=now)
    return render(request, hunter_out(hunter) | {"api_key": key}, root="hunter")


@router.delete("/hunters/me", status_code=204, summary="Delete account (cascades to watchlists)")
async def delete_me(request: Request, hunter=Depends(current_hunter)):
    db = request.app.state.db
    await db.watchlists.delete_many({"owner_id": hunter["_id"]})
    await db.hunters.delete_one({"_id": hunter["_id"]})
    await request.app.state.redis.publish("watchlists.updated", hunter["_id"])
    return Response(status_code=204)
