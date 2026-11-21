"""Webhook payload formats (generic/Discord/Slack) and delivery with retries + delivery log."""
from __future__ import annotations

import asyncio
import logging

import httpx
import orjson

from bounty_radar.config import settings
from bounty_radar.security import UnsafeWebhook, check_webhook_url, sign
from bounty_radar.util import utcnow

log = logging.getLogger("webhooks")
RETRY_DELAYS = (1, 5, 25)


def _hit_line(h: dict) -> str:
    kind = "wildcard namespace" if h.get("type") == "wildcard_namespace" else "host"
    return f"`{h['host']}` ({kind}, score {h.get('score')}) on **{h.get('program_name') or h['program_id']}**"


def build_payload(fmt: str, event: str, data) -> dict:
    if fmt == "generic":
        return {"event": event, "data": data}
    if event == "hit":
        h = data
        title = f"New in-scope {'namespace' if h.get('type') == 'wildcard_namespace' else 'host'}: {h['host']}"
        fields = [
            ("Program", f"{h.get('program_name') or h['program_id']} ({h.get('platform')})"),
            ("Matched rule", f"{h['matched_rule']['kind']}: {h['matched_rule']['raw'][:200]}"),
            ("Score", f"{h.get('score')} - " + "; ".join(h.get("score_reasons", []))[:900]),
            ("Certificate", f"{h['cert'].get('issuer')} via {h['cert'].get('log')}"),
        ]
        desc = "Check the program policy before testing: " + (h.get("program_url") or "")
        text = f"🎯 {title}"
    elif event == "scope_change":
        c = data
        title = f"Scope {c['change']} on {c.get('program_name') or c['program_id']}: {c['rule']['pattern']}"
        fields = [("Program", c["program_id"]), ("Rule", f"{c['rule']['kind']}: {c['rule']['raw'][:200]}")]
        desc = c.get("program_url") or ""
        text = f"📈 {title}"
    else:  # digest / test
        items = data.get("hits", [])
        title = f"{len(items)} new in-scope hosts (digest)" if event == "digest" else "Bounty Radar test"
        lines = [_hit_line(h) for h in items[:20]]
        if len(items) > 20:
            lines.append(f"... and {len(items) - 20} more")
        desc = "\n".join(lines) or data.get("message", "")
        fields = []
        text = f"🧾 {title}"

    if fmt == "discord":
        return {
            "content": text[:1900],
            "embeds": [{
                "title": title[:250], "description": desc[:3900], "color": 0xE8590C,
                "fields": [{"name": k, "value": (v or "-")[:1000], "inline": False} for k, v in fields],
                "footer": {"text": "Bounty Radar - passive CT monitoring"},
            }],
        }
    # slack
    blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": f"*{title}*\n{desc}"[:2900]}}]
    if fields:
        blocks.append({"type": "section", "fields": [
            {"type": "mrkdwn", "text": f"*{k}*\n{v}"[:1900]} for k, v in fields]})
    return {"text": text, "blocks": blocks}


async def deliver(db, watchlist: dict, event: str, data, *, hit_id: str | None = None,
                  retry: bool = True, client: httpx.AsyncClient | None = None) -> dict:
    """POST to the watchlist webhook; logs every attempt in `deliveries`. Returns the last attempt."""
    wh = watchlist.get("webhook") or {}
    body = orjson.dumps(build_payload(wh.get("format", "generic"), event, data))
    headers = {"Content-Type": "application/json", "User-Agent": settings.user_agent}
    if wh.get("format", "generic") == "generic":
        headers["X-BountyRadar-Signature"] = sign(wh.get("secret", ""), body)
        headers["X-BountyRadar-Event"] = event
    delays = (0,) + (RETRY_DELAYS if retry else ())
    own = client is None
    client = client or httpx.AsyncClient(timeout=10, follow_redirects=False)
    result: dict = {}
    try:
        for attempt, delay in enumerate(delays, start=1):
            if delay:
                await asyncio.sleep(delay)
            result = {"watchlist_id": watchlist["_id"], "hit_id": hit_id, "event": event, "attempt": attempt,
                      "status_code": None, "error": None, "at": utcnow()}
            try:
                await check_webhook_url(wh["url"])  # re-check at delivery time (DNS rebinding)
                resp = await client.post(wh["url"], content=body, headers=headers)
                result["status_code"] = resp.status_code
                ok = 200 <= resp.status_code < 300
                if not ok:
                    result["error"] = resp.text[:300]
            except UnsafeWebhook as e:
                result["error"] = f"blocked: {e}"
                ok = False
                await db.deliveries.insert_one(dict(result))
                break  # no point retrying a blocked destination
            except httpx.HTTPError as e:
                result["error"] = f"{type(e).__name__}: {e}"[:300]
                ok = False
            await db.deliveries.insert_one(dict(result))
            if ok:
                break
            if result["status_code"] and 400 <= result["status_code"] < 500 and result["status_code"] != 429:
                break  # client errors are not retried
    finally:
        if own:
            await client.aclose()
    result.pop("_id", None)
    return result
