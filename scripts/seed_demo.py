"""Create a demo hunter + a watchlist on today's hottest program through the public API.

    python scripts/seed_demo.py [--webhook https://discord.com/api/webhooks/...] [--base http://localhost:8000]
Prints the API key (shown only once) and the watchlist feed URL.
"""
from __future__ import annotations

import argparse
import secrets

import httpx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://localhost:8000")
    ap.add_argument("--webhook", help="Discord webhook URL (optional)")
    ap.add_argument("--min-score", type=int, default=0)
    a = ap.parse_args()
    api = a.base.rstrip("/") + "/api/v1"
    with httpx.Client(timeout=15) as c:
        hot = c.get(f"{api}/programs/hot").json()["items"]
        programs = [h["program_id"] for h in hot[:3]]
        if not programs:
            programs = [c.get(f"{api}/programs", params={"platform": "hackerone", "bounty": "true", "size": 1})
                        .json()["items"][0]["id"]]
        r = c.post(f"{api}/hunters", json={"handle": f"demo-{secrets.token_hex(3)}"})
        r.raise_for_status()
        key = r.json()["api_key"]
        body = {"name": "demo-hot-programs", "program_ids": programs, "min_score": a.min_score,
                "include_scope_changes": True}
        if a.webhook:
            body["webhook"] = {"url": a.webhook, "format": "discord"}
        w = c.post(f"{api}/watchlists", json=body, headers={"X-API-Key": key})
        w.raise_for_status()
        wl = w.json()
    print(f"hunter api key : {key}")
    print(f"watchlist id   : {wl['id']}  programs={programs}")
    print(f"atom feed      : {wl['feed_url']}")
    print(f"SSE stream     : {a.base}/api/v1/watchlists/{wl['id']}/stream?token={wl['feed_url'].split('token=')[1]}")


if __name__ == "__main__":
    main()
