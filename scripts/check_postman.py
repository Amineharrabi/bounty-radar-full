"""Minimal fallback runner for the Postman collection when neither the Postman CLI nor newman is installed.

It replays every request in order, substitutes {{variables}}, captures the variables the collection's
scripts capture, and checks the expected status codes written in the tests. It does NOT execute the
JavaScript assertions: use `postman collection run` or `npx newman run` for the full test run.

    python scripts/check_postman.py
"""
from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
coll = json.loads((ROOT / "postman" / "BountyRadar.postman_collection.json").read_text(encoding="utf-8"))
env = {v["key"]: v["value"] for v in json.loads(
    (ROOT / "postman" / "local.postman_environment.json").read_text(encoding="utf-8"))["values"]}


def sub(s: str) -> str:
    return re.sub(r"\{\{(\w+)\}\}", lambda m: str(env.get(m.group(1), "")), s)


def expected(script: str) -> list[int]:
    m = re.search(r"to\.include\(pm\.response\.code\)", script)
    if m:
        return [int(x) for x in re.findall(r"\[(\d+), (\d+)\]", script)[0]]
    return [int(x) for x in re.findall(r"to\.have\.status\((\d+)\)", script)]


def main() -> int:
    env["handle"] = f"pm-{int(time.time())}"
    env["wlName"] = f"pm-wl-{int(time.time())}"
    if not env.get("adminToken"):  # read from .env, never printed
        sys.path.insert(0, str(ROOT))
        from bounty_radar.config import settings
        env["adminToken"] = settings.admin_token
    failures = 0
    with httpx.Client(timeout=20) as c:
        for folder in coll["item"]:
            print(f"\n{folder['name']}")
            for it in folder["item"]:
                r = it["request"]
                script = "\n".join(next(e for e in it["event"] if e["listen"] == "test")["script"]["exec"])
                headers = {h["key"]: sub(h["value"]) for h in r["header"]}
                body = sub(r["body"]["raw"]).encode() if "body" in r else None
                loops = 0
                while True:
                    resp = c.request(r["method"], sub(r["url"]["raw"]), headers=headers, content=body)
                    loops += 1
                    if it["name"] == "Rate limit loop" and resp.status_code != 429 and loops < 200:
                        continue
                    break
                exp = expected(script) or ([429] if it["name"] == "Rate limit loop" else [])
                ok = (not exp) or resp.status_code in exp
                if it["name"] == "Rate limit loop":
                    ok = ok and "retry-after" in resp.headers
                failures += not ok
                print(f"  {'PASS' if ok else 'FAIL'} {resp.status_code} {it['name']}" + (f" (x{loops})" if loops > 1 else ""))
                ctype = resp.headers.get("content-type", "")
                data = resp.json() if ctype.startswith("application/json") and resp.content else {}
                # variable captures mirroring the collection scripts
                if it["name"].startswith("List HackerOne"):
                    env["programId"] = data["items"][0]["id"]
                if "ETag" in resp.headers and it["name"].startswith(("Get program (capture", "Create watchlist (JSON")):
                    env["etag"] = resp.headers["ETag"]
                if it["name"] == "Register hunter":
                    env["apiKey"] = data.get("api_key", "")
                if it["name"] == "Create watchlist (JSON)":
                    env["watchlistId"] = data.get("id", "")
                if it["name"].startswith("Admin hunters") and data.get("items"):
                    env["hunterId"] = data["items"][0]["id"]
                if it["name"] == "PUT watchlist (1st)":
                    env["putBody"] = resp.text
                if it["name"] == "PUT watchlist again -> identical body" and resp.text != env.get("putBody"):
                    print("  FAIL PUT is not idempotent")
                    failures += 1
    print(f"\n{'OK' if not failures else f'{failures} FAILED'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
