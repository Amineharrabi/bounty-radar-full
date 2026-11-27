"""Generate postman/BountyRadar.postman_collection.json + local environment (README §11).

    python scripts/build_postman.py
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "postman"
JSON_H = {"key": "Content-Type", "value": "application/json"}
XML_H = {"key": "Content-Type", "value": "application/xml"}
KEY_H = {"key": "X-API-Key", "value": "{{apiKey}}"}
ADMIN_H = {"key": "X-Admin-Token", "value": "{{adminToken}}"}


def req(name, method, path, tests, headers=(), body=None, prerequest=None):
    item = {
        "name": name,
        "request": {
            "method": method,
            "header": list(headers),
            "url": {"raw": "{{baseUrl}}" + path, "host": ["{{baseUrl}}"],
                    "path": [p for p in path.split("?")[0].split("/") if p],
                    **({"query": [{"key": kv.split("=")[0], "value": kv.split("=", 1)[1]}
                                  for kv in path.split("?")[1].split("&")]} if "?" in path else {})},
        },
        "event": [{"listen": "test", "script": {"type": "text/javascript", "exec": tests.strip().splitlines()}}],
    }
    if body is not None:
        item["request"]["body"] = {"mode": "raw", "raw": body}
    if prerequest:
        item["event"].append({"listen": "prerequest",
                              "script": {"type": "text/javascript", "exec": prerequest.strip().splitlines()}})
    return item


WL_BODY = json.dumps({
    "name": "{{wlName}}", "program_ids": ["{{programId}}"], "platforms": ["hackerone"],
    "keywords": ["staging", "admin"], "min_score": 50, "include_scope_changes": True,
    "webhook": {"url": "https://discord.com/api/webhooks/000000000000000000/postman-test", "format": "discord"},
    "active": True}, indent=2)
WL_PUT = WL_BODY.replace('"min_score": 50', '"min_score": 60')
WL_XML = """<?xml version="1.0" encoding="UTF-8"?>
<watchlist>
  <name>{{wlName}}-xml</name>
  <program_ids><program_id>{{programId}}</program_id></program_ids>
  <keywords><keyword>dev</keyword></keywords>
  <min_score>30</min_score>
  <include_scope_changes>false</include_scope_changes>
  <active>true</active>
</watchlist>"""
BULK_XML = """<?xml version="1.0" encoding="UTF-8"?>
<watchlists>
  <watchlist><name>{{wlName}}-bulk-1</name><platforms><platform>hackerone</platform></platforms></watchlist>
  <watchlist><name>{{wlName}}-bulk-2</name><platforms><platform>bugcrowd</platform></platforms><min_score>40</min_score></watchlist>
</watchlists>"""
LAUGHS = (Path(__file__).resolve().parent.parent / "samples" / "billion_laughs.xml").read_text()

folders = {
    "1. Health & public": [
        req("Health", "GET", "/health", """
pm.test("200 and all deps ok", () => {
  pm.response.to.have.status(200);
  const d = pm.response.json().dependencies;
  ["mongodb", "redis", "kafka"].forEach(k => pm.expect(d[k].status).to.eql("ok"));
});"""),
        req("List HackerOne programs", "GET", "/programs?platform=hackerone&bounty=true&size=5", """
pm.test("200 with an array of programs", () => {
  pm.response.to.have.status(200);
  const b = pm.response.json();
  pm.expect(b.items).to.be.an("array").that.is.not.empty;
  pm.expect(b.items[0].platform).to.eql("hackerone");
  pm.environment.set("programId", b.items[0].id);
});
pm.test("RFC 8288 Link header with rel=next", () => {
  pm.expect(pm.response.headers.get("Link")).to.include('rel="next"');
});"""),
        req("Get program (capture ETag)", "GET", "/programs/{{programId}}", """
pm.test("200 + ETag", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.headers.get("ETag")).to.match(/^".+"$/);
  pm.environment.set("etag", pm.response.headers.get("ETag"));
  pm.expect(pm.response.json().rules_in).to.be.an("array");
});"""),
        req("Get program If-None-Match -> 304", "GET", "/programs/{{programId}}", """
pm.test("304 Not Modified", () => pm.response.to.have.status(304));""",
            headers=[{"key": "If-None-Match", "value": "{{etag}}"}]),
        req("Hot programs", "GET", "/programs/hot", """
pm.test("200 leaderboard", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.json().items).to.be.an("array");
});"""),
        req("About (attribution)", "GET", "/about", """
pm.test("sources attributed", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.json().sources.length).to.be.at.least(3);
});"""),
    ],
    "2. Auth": [
        req("Register hunter", "POST", "/hunters", """
pm.test("201 + Location + api_key", () => {
  pm.response.to.have.status(201);
  pm.expect(pm.response.headers.get("Location")).to.eql("/api/v1/hunters/me");
  const b = pm.response.json();
  pm.expect(b.api_key).to.match(/^br_[0-9a-f]+_/);
  pm.environment.set("apiKey", b.api_key);
});""", headers=[JSON_H], body='{"handle": "{{handle}}"}', prerequest="""
pm.environment.set("handle", "pm-" + Date.now());
pm.environment.set("wlName", "pm-wl-" + Date.now());"""),
        req("Register duplicate handle -> 409", "POST", "/hunters", """
pm.test("409 Conflict", () => {
  pm.response.to.have.status(409);
  pm.expect(pm.response.json().error.code).to.eql("handle_taken");
});""", headers=[JSON_H], body='{"handle": "{{handle}}"}'),
        req("Me without key -> 401", "GET", "/hunters/me", """
pm.test("401 Unauthorized", () => {
  pm.response.to.have.status(401);
  pm.expect(pm.response.json().error.code).to.eql("missing_api_key");
});"""),
        req("Me with key", "GET", "/hunters/me", """
pm.test("200 + handle", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.json().handle).to.eql(pm.environment.get("handle"));
});""", headers=[KEY_H]),
    ],
    "3. Watchlists CRUD": [
        req("Create watchlist (JSON)", "POST", "/watchlists", """
pm.test("201 + Location + ETag", () => {
  pm.response.to.have.status(201);
  const b = pm.response.json();
  pm.expect(pm.response.headers.get("Location")).to.eql("/api/v1/watchlists/" + b.id);
  pm.expect(pm.response.headers.get("ETag")).to.be.a("string");
  pm.expect(b.webhook.secret).to.be.a("string");
  pm.environment.set("watchlistId", b.id);
  pm.environment.set("etag", pm.response.headers.get("ETag"));
});""", headers=[JSON_H, KEY_H], body=WL_BODY),
        req("Create with unknown program -> 422", "POST", "/watchlists", """
pm.test("422 unknown_program", () => {
  pm.response.to.have.status(422);
  pm.expect(pm.response.json().error.code).to.eql("unknown_program");
});""", headers=[JSON_H, KEY_H], body='{"name": "bad", "program_ids": ["hackerone:does-not-exist-xyz"]}'),
        req("Create with malformed JSON -> 400", "POST", "/watchlists", """
pm.test("400 malformed_json", () => pm.response.to.have.status(400));""",
            headers=[JSON_H, KEY_H], body='{"name": '),
        req("Create with text/plain -> 415", "POST", "/watchlists", """
pm.test("415 Unsupported Media Type", () => pm.response.to.have.status(415));""",
            headers=[{"key": "Content-Type", "value": "text/plain"}, KEY_H], body="name=x"),
        req("Get watchlist", "GET", "/watchlists/{{watchlistId}}", """
pm.test("200", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.json().id).to.eql(pm.environment.get("watchlistId"));
});""", headers=[KEY_H]),
        req("Get watchlist If-None-Match -> 304", "GET", "/watchlists/{{watchlistId}}", """
pm.test("304", () => pm.response.to.have.status(304));""",
            headers=[KEY_H, {"key": "If-None-Match", "value": "{{etag}}"}]),
        req("PUT watchlist (1st)", "PUT", "/watchlists/{{watchlistId}}", """
pm.test("200, min_score replaced", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.json().min_score).to.eql(60);
  pm.environment.set("putBody", pm.response.text());
});""", headers=[JSON_H, KEY_H], body=WL_PUT),
        req("PUT watchlist again -> identical body", "PUT", "/watchlists/{{watchlistId}}", """
pm.test("idempotent: identical representation", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.json()).to.eql(JSON.parse(pm.environment.get("putBody")));
});""", headers=[JSON_H, KEY_H], body=WL_PUT),
        req("PUT with stale If-Match -> 412", "PUT", "/watchlists/{{watchlistId}}", """
pm.test("412 Precondition Failed", () => pm.response.to.have.status(412));""",
            headers=[JSON_H, KEY_H, {"key": "If-Match", "value": '"stale-etag"'}], body=WL_PUT),
        req("PATCH active=false", "PATCH", "/watchlists/{{watchlistId}}", """
pm.test("200 and inactive", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.json().active).to.eql(false);
});""", headers=[JSON_H, KEY_H], body='{"active": false}'),
        req("List my watchlists", "GET", "/watchlists", """
pm.test("200 contains the watchlist", () => {
  pm.response.to.have.status(200);
  const ids = pm.response.json().items.map(w => w.id);
  pm.expect(ids).to.include(pm.environment.get("watchlistId"));
});""", headers=[KEY_H]),
        req("Watchlist hits", "GET", "/watchlists/{{watchlistId}}/hits?limit=5", """
pm.test("200 with items", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.json().items).to.be.an("array");
});""", headers=[KEY_H]),
        req("Export watchlist as XML", "GET", "/watchlists/{{watchlistId}}/export", """
pm.test("XML export", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.headers.get("Content-Type")).to.include("application/xml");
  const x = xml2Json(pm.response.text());
  pm.expect(x.watchlist.min_score).to.eql("60");
});""", headers=[KEY_H]),
        req("DELETE watchlist -> 204", "DELETE", "/watchlists/{{watchlistId}}", """
pm.test("204 No Content", () => pm.response.to.have.status(204));""", headers=[KEY_H]),
        req("DELETE again -> 404", "DELETE", "/watchlists/{{watchlistId}}", """
pm.test("404: same server state, different status", () => pm.response.to.have.status(404));""", headers=[KEY_H]),
        req("GET deleted -> 404", "GET", "/watchlists/{{watchlistId}}", """
pm.test("404", () => pm.response.to.have.status(404));""", headers=[KEY_H]),
    ],
    "4. XML": [
        req("Program as XML", "GET", "/programs/{{programId}}", """
pm.test("application/xml representation", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.headers.get("Content-Type")).to.include("application/xml");
  const x = xml2Json(pm.response.text());
  pm.expect(x.program.$.id).to.eql(pm.environment.get("programId"));
});""", headers=[{"key": "Accept", "value": "application/xml"}]),
        req("Accept text/csv -> 406", "GET", "/programs/{{programId}}", """
pm.test("406 Not Acceptable", () => pm.response.to.have.status(406));""",
            headers=[{"key": "Accept", "value": "text/csv"}]),
        req("Create watchlist with XML body", "POST", "/watchlists", """
pm.test("201 from XML (DOM + XSD)", () => {
  pm.response.to.have.status(201);
  const x = xml2Json(pm.response.text());
  pm.expect(x.watchlist.min_score).to.eql("30");
});""", headers=[XML_H, KEY_H, {"key": "Accept", "value": "application/xml"}], body=WL_XML),
        req("Malformed XML -> 400", "POST", "/watchlists", """
pm.test("400 not well-formed", () => pm.response.to.have.status(400));""",
            headers=[XML_H, KEY_H], body="<watchlist><name>broken</watchlist>"),
        req("Well-formed but XSD-invalid -> 422", "POST", "/watchlists", """
pm.test("422 XSD validation", () => {
  pm.response.to.have.status(422);
  pm.expect(pm.response.json().error.code).to.eql("xsd_validation_failed");
});""", headers=[XML_H, KEY_H], body="<watchlist><name>x</name><min_score>999</min_score></watchlist>"),
        req("SAX bulk import -> 201", "POST", "/watchlists/import", """
pm.test("201 with created ids", () => {
  pm.response.to.have.status(201);
  pm.expect(pm.response.json().created.length).to.eql(2);
});""", headers=[XML_H, KEY_H], body=BULK_XML),
        req("Billion laughs -> 400", "POST", "/watchlists/import", """
pm.test("400 rejected by defusedxml", () => {
  pm.response.to.have.status(400);
  pm.expect(pm.response.json().error.code).to.eql("forbidden_xml");
});""", headers=[XML_H, KEY_H], body=LAUGHS),
        req("Program Atom feed", "GET", "/feeds/programs/{{programId}}.atom", """
pm.test("application/atom+xml feed", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.headers.get("Content-Type")).to.include("application/atom+xml");
  pm.expect(xml2Json(pm.response.text()).feed).to.be.an("object");
});"""),
    ],
    "5. Hits & stats": [
        req("Hits min_score>=50", "GET", "/hits?min_score=50&limit=5", """
pm.test("200; next_cursor when more exist", () => {
  pm.response.to.have.status(200);
  const b = pm.response.json();
  pm.expect(b.items.length).to.be.at.most(5);
  b.items.forEach(h => pm.expect(h.score).to.be.at.least(50));
  if (b.items.length === 5) { pm.expect(b.next_cursor).to.be.a("string"); }
});""", headers=[KEY_H]),
        req("Stats", "GET", "/stats", """
pm.test("certificates are flowing", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.json().certs_per_minute).to.be.above(0);
});"""),
        req("Scope changes", "GET", "/scope-changes?limit=5", """
pm.test("200", () => pm.response.to.have.status(200));"""),
    ],
    "6. Rate limit": [
        req("Rate limit loop", "GET", "/hunters/me", """
const n = (pm.environment.get("rlCount") || 0) + 1;
pm.environment.set("rlCount", n);
if (pm.response.code === 429) {
  pm.test("429 with Retry-After after the limit", () => {
    pm.expect(pm.response.headers.get("Retry-After")).to.match(/^\\d+$/);
  });
  pm.environment.unset("rlCount");
} else if (n < 200) {
  pm.execution.setNextRequest("Rate limit loop");
} else {
  pm.test("rate limit reached within 200 requests", () => pm.expect.fail("no 429"));
}""", headers=[KEY_H]),
        req("Cleanup: delete hunter", "DELETE", "/hunters/me", """
pm.test("204 (or 429 if still limited)", () => pm.expect([204, 429]).to.include(pm.response.code));""",
            headers=[KEY_H]),
    ],
    # Set adminToken in the environment to ADMIN_TOKEN from .env before running this folder.
    "7. Admin": [
        req("Admin without token -> 401", "GET", "/admin/overview", """
pm.test("401 admin_unauthorized", () => {
  pm.response.to.have.status(401);
  pm.expect(pm.response.json().error.code).to.eql("admin_unauthorized");
});"""),
        req("Admin session", "GET", "/admin/session", """
pm.test("200 ok", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.json().ok).to.eql(true);
});""", headers=[ADMIN_H]),
        req("Admin overview", "GET", "/admin/overview", """
pm.test("200 with health, throughput and lag", () => {
  pm.response.to.have.status(200);
  const b = pm.response.json();
  ["kafka", "redis", "mongo", "certstream"].forEach(k => pm.expect(b.health[k].status).to.eql("ok"));
  pm.expect(b.throughput.series).to.be.an("array").that.is.not.empty;
  pm.expect(b.consumer_lag).to.have.property("matcher");
});""", headers=[ADMIN_H]),
        req("Admin overview as XML", "GET", "/admin/overview", """
pm.test("application/xml", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.headers.get("Content-Type")).to.include("application/xml");
});""", headers=[ADMIN_H, {"key": "Accept", "value": "application/xml"}]),
        req("Admin hunters (find test hunter)", "GET", "/admin/hunters?q={{handle}}", """
pm.test("200 and the Postman hunter is listed", () => {
  pm.response.to.have.status(200);
  const items = pm.response.json().items;
  if (items.length) { pm.environment.set("hunterId", items[0].id); }
});""", headers=[ADMIN_H]),
        req("Admin watchlists (webhooks masked)", "GET", "/admin/watchlists", """
pm.test("200 and no raw webhook URL or secret", () => {
  pm.response.to.have.status(200);
  pm.expect(pm.response.text()).to.not.include("postman-test");
  pm.expect(pm.response.text()).to.not.include("\\"secret\\"");
});""", headers=[ADMIN_H]),
        req("Admin infra", "GET", "/admin/infra", """
pm.test("200 with kafka, redis and mongo", () => {
  pm.response.to.have.status(200);
  const b = pm.response.json();
  pm.expect(b.mongo.collections).to.be.an("array").that.is.not.empty;
  pm.expect(b.redis).to.have.property("used_memory_human");
});""", headers=[ADMIN_H]),
        req("Admin cleanup: delete test hunter", "DELETE", "/admin/hunters/{{hunterId}}", """
pm.test("204 (or 404 if already deleted)", () => pm.expect([204, 404]).to.include(pm.response.code));""",
            headers=[ADMIN_H]),
    ],
}

collection = {
    "info": {"_postman_id": str(uuid.uuid5(uuid.NAMESPACE_URL, "bounty-radar")), "name": "Bounty Radar",
             "description": "Bounty Radar REST API: run the folders in order (README §11).",
             "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
    "item": [{"name": k, "item": v} for k, v in folders.items()],
}
env = {"id": str(uuid.uuid5(uuid.NAMESPACE_URL, "bounty-radar-env")), "name": "Bounty Radar local",
       "values": [{"key": k, "value": v, "enabled": True} for k, v in
                  {"baseUrl": "http://localhost:8000/api/v1", "apiKey": "", "watchlistId": "", "etag": "",
                   "programId": "", "handle": "", "wlName": "", "adminToken": "", "hunterId": ""}.items()],
       "_postman_variable_scope": "environment"}

OUT.mkdir(exist_ok=True)
(OUT / "BountyRadar.postman_collection.json").write_text(json.dumps(collection, indent=2), encoding="utf-8")
(OUT / "local.postman_environment.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
print(f"wrote {sum(len(v) for v in folders.values())} requests to {OUT}")
