# Bounty Radar

> Real-time API that tells bug bounty hunters the moment a **new hostname inside a public bug bounty program's scope** shows up in Certificate Transparency logs.

On HackerOne, Bugcrowd, Intigriti and YesWeHack, **the first valid report gets paid**. Freshly deployed hosts (`staging-api.target.com`, `beta.target.com`, `jenkins-new.target.com`) are where fresh bugs live. Today hunters find them by running recon scripts by hand (subfinder, crt.sh polling, cron jobs).

Bounty Radar does this continuously for everyone. It streams **every TLS certificate issued worldwide** (millions per day), matches each hostname against the **published scopes of ~950 public bounty programs**, and pushes alerts to hunters (webhook to Discord/Slack, live stream, Atom feed) **seconds after the certificate is logged**.

It also detects **scope expansions**: when a program adds a new wildcard to its scope, subscribers get alerted, because a new scope means unexplored attack surface.

This is a university project combining two courses:
- **Web Services:** XML, SAX/DOM, JSON object vs streaming parsing, HTTP, REST, Postman.
- **NoSQL / Big Data:** Kafka, Redis, MongoDB.

Python is the implementation language. SOAP is explicitly out of scope.

---

## Quick start

> Status (2026-11-27): the pipeline, API, admin dashboard, tests and Postman collection are implemented and verified end to end on real CT data, including real Discord webhook deliveries.
> Measured: ~48,000 certificates/min ingested, consumer lag 0 on all 4 groups, 941 programs / 45,082 indexed rules, real in-scope hits within the first minute.

**Prerequisites:** Docker Desktop and Python 3.12. On Windows use PowerShell, and run `scripts\run_all.ps1` instead of `run_all.sh`.

```bash
# 1. infrastructure (Kafka KRaft + topics, Redis, MongoDB, certstream-server-go)
docker compose up -d
docker compose ps            # kafka/redis/mongo healthy, kafka-init exited 0

# 2. Python env
python -m venv .venv         # or: uv venv -p 3.12
.venv/Scripts/pip install -e ".[dev]"     # Linux/macOS: .venv/bin/pip
cp .env.example .env         # optional, defaults work locally

# 3. everything (scope_sync, ingestor, matcher, hit_writer, notifier, live_fanout, API) - logs in logs/
scripts/run_all.sh           # Windows: .\scripts\run_all.ps1
```

Then:
- Swagger UI: http://localhost:8000/docs (OpenAPI contract: http://localhost:8000/openapi.json)
- Live firehose (SSE) in the browser: http://localhost:8000/api/v1/hits/stream
- Stats: http://localhost:8000/api/v1/stats, leaderboard: http://localhost:8000/api/v1/programs/hot
- Demo account + watchlist (+ optional Discord webhook): `python scripts/seed_demo.py --webhook https://discord.com/api/webhooks/...`
- **Admin dashboard: http://localhost:8000/admin/**. Sign in with `ADMIN_TOKEN` from `.env`. Generate one with `python -c "import secrets;print('adm_'+secrets.token_urlsafe(32))"`. When `ADMIN_TOKEN` is empty, the admin API answers 503.

### Are hits really new hostnames? (novelty check)

A host first seen by Bounty Radar is either **newly created** (what hunters want) or an existing host whose certificate was **renewed**. Let's Encrypt certificates renew about every 60 days.

Measured live on 2026-11-27:
- Of 60 sampled first sightings, 58 already had certificates months earlier.
- In a 30-minute run of the verifier, 94 candidates gave 6 new hostnames and 87 filtered renewals (93.5% renewals).

So the matcher no longer writes hits directly:

```
ct.certs -> matcher -> hits.candidates -> verifier (group "verify") -> hits -> store / notify / live
                                              |-> renewals (MongoDB, TTL 7 days, not a hit)
```

- `bounty_radar/history.py` asks Cert Spotter (SSLMate API) for certificates naming the exact same name.
  - A "new" verdict is confirmed with crt.sh when crt.sh is up, because Cert Spotter only returns unexpired certificates.
  - A certificate older than `NOVELTY_WINDOW_HOURS` (48) before detection makes the host a **renewal**.
  - Wildcard names (`*.ns.example.com`) are queried with `include_subdomains=true`, because Cert Spotter omits wildcard-only certificates otherwise (verified live).
- New hostnames become hits with `novelty: "new"`, a `history` block, and +10 score ("first certificate for this exact name").
- Renewal verdicts are cached in Redis (`history:{name}`), together with every other name on the older certificates. A mass-SAN renewal (one real certificate carried 286 Alibaba hosts) therefore costs one lookup, while a name added on that renewal still gets its own lookup.
- If every source is rate limited or down, the candidate waits in the Redis sorted set `verify:retry` with backoff, and the source is paused (`history:blocked:{source}`).
  - After `VERIFY_MAX_WAIT_HOURS` (6) it becomes a hit with `novelty: "unverified"`, so a real new host is never lost.
  - Webhooks skip unverified hits unless the watchlist sets `include_unverified: true` (JSON or XML; the XSD has the element).
- Budget: Cert Spotter allows about 100 lookups/hour without an account, and live traffic produces about 150-190 candidates/hour. Set `CERTSPOTTER_TOKEN` in `.env` for a higher limit. Budget use is shown in `GET /stats` → `verification.last_60_min.source_requests`.
- API: `GET /hits?novelty=new`. The dashboard has a novelty badge and filter on hits, and a "Novelty check" card on the overview.
- Hits stored before the verifier existed have no `novelty` field ("unchecked" in the dashboard).

### Admin dashboard

A single-page operations console served by the API itself: static files in `bounty_radar/admin_ui/` (vanilla JS, no build step, no CDN scripts), backed by `GET/POST/PATCH/DELETE /api/v1/admin/*` (`bounty_radar/api/routers/admin.py`, tag "admin" in Swagger).

| View | Shows |
|---|---|
| Overview | Kafka/Redis/MongoDB/certstream health and latency; KPI tiles; live certs/min + hits/min chart (60 min, fed by SSE); consumer lag per group and partition; hits per platform (7 days); score histogram; detection latency p50/p95; top programs today; last scope sync with a **Run scope sync now** button |
| Live | Real-time firehose of hits (SSE `GET /admin/stream`), with filters and pause |
| Hits / Programs | Searchable tables with detail drawers (score reasons, certificate, matched rule, scope rules, scope history, Atom feed link) |
| Hunters / Watchlists | Every account and watchlist; delete hunters (cascades), toggle watchlists, send test webhooks |
| Deliveries | Webhook delivery log, success rate, status codes |
| Scope changes | Added and removed scope rules, per platform |
| Infrastructure | Kafka topics/offsets/retention and groups; Redis memory and keyspace by prefix; Mongo collections, sizes and indexes (TTL/unique) |

Security:
- The admin token is compared in constant time and only accepted in the `X-Admin-Token` header. The one exception is `?token=` on the SSE stream, because `EventSource` can't send headers; uvicorn access logs redact that value.
- Admin responses never contain webhook secrets, feed tokens or API key hashes. Webhook URLs are shown masked.
- The UI builds every DOM node with `textContent`, because CT hostnames are attacker-controlled. A strict CSP is set as well.

The design comes from the ui-ux-pro-max skill. The generated system is in `design-system/bounty-radar/` (`MASTER.md`, `pages/admin.md`, `tokens.css`): a dense dark operations console with Fira Code and Fira Sans, status colours always paired with text, keyboard and screen-reader support, and a responsive layout down to 375 px.

Postman: folder "7. Admin" needs the environment variable `adminToken` (the `ADMIN_TOKEN` value). Its last request deletes the test hunter through the admin API, so a run leaves no test data behind. `scripts/check_postman.py` reads the token from `.env` by itself.


| Command | Purpose |
|---|---|
| `python -m pytest` | 126 tests (normalize, match, scoring, negotiation, XML parsers, novelty verifier, watchlist API and admin API integration) |
| `python -m bounty_radar.pipeline.scope_sync --once` | One scope sync (second run: HTTP 304 + 0 changes) |
| `python scripts/bench_json.py` | ijson vs json.load benchmark |
| `python scripts/build_postman.py` | Regenerates the Postman collection + environment |
| `postman collection run postman/BountyRadar.postman_collection.json -e postman/local.postman_environment.json` | Full Postman run (or `npx newman run ...`) |
| `python scripts/check_postman.py` | Fallback runner if neither Postman CLI nor Node is installed (status codes only, no JS assertions) |
| `python scripts/record.py rec.ndjson --minutes 10` / `python scripts/replay.py rec.ndjson --rate 500` | Offline demo |
| `docker compose --profile ui up -d kafka-ui` | Kafka UI on http://localhost:8081 (demo only) |

**Kafka replay demo** (consumer group offsets):
```bash
docker exec br-kafka /opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server localhost:19092 --describe --all-groups
# stop hit_writer first, then:
docker exec br-kafka /opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server localhost:19092 --group store --topic hits --reset-offsets --by-duration PT1H --execute
```

### Measured results

**JSON benchmark** (`scripts/bench_json.py`, 18.8 MB `hackerone_data.json`, 448 programs, 42,727 targets):

| Model | Time | Peak memory |
|---|---|---|
| `json.load` (object model) | 0.43 s | 131.8 MB |
| `ijson.items` (streaming, yajl2_c) | 0.82 s | **10.9 MB** |

Streaming takes about 2x longer but uses **12x less memory**. Memory stays constant whatever the file size.

**Scope sync:** 941 programs → 42,734 in-scope + 3,529 out-of-scope rules (40,926 exact, 4,037 suffix, 119 glob). Skipped assets (app IDs, CIDR, source code, …) are counted per reason in `GET /stats` → `last_scope_sync.skipped`.

### Implementation notes / deviations from the plan
- **Windows host:** certstream, Kafka, Redis and Mongo run in Docker; the Python processes run in a venv (Python 3.12). `scripts/run_all.py` is the cross-platform launcher; `run_all.sh` and `run_all.ps1` wrap it.
- **Docker credentials:** if `docker compose pull` fails with `docker-credential-desktop not found`, pull with a credential-free config: set `DOCKER_CONFIG` to a folder containing `{"auths":{}}`.
- Program ids: `hackerone:<handle>`, `bugcrowd:<engagement>`, `intigriti:<company>-<handle>`, `yeswehack:<slug>`.
- The Redis index stores each version's rules in a hash `scope:v{N}:rules` (all rules as JSON) next to the per-host sets from §5.2. Matchers load that hash into memory in one `HGETALL`.
- `PUT` only bumps `version`/`updated_at` when the content actually changes, so repeating a PUT returns a byte-identical body (true idempotence).
- `/hits/stream` is public, because browsers' `EventSource` can't send headers. `/watchlists/{id}/stream` takes `?token=<feed_token>` or `X-API-Key`.
- Consumer-group start offsets: `store` and `verify` read from earliest (complete history; a skipped candidate would be lost because the matcher's dedupe key is already set); `matcher`, `notify` and `live` read from latest, so a fresh start doesn't flood Discord with backlog.
- `scripts/run_all.py` restarts a crashed worker after 5 s. It gives up on a worker after 5 crashes in a row within 30 s of starting.
- Webhook 4xx responses (other than 429) are logged but not retried. Retries (1 s / 5 s / 25 s) apply to 5xx, 429 and network errors.
- Attribution: certstream-server-go (MIT), arkadiyt/bounty-targets-data (MIT), CT log operators. See `GET /api/v1/about`.

---

## Table of contents
0. [Quick start](#quick-start)
1. [Verified data sources](#1-verified-data-sources-checked-2026-11-20)
2. [Architecture](#2-architecture)
3. [Data pipeline in detail](#3-data-pipeline-in-detail)
4. [Matching logic](#4-matching-logic)
5. [Storage design (MongoDB / Redis / Kafka)](#5-storage-design)
6. [REST API specification](#6-rest-api-specification)
7. [XML & JSON features (course mapping)](#7-xml--json-features-course-mapping)
8. [Project structure & tech stack](#8-project-structure--tech-stack)
9. [Local environment constraints & gotchas](#9-local-environment-constraints--gotchas)
10. [Two-day build plan](#10-two-day-build-plan)
11. [Postman collection](#11-postman-collection)
12. [Demo script](#12-demo-script)
13. [Definition of done](#13-definition-of-done)
14. [Ethics, legal & security](#14-ethics-legal--security)
15. [Stretch goals](#15-stretch-goals)

---

## 1. Verified data sources (checked 2026-11-20)

### 1.1 Certificate Transparency (CT) logs: the live stream
- Every publicly trusted TLS certificate (and pre-certificate) must be logged in public CT logs. Chrome's log list is at `https://www.gstatic.com/ct/log_list/v3/log_list.json` (version 98.1 at check time).
- **Important change in the ecosystem:** many logs are now **"tiled" logs (static-ct-api)** instead of classic RFC 6962 logs.
  - **Let's Encrypt** (Sycamore, Willow), **Google** (ParcelYard, PlumbersArms), Geomys, IPng and others are **tiled only**. Let's Encrypt issues the majority of all certificates, so a tool that only reads RFC 6962 logs would miss most of the traffic.
  - Cloudflare Nimbus, DigiCert Wyvern/Sphinx, Sectigo Elephant/Tiger and TrustAsia are still classic RFC 6962.
- **We do not parse CT logs ourselves.** We self-host **[certstream-server-go](https://github.com/d-Rickyy-b/certstream-server-go)**:
  - Latest release **v1.10.1, 2026-09-13**, actively maintained.
  - **Supports both classic and tiled logs.**
  - Docker image `0rickyy0/certstream-server-go`.
  - Exposes WebSocket streams on port 8080:
    - `/full-stream`: everything, including DER and chain (heavy).
    - `/`: the "lite" stream, all metadata without DER. **This is what we use.**
    - `/domains-only`: just domain lists.
  - Example payloads are served at `/full-stream/example.json` (and similar) on a running instance. Check the lite example before writing the parser.
  - Since v1.10 it can also **produce directly to Kafka** (`stream_processing` config section). We still write our own Python bridge (see §3.1) for control and course value, and keep the native Kafka output as a fallback.
- The public Calidog server (`certstream.calidog.io`) answered HTTP 200, but historically it has been unreliable. **Do not depend on it.**

### 1.2 Bug bounty scopes: the reference data
- **[arkadiyt/bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data)**: an open dataset of public program scopes, auto-updated many times a day (last push: 2026-11-20T20:35Z). Raw files are at `https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/<file>`.
- Check the repository's license and add attribution in the API's `/about` endpoint and in this README.

| File | Size | Programs | Notes |
|---|---|---|---|
| `hackerone_data.json` | **18.8 MB** | 449 | Big. Parse with **ijson streaming** (course chapter 2) |
| `bugcrowd_data.json` | 1.2 MB | 297 | |
| `intigriti_data.json` | 0.6 MB | 146 | |
| `yeswehack_data.json` | 0.1 MB | 52 | |
| `wildcards.txt` | 65 KB | — | 3,638 wildcard patterns (flattened, no program attribution) |
| `domains.txt` | 0.9 MB | — | flattened exact domains |

Per-platform record shapes (verified). Each program has `targets.in_scope[]` and `targets.out_of_scope[]`:

- **HackerOne**
  - Program fields: `handle`, `name`, `url`, `website`, `offers_bounties`, `submission_state`, response-time stats.
  - Target fields: `asset_identifier` (e.g. `*.verisk.com`), `asset_type` (`WILDCARD`, `URL`, `CIDR`, `GOOGLE_PLAY_APP_ID`, …), `eligible_for_bounty`, `eligible_for_submission`, `max_severity`, `instruction`.
- **Bugcrowd**
  - Program fields: `name`, `url`, `max_payout`, `safe_harbor`, `managed_by_bugcrowd`, `allows_disclosure`.
  - Target fields: `type` (`website`, `api`, …), `target` (a URL or wildcard), `uri`, `name`, `ipAddress`.
- **Intigriti**
  - Program fields: `id`, `name`, `company_handle`, `handle`, `url`, `status`, `min_bounty`, `max_bounty` (objects with value + currency), `confidentiality_level`.
  - Target fields: `type` (`url`, `wildcard`, …), `endpoint`, `description` (markdown).
- **YesWeHack**
  - Program fields: `id`, `name`, `public`, `disabled`, `min_bounty`, `max_bounty`.
  - Target fields: `target`, `type` (`web-application`, `api`, …).

**The scope strings are messy (verified).** Expect all of these:
- `*.arlocloud.com`
- `*-prod.arlo.com`
- `*dev*.arlo.com`
- `*app.simple-reports.com`
- full URLs (`https://fcu.eu-west-2.outscale.com`)
- placeholders (`<your-own-1password-account>.1password.com`)
- IP/CIDR ranges and mobile app IDs (ignore these)

See §4.1 for how to normalize them.

---

## 2. Architecture

```
                        ┌──────────────────────────────────────────────┐
  ~40 CT logs ─────────►│ certstream-server-go (Docker)                │
  (classic + tiled)     │ WebSocket  ws://certstream:8080/  (lite)     │
                        └───────────────────┬──────────────────────────┘
                                            │ WebSocket
                                            ▼
                               ┌────────────────────────┐
                               │ ingestor (Python)      │  normalize, drop noise
                               └───────────┬────────────┘
                                           ▼  Kafka topic: ct.certs  (retention 24h → replayable)
                               ┌────────────────────────┐        Redis: scope index (suffix sets + glob regex)
 bounty-targets-data ──► scope_sync (hourly) ─────────────────────► MongoDB: programs
 (GitHub raw, ijson)           │  diff old vs new scope          ► Kafka topic: scope.changes
                               └────────────────────────┘
                                           ▼
                               ┌────────────────────────┐
                               │ matcher (consumer grp) │  host → suffixes → Redis/in-mem index
                               │                        │  exclusions, dedupe (Redis), scoring
                               └───────────┬────────────┘
                                           ▼  Kafka topic: hits
               ┌───────────────────────────┼─────────────────────────────┐
               ▼                           ▼                             ▼
     hit_writer (cg: store)       notifier (cg: notify)          live_fanout (cg: live)
     → MongoDB hits (TTL)         → watchlist match → webhooks   → Redis PUBLISH hits.live
                                    (generic/Discord/Slack,          → API SSE endpoints
                                     HMAC, retries, delivery log)
                                           ▲
                               ┌───────────┴────────────┐
   Hunters / Postman ─────────►│ FastAPI REST API       │  JSON ⇄ XML negotiation, Atom feeds,
   Discord / RSS readers ◄─────│ /api/v1/...            │  API keys, rate limit (Redis), ETag/304
                               └────────────────────────┘
```

Each Kafka consumer group is independent. This lets you show Kafka's core value in the demo: the same `hits` topic is consumed by three groups, and any group can be **replayed** by resetting its offsets.

---

## 3. Data pipeline in detail

### 3.1 `ingestor` (certstream → Kafka `ct.certs`)
- Connect to `ws://certstream:8080/` (the lite stream) with `websockets`. Reconnect with exponential backoff, and respond to pings.
- For each `certificate_update` message, emit a compact JSON record to `ct.certs`:
  ```json
  {"cert_index": 123, "log": "Let's Encrypt 'Sycamore2026h2'", "log_url": "...",
   "type": "PrecertLogEntry", "seen": 1795204260.1,
   "domains": ["a.example.com", "*.b.example.com"],
   "issuer": "R11", "not_before": 1795200000, "not_after": 1802976000,
   "fingerprint": "AB:CD:..."}
  ```
  **Verify the exact field paths** against the server's example payload. In classic certstream: `data.leaf_cert.all_domains`, `data.leaf_cert.issuer.O/CN`, `data.leaf_cert.not_before`, `data.cert_index`, `data.source.name/url`, `data.seen`, `data.update_type`.
- **Kafka message key:** the registrable domain of the first domain (computed with `tldextract`, see §4.1). Related certificates then land in the same partition.
- Topic `ct.certs`: 3 partitions, `retention.ms` = 24h.
- Batch produce: `aiokafka` with `linger_ms=50` and `compression_type="lz4"` or `gzip`.
- **Throughput:** expect roughly hundreds of certificates per second on average, with bursts. Use `orjson`. If Python can't keep up, switch to the `/domains-only` stream (smaller payloads) or enable certstream's native Kafka output.
- Count certificates per minute in Redis with `INCR stats:certs:<yyyymmddHHMM>` and `EXPIRE` 2h. This feeds `/stats`.
- Optional `--record FILE` flag: write raw messages to NDJSON for an offline demo. `scripts/replay.py` re-publishes them.

### 3.2 `scope_sync` (hourly + on startup)
1. Download the four `*_data.json` files with `httpx`, using `If-None-Match` with the stored ETag. GitHub raw serves ETags, so unchanged files return 304. This is a nice HTTP chapter demo.
2. Parse **`hackerone_data.json` with `ijson` (streaming)**, item by item (`ijson.items(f, "item")`). Parse the small files with `json.load` (object model). `scripts/bench_json.py` compares both approaches on the 18.8 MB file: time plus peak memory with `tracemalloc`. Put the numbers in the report.
3. Normalize every program into the common `programs` document (§5.1) and every scope target into a **ScopeRule** (§4.1).
4. Upsert into MongoDB `programs`.
5. Rebuild the Redis scope index **atomically**:
   - Write to keys prefixed `scope:v{N+1}:*`.
   - Then `SET scope:current N+1`.
   - Then `PUBLISH scope.updated N+1`.
   - Delete the old version's keys with a `SCAN` + `UNLINK` loop.
6. **Diff** the old and new rules per program. Emit a `scope.changes` Kafka event for each added or removed rule: `{program_id, change: "added"|"removed", rule, at}`. Also store these in MongoDB `scope_changes`.
7. Skip programs that are disabled or closed (H1 `submission_state != "open"`, YesWeHack `disabled == true`), but keep them in MongoDB with `active: false`.

### 3.3 `matcher` (consumer group `matcher` on `ct.certs` → produce `hits`)
- On startup, and whenever it receives `scope.updated` on Redis pub/sub, load the current scope index from Redis into memory (dicts and compiled regexes). The index is small (thousands of rules), so in-memory lookups keep throughput high while Redis remains the source of truth.
- For each domain in each certificate, follow the algorithm in §4.2. On a match, produce a `hits` record (§5.1 shape) keyed by `program_id`.
- Commit offsets after the produce succeeds (at-least-once). Duplicates are removed downstream by the dedupe key.

### 3.4 `hit_writer` (consumer group `store` on `hits`)
- Insert into MongoDB `hits` with a unique index on `dedupe_key`, ignoring duplicate-key errors (idempotent).
- Update `ZINCRBY stats:hot_programs:<yyyymmdd> 1 <program_id>` (with a TTL of 8 days). This feeds the "hottest programs today" leaderboard.

### 3.5 `notifier` (consumer group `notify` on `hits` and `scope.changes`)
- Load active watchlists, cached in memory and refreshed every 30 s or on the Redis pub/sub `watchlists.updated` message, which the API publishes on every CRUD write.
- For each hit, find matching watchlists using program ids, platforms, keywords and `min_score` (§6.4).
- Deliver according to the watchlist's `webhook_format`:
  - `generic`: JSON body plus header `X-BountyRadar-Signature: sha256=<HMAC(secret, body)>` and `X-BountyRadar-Event: hit`.
  - `discord`: `{"content": ..., "embeds": [...]}`. Hunters live on Discord, so this is the killer feature.
  - `slack`: `{"text": ..., "blocks": [...]}`.
- Retry three times with backoff (1 s, 5 s, 25 s). Log every attempt in MongoDB `deliveries`.
- Per-watchlist throttle: at most 30 webhooks per minute (a Redis counter). Beyond that, batch hits into a digest message.

### 3.6 `live_fanout` (consumer group `live` on `hits`)
- `PUBLISH hits.live <json>`. The API's SSE endpoints subscribe to it and filter per watchlist or program.

All pipeline workers live in one Python package and run as separate processes: `python -m bounty_radar.pipeline.matcher`, and so on.

---

## 4. Matching logic

### 4.1 Normalizing scope rules
Each in-scope web asset becomes a `ScopeRule`:
```python
ScopeRule(program_id, platform, kind, pattern, regdomain, bounty_eligible, raw)
# kind ∈ {"exact", "suffix", "glob"}
```

| Raw scope string | kind | stored as |
|---|---|---|
| `*.example.com` | `suffix` | `example.com` (any subdomain, **not** the apex itself unless also listed) |
| `example.com`, `https://api.example.com/v2` | `exact` | `example.com`, `api.example.com` (strip scheme, path, port; lowercase) |
| `*-prod.arlo.com`, `*dev*.arlo.com`, `*app.simple-reports.com` | `glob` | regex anchored with `^…$`. `*` becomes `[a-z0-9.-]*` for leading wildcards and `[a-z0-9-]*` inside labels. Indexed by its registrable domain (`arlo.com`) |
| `<your-own-…>.1password.com` | `suffix` | `1password.com` (treat `<…>` placeholder labels as `*`) |
| IP/CIDR, app IDs, source-code repos, "other" | skipped | counted in sync stats |

Other rules:
- **Out-of-scope rules** are normalized the same way, into `exclude` rules per program. **Exclusions win** over inclusions.
- Compute the registrable domain with `tldextract`, using its **bundled public suffix list snapshot** (`tldextract.TLDExtract(suffix_list_urls=())`) so it never makes network calls at runtime.
- Refuse absurd rules, such as a suffix that equals a public suffix (`*.com`) or an empty pattern. Log them.

### 4.2 Matching a certificate domain
```
for raw in cert.domains:
    host = raw.lower().rstrip(".")
    is_wildcard_cert = host.startswith("*.")
    host = host[2:] if is_wildcard_cert else host
    if not valid_hostname(host): continue
    candidates = []
    # exact
    candidates += index.exact.get(host, [])
    # suffix: walk parent domains a.b.example.com → b.example.com → example.com
    for parent in parents(host):          # stop at the registrable domain
        candidates += index.suffix.get(parent, [])
    # glob
    for rule in index.glob.get(regdomain(host), []):
        if rule.regex.match(host): candidates.append(rule)
    for rule in candidates:
        if excluded(rule.program_id, host): continue
        dedupe_key = f"{rule.program_id}|{host}"
        if redis.SET(f"seen:{dedupe_key}", 1, NX=True, EX=30*86400):  # first time
            emit_hit(rule, host, is_wildcard_cert, cert)
```
- **"New"** means first seen by Bounty Radar in the last 30 days. Warm-up caveat: during the first hours everything is "new". A run started a day before the demo fixes this, or seed `seen:*` keys from crt.sh for the demo programs (stretch).
- A wildcard certificate (`*.internal.example.com`) produces a hit of type `wildcard_namespace`. That's valuable: it reveals a new namespace even though the exact hostnames are hidden.

### 4.3 Interest score (0–100)
A simple, explainable heuristic. Store the reasons in `score_reasons[]` so the API can show *why* a hit scored high.
- Base: 20.
- Keyword labels (+15 each, max +45): `dev, staging, stage, stg, test, qa, uat, preprod, beta, internal, admin, jenkins, gitlab, grafana, kibana, vpn, sso, api, old, legacy, backup, debug, sandbox`.
- Program offers bounties (H1 `offers_bounties`, Bugcrowd `max_payout > 0`, Intigriti/YesWeHack `max_bounty > 0`): +15.
- Rule is `bounty_eligible`: +10.
- Wildcard namespace hit: +10.
- Deep host (4 or more labels below the registrable domain): +5.
- Hosts that look like random hashes, CDN noise or customer tenants (e.g. 20+ char random labels): −20.
- Clamp the result to 0–100.

---

## 5. Storage design

### 5.1 MongoDB (`bountyradar` database)
| Collection | Key fields | Indexes |
|---|---|---|
| `programs` | `_id` = `"{platform}:{handle}"`, `platform`, `name`, `url`, `offers_bounty`, `max_bounty` (normalized USD-ish number or null), `active`, `rules_in[]`, `rules_out[]`, `stats {hits_total, last_hit_at}`, `synced_at` | `platform`, text index on `name` |
| `hits` | `_id`, `dedupe_key` (unique), `host`, `type` (`host`/`wildcard_namespace`), `program_id`, `platform`, `matched_rule`, `score`, `score_reasons[]`, `cert {issuer, not_before, not_after, fingerprint, log, cert_index, entry_type}`, `cert_domains[]` (first 50), `seen_at` (from CT), `detected_at`, `latency_ms` | unique `dedupe_key`; `(program_id, detected_at desc)`; `(score, detected_at)`; **TTL index on `detected_at` (30 days)** |
| `scope_changes` | `program_id`, `change`, `rule`, `at` | `(at desc)`, `program_id` |
| `hunters` | `_id`, `handle` (unique), `email` (optional), `api_key_hash` (sha256), `api_key_prefix`, `created_at`, `updated_at` | unique `handle`, unique `api_key_hash` |
| `watchlists` | `_id`, `owner_id`, `name`, `program_ids[]`, `platforms[]`, `keywords[]`, `min_score`, `include_scope_changes` (bool), `webhook {url, format, secret}`, `feed_token`, `active`, `created_at`, `updated_at`, `version` (for ETag) | `owner_id`, unique `feed_token` |
| `deliveries` | `watchlist_id`, `hit_id`, `attempt`, `status_code`, `error`, `at` | `(watchlist_id, at desc)`, TTL 7 days |

Use **PyMongo's async API** (`pymongo.AsyncMongoClient`, PyMongo ≥ 4.10). Motor is deprecated.

### 5.2 Redis (plain `redis:7-alpine` is enough; `redis/redis-stack-server` only if you do the Bloom stretch goal)
| Key / channel | Type | Purpose |
|---|---|---|
| `scope:current` | string | active index version N |
| `scope:v{N}:exact:{host}` | set | `program_id\|rule_id` members |
| `scope:v{N}:suffix:{domain}` | set | same |
| `scope:v{N}:glob:{regdomain}` | set | JSON-encoded glob rules |
| `scope:v{N}:exclude:{program_id}` | set | JSON-encoded exclude rules |
| `scope.updated` | pub/sub | tells matchers to reload |
| `seen:{program_id}\|{host}` | string, NX + EX 30d | dedupe ("is it new?") |
| `stats:certs:{yyyymmddHHMM}` | counter, EX 2h | certificates per minute |
| `stats:hits:{yyyymmddHHMM}` | counter, EX 2h | hits per minute |
| `stats:hot_programs:{yyyymmdd}` | sorted set, EX 8d | leaderboard |
| `ratelimit:{api_key_prefix}:{window}` | counter, EX 60 | API rate limit: 120 req/min → 429 + `Retry-After` |
| `hits.live` | pub/sub | SSE fan-out |
| `watchlists.updated` | pub/sub | notifier cache invalidation |
| `throttle:wh:{watchlist_id}:{minute}` | counter | webhook throttle |

### 5.3 Kafka (single-node KRaft, no ZooKeeper)
| Topic | Partitions | Retention | Key | Producers → consumer groups |
|---|---|---|---|---|
| `ct.certs` | 3 | 24 h | registrable domain | ingestor → `matcher` |
| `hits` | 3 | 7 d | program_id | matcher → `store`, `notify`, `live` |
| `scope.changes` | 1 | 30 d | program_id | scope_sync → `notify` |

Create topics explicitly at startup, either in a `kafka-init` compose service or in `scripts/create_topics.py` with the aiokafka admin client. Don't rely on auto-create.

---

## 6. REST API specification

Base: `http://localhost:8000/api/v1`. Swagger at `/docs` and OpenAPI at `/openapi.json`. The report should present the OpenAPI document as the service contract, the REST counterpart of WSDL/WADL from the course.

### 6.1 Cross-cutting rules
- **Auth:** header `X-API-Key: br_<prefix>_<secret>`. The server stores only the SHA-256 hash.
  - Public without a key: `GET /programs*`, `GET /stats`, `GET /health`, `POST /hunters`, Atom feeds of programs.
  - Watchlist Atom feeds use `?token=<feed_token>`, because feed readers can't send headers.
- **Content negotiation (§7):**
  - Responses are JSON by default, or XML with `Accept: application/xml`. Any other type returns **406**.
  - Request bodies are `application/json` or `application/xml`. Anything else returns **415**.
- **Errors:** always `{"error": {"code": "...", "message": "...", "details": ...}}` (or the XML equivalent).

  | Status | Meaning |
  |---|---|
  | 400 | malformed JSON or XML that isn't well-formed |
  | 401 | missing or invalid API key |
  | 403 | not your resource |
  | 404 | not found |
  | 409 | conflict (duplicate handle, duplicate watchlist name) |
  | 412 | `If-Match` precondition failed |
  | 415 | unsupported request body type |
  | 422 | validation failed (pydantic or XSD) |
  | 429 | rate limited, with `Retry-After` |
  | 500 | internal error |
  | 503 | dependency down (shown by `/health`) |

- **Pagination:** cursor-based for hits (`?cursor=<opaque>&limit=50`), returning `next_cursor`. Programs use page/size. Add RFC 8288 `Link` headers (`rel="next"`).
- **Caching:** `ETag` on `GET /programs/{id}` and `GET /watchlists/{id}`. `If-None-Match` returns **304**. `PUT` and `DELETE` on watchlists accept `If-Match` and return **412** on mismatch (optimistic locking).

### 6.2 Endpoints

**Hunters (accounts)**
| Method & path | Behaviour |
|---|---|
| `POST /hunters` | Body `{handle, email?}`. **201** + `Location: /api/v1/hunters/me`. Returns `api_key` **once**. 409 if the handle is taken |
| `GET /hunters/me` | 200 |
| `PUT /hunters/me` | Full replace of mutable fields (`email`). 200 |
| `POST /hunters/me/rotate-key` | 200, returns a new key; the old key stops working |
| `DELETE /hunters/me` | **204**, cascades to the hunter's watchlists |

**Watchlists (the core CRUD resource)**
| Method & path | Behaviour |
|---|---|
| `POST /watchlists` | **201** + `Location` + `ETag`. Body below. JSON or XML |
| `GET /watchlists` | The hunter's watchlists |
| `GET /watchlists/{id}` | 200 / 304 (ETag) / 404 |
| `PUT /watchlists/{id}` | **Full replacement**, idempotent: same body twice gives the same state. 200. `If-Match` is optional |
| `PATCH /watchlists/{id}` | Partial update, e.g. `{"active": false}`. 200 |
| `DELETE /watchlists/{id}` | **204**. Repeating it returns **404**: the server *state* is the same after one or many DELETEs, which is idempotence by state, not by status code. Explain this in the report |
| `POST /watchlists/{id}/test` | Sends a fake hit to the webhook. 202 with the delivery result |
| `GET /watchlists/{id}/hits` | Hits matching this watchlist (from MongoDB) |
| `GET /watchlists/{id}/deliveries` | Webhook delivery log |
| `GET /watchlists/{id}/stream` | **SSE** live hits for this watchlist |
| `POST /watchlists/import` | **XML bulk import parsed with SAX** (§7.3). 201 with a list of created ids |
| `GET /watchlists/{id}/export` | XML document that validates against `watchlist.xsd` |

Watchlist body (JSON):
```json
{
  "name": "fintech-high-value",
  "program_ids": ["hackerone:verisk", "bugcrowd:coindesk"],
  "platforms": ["hackerone"],
  "keywords": ["staging", "admin"],
  "min_score": 50,
  "include_scope_changes": true,
  "webhook": {"url": "https://discord.com/api/webhooks/...", "format": "discord"},
  "active": true
}
```
Validation rules:
- At least one of `program_ids` or `platforms`.
- `program_ids` must exist, otherwise 422.
- `webhook.url` must be https and must not resolve to private, loopback or link-local IPs (SSRF protection, §14).
- The server generates `webhook.secret` (returned on create) and `feed_token`.

**Programs (read-only, from scope sync)**
| Method & path | Behaviour |
|---|---|
| `GET /programs?platform=&q=&bounty=true&active=true&page=&size=` | List |
| `GET /programs/{id}` | Details + normalized rules + stats. ETag/304 |
| `GET /programs/{id}/hits` | Hits for the program |
| `GET /programs/{id}/scope-changes` | Scope history |
| `GET /programs/hot?date=` | Leaderboard from the Redis sorted set |

**Hits**
| Method & path | Behaviour |
|---|---|
| `GET /hits?program_id=&platform=&min_score=&q=&since=&type=&cursor=&limit=` | Requires a key |
| `GET /hits/{id}` | Single hit |
| `GET /hits/stream?min_score=&platform=` | **SSE** global live firehose of hits |

**Scope changes:** `GET /scope-changes?since=&platform=`

**Feeds (XML, Atom 1.0, `application/atom+xml`)**
| Method & path | Behaviour |
|---|---|
| `GET /feeds/programs/{id}.atom` | Hits plus scope changes for one program |
| `GET /feeds/watchlists/{id}.atom?token=` | A hunter's personal feed |
| `GET /feeds/scope-changes.atom` | All scope expansions, on all platforms |

**Ops**
| Method & path | Behaviour |
|---|---|
| `GET /stats` | Certificates/min (last 60 min), hits/min, totals, top programs today, matcher consumer lag per partition (via the aiokafka admin client) |
| `GET /health` | Checks Kafka, Redis and MongoDB. 200, or 503 with details |
| `GET /about` | Attribution: CT logs, bounty-targets-data, certstream-server-go |

---

## 7. XML & JSON features (course mapping)

| Course item | Where it lives in Bounty Radar |
|---|---|
| **Well-formed vs valid XML, DTD/XSD** (Ch.1) | `bounty_radar/xml/schemas/watchlist.xsd`. XML bodies that aren't well-formed return **400**. Well-formed bodies that are invalid against the XSD return **422** (validated with `lxml.etree.XMLSchema`) |
| **DOM parser** (Ch.1) | XML request bodies (`POST`/`PUT /watchlists`) parsed with **`defusedxml.minidom`** (DOM tree walking: `getElementsByTagName`, attributes) → pydantic model |
| **SAX parser** (Ch.1) | `POST /watchlists/import`: bulk XML parsed with **`defusedxml.sax`** and a `ContentHandler` (`startElement`/`characters`/`endElement`), streaming, so a 10k-watchlist file doesn't build a tree in memory |
| **XML generation** | `negotiation.py` converts any response model to XML (ElementTree builder, with the root element named after the resource). Atom feeds are built by hand with the DOM API (`xml.dom.minidom.Document().createElementNS(...)`) |
| **XML ↔ JSON equivalence** (TD2) | Every resource exists in both representations. Document the mapping rules (lists → repeated child elements, null → absent element, attributes for ids) in the report |
| **JSON object model** (Ch.2) | `json.load` / pydantic for small files and request bodies |
| **JSON streaming model** (Ch.2) | `ijson` for the 18.8 MB HackerOne scope file. `scripts/bench_json.py` prints a time and peak-memory comparison |
| **HTTP methods, safety, idempotence** (HTTP chapter) | GET (safe), PUT and DELETE (idempotent), POST (neither), PATCH. Status codes and headers as in §6.1 |
| **HTTP headers** | `Accept`, `Content-Type`, `Location`, `ETag`/`If-None-Match`/`If-Match`, `Retry-After`, `Link`, `Cache-Control` on feeds |
| **Service-oriented architecture** (Ch.3) | Bounty Radar is a **provider** (REST API) and a **consumer** (certstream, GitHub raw). Hunters' Discord webhooks make it a service *calling* other services (composition) |
| **REST vs SOAP** (Ch.3) | Report section: why REST plus OpenAPI fits (streaming, browser and Discord clients, lightweight JSON/XML); SOAP intentionally not implemented |
| **Postman** (TD3) | §11 |

| NoSQL course item | Where |
|---|---|
| **Kafka** | 3 topics, partitions and keys, 4 consumer groups reading the same topic independently, offset reset → **replay** demo, retention policies |
| **Redis** | sets as an inverted index, `SET NX EX` dedupe, counters with TTL, sorted-set leaderboard, pub/sub, rate limiting |
| **MongoDB** | document model for heterogeneous program data, TTL index, unique index for idempotent inserts, text index, aggregation (`/stats` hits per platform per day) |

Security note on XML: always use **`defusedxml`**, never raw `xml.dom.minidom` or `xml.sax` on untrusted input. XXE and "billion laughs" attacks are exactly what a security audience will test. Include a test that a billion-laughs payload is rejected.

---

## 8. Project structure & tech stack

```
bounty-radar/
├── README.md                     ← this file
├── docker-compose.yml            ← kafka, kafka-init, redis, mongo, certstream (+ optional kafka-ui)
├── infra/certstream/config.yaml  ← see §9.2
├── .env.example                  ← KAFKA_BOOTSTRAP, REDIS_URL, MONGO_URL, CERTSTREAM_URL, SCOPE_SYNC_INTERVAL…
├── pyproject.toml
├── bounty_radar/
│   ├── config.py                 ← pydantic-settings
│   ├── models/                   ← pydantic: Program, ScopeRule, Hit, Hunter, Watchlist, errors
│   ├── db/{mongo.py, redis.py, kafka.py}
│   ├── scope/{normalize.py, index.py, match.py, scoring.py}
│   ├── pipeline/{ingestor.py, scope_sync.py, matcher.py, hit_writer.py, notifier.py, live_fanout.py}
│   ├── xml/{negotiation.py, dom_parser.py, sax_import.py, atom.py, schemas/watchlist.xsd}
│   └── api/{main.py, deps.py (auth, rate limit, negotiation), routers/{hunters,watchlists,programs,hits,feeds,scope_changes,stats,health}.py, sse.py}
├── scripts/{create_topics.py, bench_json.py, record.py, replay.py, seed_demo.py, run_all.sh}
├── postman/{BountyRadar.postman_collection.json, local.postman_environment.json}
├── samples/{watchlist.xml, watchlists_bulk.xml, billion_laughs.xml}
└── tests/{test_normalize.py, test_match.py, test_scoring.py, test_negotiation.py, test_xml_parsers.py, test_watchlists_api.py}
```

**Python 3.12** (not the system 3.14; see §9.1). Dependencies:
- **API:** `fastapi`, `uvicorn[standard]`, `pydantic>=2`, `pydantic-settings`, `sse-starlette`
- **Stores and streaming:** `aiokafka`, `redis>=5` (asyncio), `pymongo>=4.10`, `websockets`
- **HTTP and parsing:** `httpx`, `orjson`, `ijson`, `tldextract`
- **XML:** `defusedxml`, `lxml`
- **Dev:** `pytest`, `pytest-asyncio`, `mongomock-motor` or a real Mongo container, `fakeredis`

---

## 9. Local environment constraints & gotchas

### 9.1 Machine (checked 2026-11-20)
- **6 GB RAM, almost fully used**, 8 cores. Keep the stack lean:
  - **Kafka:** `apache/kafka` image, KRaft single node, `KAFKA_HEAP_OPTS=-Xmx512m -Xms256m`.
  - **MongoDB:** `mongo:7` with `--wiredTigerCacheSizeGB 0.25`.
  - **Redis:** `redis:7-alpine` with `--maxmemory 256mb`.
  - **certstream-server-go:** reduce `buffer_sizes` (websocket 100, ctlog 300, dispatcher 3000).
  - **Kafka UI:** optional; start it only for the demo.
  - Run the Python processes locally in a venv rather than in containers, to save memory.
  - Ask the user to close heavy apps before `docker compose up`.
- Docker 29.5.3 and Compose v5.1.4 are installed.
- The system Python is **3.14**, and some wheels (lxml, orjson, aiokafka's C extension) may lag. Use **`uv`** to get **Python 3.12** (`uv python install 3.12 && uv venv -p 3.12`), and install uv if missing.
- `postman` in the shell is an alias for the desktop app (`DISABLE_WAYLAND=1 postman`). Check whether the **Postman CLI** is a separate binary (`command -v postman-cli`, `\postman --version`, or `~/.postman/postman`). Fallback: `npx newman run …` (newman isn't installed).

### 9.2 certstream-server-go config (must change from defaults)
```yaml
webserver:
  listen_addr: "0.0.0.0"
  listen_port: 8080
  whitelist: []            # default 127.0.0.1/8 would BLOCK connections coming through Docker's network/port mapping
  lite_url: "/"
  full_url: "/full-stream"
  domains_only_url: "/domains-only"
prometheus:
  enabled: false
general:
  recovery:
    enabled: false         # default true would replay every log FROM INDEX 0 (millions of certs) → disable
  buffer_sizes: {websocket: 100, ctlog: 300, dispatcher: 3000}
  drop_old_logs: true
# stream_processing: native Kafka output is the FALLBACK if the Python ingestor can't keep up
```
Before writing the parser, verify the actual message format with a quick WebSocket client, plus the `example.json` endpoint.

### 9.3 Other gotchas
- `tldextract` downloads the public suffix list on first use unless you pass `suffix_list_urls=()`. Use the bundled snapshot.
- GitHub raw: fetch with a normal User-Agent, honor ETags, and sync at most hourly.
- The Kafka advertised listener must be reachable from the host (`PLAINTEXT_HOST://localhost:9092`) because the Python processes run outside Docker.
- SSE through uvicorn: make sure the response isn't buffered, and send a keep-alive comment every 15 s.
- **Never put personal data** (the user's email etc.) in outgoing request headers or User-Agents.

---

## 10. Two-day build plan

### Day 1: the pipeline (the NoSQL course core)
| # | Task | Done when |
|---|---|---|
| 1 | Scaffold the repo, `pyproject`, uv venv (3.12), `docker-compose.yml`, certstream config | `docker compose up -d` gives all containers healthy within the memory budget |
| 2 | Quick WebSocket probe of certstream, then write `ingestor` → `ct.certs` | `kafka-console-consumer` shows records; `/stats`-style Redis counter shows certs/min |
| 3 | `scope/normalize.py` + unit tests covering the messy cases in §1.2 | Tests pass for all 4 platforms and every pattern type |
| 4 | `scope_sync`: ijson for H1, upsert programs, versioned Redis index, diff → `scope.changes` | MongoDB has ~950 programs; `scope:current` is set; a second run emits 0 changes |
| 5 | `matcher` + `scoring` + dedupe → `hits` | Real hits appear in `hits` within minutes (big wildcard programs produce them constantly) |
| 6 | `hit_writer` (+ leaderboard), `live_fanout` | Hits in MongoDB, TTL index present, `hits.live` publishes |
| 7 | `scripts/record.py` + `replay.py`, `bench_json.py` | You can replay 10 minutes of recorded certificates; benchmark numbers printed |

### Day 2: the API (the Web Services course core)
| # | Task | Done when |
|---|---|---|
| 8 | FastAPI skeleton, error model, auth (API keys), Redis rate limit, `/health`, `/stats`, `/about` | 401/429 behave correctly |
| 9 | Hunters + **watchlists CRUD** with full HTTP semantics (201+Location, ETag/304, If-Match/412, 204, 404, 409, 422) | Integration tests pass |
| 10 | Programs, hits (cursor pagination, Link header), scope-changes endpoints | |
| 11 | **Content negotiation** (JSON ⇄ XML, 406/415), DOM body parsing, XSD validation (400 vs 422), SAX import, XML export, billion-laughs test | `test_negotiation.py` and `test_xml_parsers.py` pass |
| 12 | Atom feeds (DOM-built) | Feed opens in an RSS reader and validates at validator.w3.org/feed (or the feedparser library) |
| 13 | `notifier`: watchlist matching, generic/Discord/Slack formats, HMAC, retries, throttle, delivery log; SSE endpoints | A Discord webhook receives real hits |
| 14 | **Postman collection + environment + tests** (§11), run with the Postman CLI (or newman) | 0 failed assertions |
| 15 | `scripts/run_all.sh`, final README "Quick start" section, report notes (course mapping tables in §7) | A fresh clone works by following the README |

**If behind schedule, cut in this order:** Slack format → PATCH → SSE per watchlist (keep global) → throttle/digest → scope-change Atom feed.
**Never cut:** CRUD semantics, XML negotiation with DOM/SAX/XSD, ijson, Kafka consumer groups/replay, Postman.

---

## 11. Postman collection

`postman/BountyRadar.postman_collection.json` with folders that run in order. The environment holds `baseUrl`, `apiKey`, `watchlistId`, `etag`, `programId`.
1. **Health & public:** `GET /health` (200, all deps `ok`); `GET /programs?platform=hackerone` (200, array, captures `programId`); `GET /programs/{{programId}}` (captures `ETag`) followed by the same request with `If-None-Match` → **304**.
2. **Auth:** `POST /hunters` → 201, `Location` header present, store `apiKey`; duplicate handle → 409; `GET /hunters/me` without a key → 401.
3. **Watchlists CRUD:**
   - `POST` (JSON) → 201 + `Location`; store `watchlistId`.
   - `POST` with an unknown program → 422.
   - `GET` → 200; `PUT` → 200; the same `PUT` again gives an identical body (idempotence).
   - `PUT` with a stale `If-Match` → 412; `PATCH active=false` → 200.
   - `DELETE` → 204; `DELETE` again → 404; `GET` → 404.
4. **XML:**
   - `GET /programs/{{programId}}` with `Accept: application/xml` → XML, `Content-Type` check.
   - `Accept: text/csv` → 406.
   - `POST /watchlists` with an XML body → 201.
   - Malformed XML → 400; well-formed but invalid against the XSD → 422.
   - SAX bulk import → 201; billion-laughs → 400.
   - `GET /feeds/programs/{{programId}}.atom` → `application/atom+xml`.
5. **Hits & stats:** `GET /hits?min_score=50&limit=5` → `next_cursor` present when more exist; `GET /stats` → `certs_per_minute` > 0.
6. **Rate limit:** a tight loop (collection runner iterations) until 429 with a `Retry-After` header.

Every request has `pm.test(...)` assertions on status, headers and the JSON or XML body (`xml2Json` for XML). Run it with:
```bash
postman collection run postman/BountyRadar.postman_collection.json -e postman/local.postman_environment.json
```
Fallback: `npx newman run …` with the same arguments.

---

## 12. Demo script (≈8 minutes)
1. `docker compose up -d` and `scripts/run_all.sh`. Show `GET /stats`: thousands of certificates per minute flowing through Kafka.
2. Show `GET /programs/hot`: the programs getting the most new hosts today.
3. Register a hunter (Postman), then create a watchlist on a hot program with a **Discord webhook**. Live hits land in Discord during the demo.
4. Open `GET /hits/stream` (SSE) in the browser: the live firehose.
5. Content negotiation: the same resource as JSON and as XML; XSD rejection (422) vs malformed XML (400); open an Atom feed in an RSS reader.
6. Kafka: show the 3 consumer groups on `hits` (CLI or Kafka UI). Stop `notifier`, wait, restart it, and it catches up from its committed offset. Then reset the `store` group's offsets to replay the last hour.
7. Show the `scripts/bench_json.py` output: ijson vs json.load memory on the 18.8 MB file.
8. Run the Postman collection: all green.

---

## 13. Definition of done
- [ ] `docker compose up` plus `run_all.sh` start everything on the 6 GB machine without swapping to death.
- [ ] Real CT certificates flow end to end, and real in-scope hits are produced, stored and delivered.
- [ ] Full CRUD on watchlists with correct status codes and headers (201/Location, 200, 204, 304, 400, 401, 404, 406, 409, 412, 415, 422, 429).
- [ ] JSON ⇄ XML negotiation on every resource; DOM parsing for bodies, SAX for bulk import, XSD validation, defusedxml protection.
- [ ] ijson streaming used for the big scope file, with the benchmark documented.
- [ ] Atom feeds valid.
- [ ] Kafka: 3 topics, 4+ consumer groups, replay demonstrated. Redis: index, dedupe, counters, leaderboard, pub/sub, rate limit. MongoDB: TTL plus unique indexes.
- [ ] Postman collection passes with 0 failures.
- [ ] pytest passes (normalize, match, scoring, negotiation, XML parsers, watchlist API).
- [ ] The README has an up-to-date Quick start section and attribution.

---

## 14. Ethics, legal & security
- **Passive only.** Bounty Radar reads public CT logs and public scope data. It **never** probes, resolves or scans target hosts. Testing is the hunter's job, under each program's rules.
- Only **public** programs' **in-scope** assets are alerted on, and out-of-scope rules always win. Show program rules and links in every hit so hunters check policy first.
- **SSRF protection on webhooks.** Validate on create/update *and* at delivery time: https only, resolve the hostname, and reject private, loopback, link-local and metadata IPs (`169.254.169.254`). Don't follow redirects.
- API keys are stored hashed and shown only once. Feed tokens are separate from API keys and revocable.
- Use defusedxml everywhere (XXE and entity-expansion attacks).
- Attribute sources in `/about`: CT log operators, certstream-server-go (license), and arkadiyt/bounty-targets-data (license).
- Don't commit secrets. Keep `.env` out of git and provide `.env.example`.

---

## 15. Stretch goals (only after the definition of done)
- **Brand Watch** (second audience on the same pipeline): companies register brand names and get alerted on lookalike domains (homoglyphs, typosquats such as `paypa1`, `pay-pal-login`) with Levenshtein or confusables matching in the matcher.
- RedisBloom filter for `seen:*` dedupe, to save memory at scale.
- A small dashboard page (static HTML + SSE) for the demo.
- Seed "seen" hosts from crt.sh for demo programs to avoid warm-up false "new" hits.
- Per-hunter digest emails, Telegram format.
