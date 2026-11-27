"""Certificate history lookups: is a matched hostname really new, or a renewed certificate?

A host is first seen by Bounty Radar either because it was just created (what hunters want) or because an
existing host renewed its certificate (Let's Encrypt renews every ~60 days). Measured on live data, about 97%
of first sightings on a fresh start are renewals. To tell them apart we ask public CT search engines for
certificates naming the exact same host:

    renewal   at least one certificate with not_before older than the novelty window (default 48 h)
    new       no such certificate: no earlier certificate for this exact name in CT
    unknown   no source could answer (rate limit, outage); the caller retries later

Sources, in order: Cert Spotter (SSLMate API, reliable, rate limited: set CERTSPOTTER_TOKEN for more),
then crt.sh's JSON endpoint (no hard limit, frequently overloaded). Cert Spotter only returns *unexpired*
certificates, so a "new" from Cert Spotter is confirmed with crt.sh (which keeps expired ones) when crt.sh is
available; that costs one crt.sh request for the few percent of candidates that look new.

Budget savers (Cert Spotter allows ~100 requests/h unauthenticated):
  * renewal verdicts are cached in Redis (history:{name});
  * every other name of an older certificate returned by a lookup is cached as a renewal too ("sibling"):
    that name provably appeared in a certificate older than any later detection's cutoff. One lookup for one
    name of a mass-SAN certificate settles all its renewed names;
  * Cert Spotter returns the oldest issuances first, so pagination stops as soon as a renewal is proven;
  * any failure (HTTP error, timeout, connection error) pauses the source (history:blocked:{source}) so the
    following candidates do not each wait for the same dead source.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import logging
import time
from dataclasses import asdict, dataclass
from typing import Callable

import httpx
import orjson

from bounty_radar.config import settings
from bounty_radar.util import minute_key

log = logging.getLogger("history")

CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
CRTSH_URL = "https://crt.sh/"
SOURCE_HOSTS = {"api.certspotter.com": "certspotter", "crt.sh": "crtsh"}
TRANSPORT_PAUSE = {"certspotter": 60, "crtsh": 120}  # pause after a timeout / connection error (seconds)
LOOKUP_DEADLINE = 25      # seconds for one source lookup, all pages included
MAX_PAGES = 5             # Cert Spotter pages per lookup (oldest first, so page 1 normally decides)
SIBLING_CAP = 1000        # names cached from one lookup

Rows = list[tuple[list[str], str | None]]


@dataclass
class Verdict:
    novelty: str                    # new | renewal | unknown
    source: str | None = None       # certspotter | crtsh | certspotter+crtsh | cache | sibling
    earlier_certs: int = 0
    first_cert_not_before: str | None = None
    detail: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _ts(value: str | None) -> str | None:
    """Normalize 2026-08-01T00:00:00Z / 2026-08-01T00:00:00 / 2026-08-01 00:00:00 to a sortable UTC string."""
    if not value:
        return None
    v = value.strip().replace(" ", "T").rstrip("Z")
    return v[:19] if len(v) >= 10 else None


def cutoff_for(detected: dt.datetime, window: dt.timedelta) -> str:
    return (detected.astimezone(dt.timezone.utc) - window).strftime("%Y-%m-%dT%H:%M:%S")


def classify(names_and_dates: Rows, name: str, detected: dt.datetime,
             window: dt.timedelta) -> tuple[str, int, str | None]:
    """names_and_dates: (dns names of a certificate, its not_before). Returns (novelty, earlier, first)."""
    cutoff = cutoff_for(detected, window)
    older = sorted(nb for names, nb in ((n, _ts(d)) for n, d in names_and_dates)
                   if nb and nb < cutoff and name in names)
    if older:
        return "renewal", len(older), older[0]
    return "new", 0, None


class SourceUnavailable(Exception):
    def __init__(self, reason: str, retry_after: float | None = None):
        super().__init__(reason)
        self.reason, self.retry_after = reason, retry_after


async def certspotter(client: httpx.AsyncClient, host: str, done: Callable[[Rows], bool] | None = None) -> Rows:
    """Issuances naming `host` exactly (`host` may be "*.base"). `done(rows)` stops pagination early.

    Cert Spotter only returns wildcard-only certificates (names "*.base" but not "base") for
    domain=base when include_subdomains=true (verified live: five "*.x.dev.ikarem.io" namespaces with
    certificates since 2026-09-21 came back empty with include_subdomains=false), so wildcard names are
    queried with subdomains and then filtered to the exact "*.base" name by classify()."""
    wildcard = host.startswith("*.")
    domain = host[2:] if wildcard else host
    headers = {"Authorization": f"Bearer {settings.certspotter_token}"} if settings.certspotter_token else {}
    out: Rows = []
    after = None
    for _ in range(MAX_PAGES):
        params = {"domain": domain, "include_subdomains": "true" if wildcard else "false", "expand": "dns_names"}
        if after:
            params["after"] = after
        try:
            r = await client.get(CERTSPOTTER_URL, params=params, headers=headers)
        except httpx.HTTPError as e:
            raise SourceUnavailable(f"certspotter {type(e).__name__}", TRANSPORT_PAUSE["certspotter"]) from e
        if r.status_code == 429:
            raise SourceUnavailable("certspotter rate limited", _retry_after(r, 600))
        if r.status_code != 200:
            raise SourceUnavailable(f"certspotter HTTP {r.status_code}", 60)
        try:
            page = r.json()
        except ValueError as e:
            raise SourceUnavailable("certspotter returned no JSON", 60) from e
        if not isinstance(page, list):
            raise SourceUnavailable("certspotter unexpected payload", 60)
        out.extend(([n.lower() for n in x.get("dns_names", [])], x.get("not_before")) for x in page)
        if not page or len(page) < 100 or (done and done(out)):
            break
        after = page[-1].get("id")
    return out


async def crtsh(client: httpx.AsyncClient, host: str, done: Callable[[Rows], bool] | None = None) -> Rows:
    try:
        # crt.sh: "%" is its wildcard, so "%.base" finds the literal "*.base" identity (and other subdomains)
        q = "%." + host[2:] if host.startswith("*.") else host
        r = await client.get(CRTSH_URL, params={"q": q, "output": "json"})
    except httpx.HTTPError as e:
        raise SourceUnavailable(f"crt.sh {type(e).__name__}", TRANSPORT_PAUSE["crtsh"]) from e
    if r.status_code != 200 or "json" not in r.headers.get("content-type", ""):
        raise SourceUnavailable(f"crt.sh HTTP {r.status_code}", 120)
    try:
        rows = r.json() if r.content.strip() else []
    except ValueError as e:
        raise SourceUnavailable("crt.sh returned invalid JSON", 120) from e
    if not isinstance(rows, list):
        raise SourceUnavailable("crt.sh unexpected payload", 120)
    out = []
    for x in rows:
        names = [n.strip().lower() for n in (x.get("name_value") or "").split("\n")]
        if x.get("common_name"):
            names.append(str(x["common_name"]).lower())
        out.append((names, x.get("not_before") or x.get("entry_timestamp")))
    return out


def _retry_after(r: httpx.Response, default: float) -> float:
    try:
        return float(r.headers.get("retry-after", default))
    except ValueError:
        return default


SOURCES = {"certspotter": certspotter, "crtsh": crtsh}


class HistoryChecker:
    """Cached, source-failover history lookups. One instance per verifier process."""

    def __init__(self, r, client: httpx.AsyncClient | None = None):
        self.r = r
        self.client = client or httpx.AsyncClient(timeout=httpx.Timeout(15, connect=5),
                                                  headers={"User-Agent": settings.user_agent})
        hooks = self.client.event_hooks
        self.client.event_hooks = {"request": [*hooks.get("request", []), self._on_request],
                                   "response": [*hooks.get("response", []), self._on_response]}
        self.window = dt.timedelta(hours=settings.novelty_window_hours)
        self.sources = [s.strip() for s in settings.history_sources.split(",") if s.strip() in SOURCES]

    async def aclose(self):
        await self.client.aclose()

    # ---- budget accounting: stats:history_req:{source}:{minute}, stats:history_429:{source}:{minute} ----
    async def _count(self, metric: str, host: str):
        source = SOURCE_HOSTS.get(host)
        if not source:
            return
        try:
            k = f"stats:{metric}:{source}:{minute_key()}"
            await self.r.incr(k)
            await self.r.expire(k, 7200)
        except Exception:  # accounting must never break a lookup
            log.debug("history stats update failed", exc_info=True)

    async def _on_request(self, request: httpx.Request):
        await self._count("history_req", request.url.host)

    async def _on_response(self, response: httpx.Response):
        if response.status_code == 429:
            await self._count("history_429", response.request.url.host)

    async def _blocked(self, source: str) -> bool:
        until = await self.r.get(f"history:blocked:{source}")
        return bool(until) and float(until) > time.time()

    async def blocked_until(self) -> dict[str, float]:
        out = {}
        for s in self.sources:
            v = await self.r.get(f"history:blocked:{s}")
            if v and float(v) > time.time():
                out[s] = float(v)
        return out

    async def _pause(self, source: str, seconds: float):
        await self.r.set(f"history:blocked:{source}", time.time() + seconds, ex=int(seconds) + 5)

    async def _lookup(self, source: str, query_host: str, name: str, detected: dt.datetime,
                      reasons: list[str]) -> Rows | None:
        """Rows from one source, or None (reason appended, source paused on failure)."""
        if await self._blocked(source):
            reasons.append(f"{source} paused")
            return None

        def done(rows: Rows) -> bool:
            return classify(rows, name, detected, self.window)[0] == "renewal"

        try:
            return await asyncio.wait_for(SOURCES[source](self.client, query_host, done), LOOKUP_DEADLINE)
        except (SourceUnavailable, asyncio.TimeoutError) as e:
            if isinstance(e, SourceUnavailable):
                reason, pause = e.reason, e.retry_after or TRANSPORT_PAUSE[source]
            else:
                reason, pause = f"{source} lookup exceeded {LOOKUP_DEADLINE}s", TRANSPORT_PAUSE[source]
            reasons.append(reason)
            await self._pause(source, pause)
            log.info("history source %s unavailable for %s: %s (paused %ds)", source, name, reason, pause)
            return None

    async def _cache_siblings(self, rows: Rows, name: str, detected: dt.datetime, source: str):
        """Cache every other name of a certificate older than the cutoff as a renewal (exact, see module doc)."""
        cutoff = cutoff_for(detected, self.window)
        per: dict[str, tuple[int, str]] = {}
        for names, d in rows:
            nb = _ts(d)
            if not nb or nb >= cutoff:
                continue
            for n in set(names):
                if not n or n == name:
                    continue
                if n not in per and len(per) >= SIBLING_CAP:
                    continue
                cnt, first = per.get(n, (0, nb))
                per[n] = (cnt + 1, min(first, nb))
        if not per:
            return
        pipe = self.r.pipeline(transaction=False)
        for n, (cnt, first) in per.items():
            v = Verdict("renewal", "sibling", cnt, first,
                        f"named in a certificate from {first[:10]} (found via {name} on {source})")
            pipe.set(f"history:{n}", orjson.dumps(v.to_dict()), nx=True, ex=settings.history_cache_days * 86400)
        await pipe.execute()

    async def _renewal(self, name: str, source: str, earlier: int, first: str) -> Verdict:
        what = "valid certificates" if source == "certspotter" else "certificates"
        v = Verdict("renewal", source, earlier, first, f"{what} since {first[:10]}")
        await self.r.set(f"history:{name}", orjson.dumps(v.to_dict()), ex=settings.history_cache_days * 86400)
        return v

    async def check(self, name: str, detected: dt.datetime) -> Verdict:
        """name is the exact certificate name: 'app.x.com' or '*.ns.x.com'."""
        cached = await self.r.get(f"history:{name}")
        if cached:
            v = Verdict(**orjson.loads(cached))
            # A cached "new" is only valid inside the window; afterwards the host has history (its own cert).
            if v.novelty == "renewal":
                v.source = "sibling" if v.source == "sibling" else "cache"
                return v
        query_host = name  # sources handle "*.base" themselves (see certspotter())
        reasons: list[str] = []
        for source in self.sources:
            rows = await self._lookup(source, query_host, name, detected, reasons)
            if rows is None:
                continue
            await self._cache_siblings(rows, name, detected, source)
            novelty, earlier, first = classify(rows, name, detected, self.window)
            if novelty == "renewal":
                return await self._renewal(name, source, earlier, first)
            if source == "certspotter" and "crtsh" in self.sources:
                # Cert Spotter only knows unexpired certificates: confirm with crt.sh, which keeps expired ones.
                confirm: list[str] = []
                rows2 = await self._lookup("crtsh", query_host, name, detected, confirm)
                if rows2 is not None:
                    await self._cache_siblings(rows2, name, detected, "crtsh")
                    novelty, earlier, first = classify(rows2, name, detected, self.window)
                    if novelty == "renewal":
                        return await self._renewal(name, "crtsh", earlier, first)
                    return Verdict("new", "certspotter+crtsh", 0, None,
                                   "no earlier certificate for this exact name in CT")
                return Verdict("new", "certspotter", 0, None,
                               "no earlier unexpired certificate for this exact name in CT (crt.sh unavailable)")
            return Verdict("new", source, 0, None, "no earlier certificate for this exact name in CT")
        return Verdict("unknown", None, 0, None, "; ".join(reasons) or "no history source configured")
