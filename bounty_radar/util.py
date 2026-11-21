import datetime as dt
import logging
import re
import sys

import tldextract

# Bundled public-suffix snapshot only: never touches the network at runtime.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


def regdomain(host: str) -> str:
    """Registrable domain (eTLD+1) or '' if host is a bare public suffix."""
    r = _EXTRACT(host)
    if not r.suffix or not r.domain:
        return ""
    return f"{r.domain}.{r.suffix}"


def is_public_suffix(host: str) -> bool:
    r = _EXTRACT(host)
    return bool(r.suffix) and not r.domain


def valid_hostname(host: str) -> bool:
    return bool(HOST_RE.match(host))


def utcnow() -> dt.datetime:
    # millisecond precision = what MongoDB stores, so responses are stable across reads
    t = dt.datetime.now(dt.timezone.utc)
    return t.replace(microsecond=t.microsecond // 1000 * 1000)


def ts_to_dt(ts: float | int | None) -> dt.datetime | None:
    if ts is None:
        return None
    try:
        return dt.datetime.fromtimestamp(float(ts), dt.timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def minute_key(t: dt.datetime | None = None) -> str:
    return (t or utcnow()).strftime("%Y%m%d%H%M")


def day_key(t: dt.datetime | None = None) -> str:
    return (t or utcnow()).strftime("%Y%m%d")


def setup_logging(name: str) -> logging.Logger:
    logging.basicConfig(
        level=logging.INFO,
        format=f"%(asctime)s [{name}] %(levelname)s %(message)s",
        stream=sys.stdout,
    )
    logging.getLogger("aiokafka").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    return logging.getLogger(name)


def windows_event_loop_policy() -> None:
    """aiokafka/redis work on the default Windows loop; uvloop is not used."""
    if sys.platform == "win32":
        import asyncio
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
