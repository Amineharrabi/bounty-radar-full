"""API keys and webhook SSRF protection (README §14)."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import secrets
import socket
from urllib.parse import urlsplit

from bounty_radar.config import settings


def new_api_key() -> tuple[str, str, str]:
    """Return (full_key, prefix, sha256 hash). Only the hash is stored."""
    prefix = secrets.token_hex(4)
    key = f"br_{prefix}_{secrets.token_urlsafe(24)}"
    return key, prefix, hash_key(key)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def parse_key_prefix(key: str) -> str | None:
    parts = key.split("_", 2)
    if len(parts) != 3 or parts[0] != "br" or not parts[1]:
        return None
    return parts[1]


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class UnsafeWebhook(ValueError):
    pass


def _ip_is_blocked(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
            or ip.is_unspecified or str(ip) == "169.254.169.254")


async def check_webhook_url(url: str) -> list[str]:
    """https only, resolve host, reject private/loopback/link-local/metadata IPs. Returns resolved IPs."""
    parts = urlsplit(url)
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise UnsafeWebhook("webhook url must be https with a hostname")
    if parts.username or parts.password:
        raise UnsafeWebhook("credentials in webhook url are not allowed")
    host = parts.hostname
    try:
        infos = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(host, parts.port or 443, type=socket.SOCK_STREAM), timeout=5)
    except (OSError, asyncio.TimeoutError) as e:
        raise UnsafeWebhook(f"cannot resolve webhook host {host}: {e}") from e
    ips = sorted({i[4][0] for i in infos})
    if not settings.allow_private_webhooks:
        for ip in ips:
            if _ip_is_blocked(ipaddress.ip_address(ip.split("%")[0])):
                raise UnsafeWebhook(f"webhook host resolves to a blocked address ({ip})")
    return ips
