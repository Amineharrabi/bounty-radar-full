import redis.asyncio as aioredis

from bounty_radar.config import settings


def client() -> aioredis.Redis:
    return aioredis.from_url(settings.redis_url, decode_responses=True, socket_connect_timeout=3)
