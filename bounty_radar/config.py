from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    kafka_bootstrap: str = "localhost:9092"
    redis_url: str = "redis://localhost:6379/0"
    mongo_url: str = "mongodb://localhost:27017"
    mongo_db: str = "bountyradar"
    certstream_url: str = "ws://localhost:8080/"

    scope_sync_interval: int = 3600
    scope_data_base: str = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data"
    data_dir: str = "data"

    rate_limit_per_min: int = 120
    allow_private_webhooks: bool = False
    dedupe_ttl_days: int = 30
    public_base_url: str = "http://localhost:8000"
    # Generic UA, never personal data (README §9.3)
    user_agent: str = "BountyRadar/0.1 (university project)"
    # Operator token for /api/v1/admin/* and the /admin dashboard; empty = admin API disabled (503)
    admin_token: str = ""

    # "Is it really new?" verification (bounty_radar/history.py, pipeline/verifier.py)
    certspotter_token: str = ""            # optional SSLMate API key: raises Cert Spotter's rate limit
    history_sources: str = "certspotter,crtsh"
    novelty_window_hours: int = 48         # a certificate older than this before detection = renewal
    history_cache_days: int = 30           # cache renewal verdicts per host
    verify_max_wait_hours: int = 6         # unverifiable candidates are retried, then emitted as "unverified"


settings = Settings()

TOPICS = {
    "ct.certs": {"partitions": 3, "retention_ms": 24 * 3600 * 1000},
    "hits.candidates": {"partitions": 3, "retention_ms": 7 * 24 * 3600 * 1000},
    "hits": {"partitions": 3, "retention_ms": 7 * 24 * 3600 * 1000},
    "scope.changes": {"partitions": 1, "retention_ms": 30 * 24 * 3600 * 1000},
}
