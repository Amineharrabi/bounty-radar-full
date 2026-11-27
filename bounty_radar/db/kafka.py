from __future__ import annotations

import orjson
from aiokafka import AIOKafkaConsumer, AIOKafkaProducer, TopicPartition
from aiokafka.admin import AIOKafkaAdminClient, NewTopic

from bounty_radar.config import TOPICS, settings


def _key(k):
    return k.encode() if isinstance(k, str) else k


def producer(**kw) -> AIOKafkaProducer:
    opts = dict(
        bootstrap_servers=settings.kafka_bootstrap,
        value_serializer=orjson.dumps,
        key_serializer=_key,
        linger_ms=50,
        compression_type="gzip",
    )
    opts.update(kw)
    return AIOKafkaProducer(**opts)


def consumer(*topics: str, group_id: str | None, offset_reset: str = "latest", **kw) -> AIOKafkaConsumer:
    opts = dict(
        bootstrap_servers=settings.kafka_bootstrap,
        group_id=group_id,
        value_deserializer=orjson.loads,
        auto_offset_reset=offset_reset,
        enable_auto_commit=False,
    )
    opts.update(kw)
    return AIOKafkaConsumer(*topics, **opts)


def admin() -> AIOKafkaAdminClient:
    return AIOKafkaAdminClient(bootstrap_servers=settings.kafka_bootstrap, request_timeout_ms=5000)


async def create_topics() -> list[str]:
    a = admin()
    await a.start()
    try:
        existing = set(await a.list_topics())
        new = [
            NewTopic(name, cfg["partitions"], 1, topic_configs={"retention.ms": str(cfg["retention_ms"])})
            for name, cfg in TOPICS.items() if name not in existing
        ]
        if new:
            await a.create_topics(new)
        return [t.name for t in new]
    finally:
        await a.close()


async def consumer_lag(a: AIOKafkaAdminClient, end_consumer: AIOKafkaConsumer, group: str, topic: str) -> dict:
    """Lag per partition = log end offset - committed offset of the group."""
    parts = [TopicPartition(topic, p) for p in range(TOPICS[topic]["partitions"])]
    committed = await a.list_consumer_group_offsets(group, partitions=parts)
    ends = await end_consumer.end_offsets(parts)
    out = {}
    for tp in parts:
        c = committed.get(tp)
        c_off = c.offset if c is not None and c.offset >= 0 else None
        end = ends.get(tp, 0)
        out[str(tp.partition)] = {"end": end, "committed": c_off, "lag": (end - c_off) if c_off is not None else end}
    return out


async def topic_retention_ms(a: AIOKafkaAdminClient, topics: list[str]) -> dict[str, int | None]:
    """retention.ms per topic from DescribeConfigs (None when the broker does not report it)."""
    from aiokafka.admin import ConfigResource, ConfigResourceType

    out: dict[str, int | None] = {t: None for t in topics}
    if not topics:
        return out
    responses = await a.describe_configs(
        [ConfigResource(ConfigResourceType.TOPIC, t, configs={"retention.ms": None}) for t in topics])
    for resp in responses:
        for res in getattr(resp, "resources", []):
            # (error_code, error_message, resource_type, resource_name, config_entries)
            name, entries = res[3], res[4]
            for entry in entries:
                if entry[0] == "retention.ms" and entry[1] is not None:
                    try:
                        out[name] = int(entry[1])
                    except ValueError:
                        pass
    return out


async def topic_partitions(a: AIOKafkaAdminClient, topics: list[str]) -> dict[str, list[int]]:
    """Partition ids per topic from cluster metadata."""
    meta = await a.describe_topics(topics)
    return {t["topic"]: sorted(p["partition"] for p in t.get("partitions", [])) for t in meta}
