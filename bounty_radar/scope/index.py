"""In-memory scope index + its versioned Redis representation (README §3.2, §5.2)."""
from __future__ import annotations

from collections import defaultdict

import orjson

from bounty_radar.scope.normalize import ScopeRule


class ScopeIndex:
    def __init__(self, version: int = 0):
        self.version = version
        self.exact: dict[str, list[ScopeRule]] = defaultdict(list)
        self.suffix: dict[str, list[ScopeRule]] = defaultdict(list)
        self.glob: dict[str, list[ScopeRule]] = defaultdict(list)
        self.exclude: dict[str, list[ScopeRule]] = defaultdict(list)
        self.programs: dict[str, dict] = {}

    def add(self, rule: ScopeRule) -> None:
        if rule.exclude:
            self.exclude[rule.program_id].append(rule)
        elif rule.kind == "exact":
            self.exact[rule.pattern].append(rule)
        elif rule.kind == "suffix":
            self.suffix[rule.pattern].append(rule)
        else:
            self.glob[rule.regdomain].append(rule)

    def excluded(self, program_id: str, host: str) -> bool:
        return any(r.matches(host) for r in self.exclude.get(program_id, ()))

    def __len__(self) -> int:
        return sum(len(v) for d in (self.exact, self.suffix, self.glob) for v in d.values())

    def stats(self) -> dict:
        return {
            "version": self.version,
            "exact": sum(map(len, self.exact.values())),
            "suffix": sum(map(len, self.suffix.values())),
            "glob": sum(map(len, self.glob.values())),
            "exclude": sum(map(len, self.exclude.values())),
            "programs": len(self.programs),
        }


async def write_index(r, version: int, rules: list[ScopeRule], programs: dict[str, dict]) -> None:
    """Write scope:v{version}:* keys. Caller flips scope:current afterwards (atomic switch)."""
    prefix = f"scope:v{version}"
    pipe = r.pipeline(transaction=False)
    n = 0
    for rule in rules:
        rj = orjson.dumps(rule.to_dict()).decode()
        pipe.hset(f"{prefix}:rules", rule.rule_id, rj)
        member = f"{rule.program_id}|{rule.rule_id}"
        if rule.exclude:
            pipe.sadd(f"{prefix}:exclude:{rule.program_id}", rj)
        elif rule.kind == "exact":
            pipe.sadd(f"{prefix}:exact:{rule.pattern}", member)
        elif rule.kind == "suffix":
            pipe.sadd(f"{prefix}:suffix:{rule.pattern}", member)
        else:
            pipe.sadd(f"{prefix}:glob:{rule.regdomain}", rj)
        n += 1
        if n % 2000 == 0:
            await pipe.execute()
    if programs:
        pipe.hset(f"{prefix}:programs", mapping={k: orjson.dumps(v).decode() for k, v in programs.items()})
    await pipe.execute()


async def activate_version(r, version: int) -> int | None:
    old = await r.get("scope:current")
    await r.set("scope:current", version)
    await r.publish("scope.updated", version)
    old_v = int(old) if old is not None else None
    if old_v is not None and old_v != version:
        await delete_version(r, old_v)
    return old_v


async def delete_version(r, version: int) -> int:
    deleted = 0
    batch = []
    async for key in r.scan_iter(match=f"scope:v{version}:*", count=1000):
        batch.append(key)
        if len(batch) >= 500:
            deleted += await r.unlink(*batch)
            batch = []
    if batch:
        deleted += await r.unlink(*batch)
    return deleted


async def load_index(r) -> ScopeIndex:
    cur = await r.get("scope:current")
    if cur is None:
        return ScopeIndex(0)
    version = int(cur)
    idx = ScopeIndex(version)
    rules = await r.hgetall(f"scope:v{version}:rules")
    for rj in rules.values():
        idx.add(ScopeRule.from_dict(orjson.loads(rj)))
    progs = await r.hgetall(f"scope:v{version}:programs")
    idx.programs = {k: orjson.loads(v) for k, v in progs.items()}
    return idx
