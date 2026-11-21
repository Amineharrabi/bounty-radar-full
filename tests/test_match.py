import fakeredis.aioredis
import pytest

from bounty_radar.pipeline.matcher import Matcher
from bounty_radar.scope.index import ScopeIndex, activate_version, load_index, write_index
from bounty_radar.scope.match import match_cert, match_host, parents
from bounty_radar.scope.normalize import make_rule


def build_index():
    idx = ScopeIndex(1)
    for pid, raw, ex in [
        ("h:acme", "*.acme.com", False),
        ("h:acme", "*.corp.acme.com", True),          # exclusion wins
        ("h:acme", "legacy.acme.com", True),
        ("h:arlo", "*-prod.arlo.com", False),
        ("h:arlo", "*dev*.arlo.com", False),
        ("b:other", "shop.acme.com", False),          # second program on same domain
        ("b:other", "*.acme.com", False),
    ]:
        idx.add(make_rule(pid, pid.split(":")[0], raw, True, ex))
    idx.programs = {"h:acme": {"name": "Acme", "offers_bounty": True}}
    return idx


def test_parents_stop_at_regdomain():
    assert list(parents("a.b.example.co.uk", "example.co.uk")) == ["b.example.co.uk", "example.co.uk"]
    assert list(parents("example.com", "example.com")) == []


def test_suffix_match_and_apex():
    idx = build_index()
    assert {m.rule.program_id for m in match_host(idx, "staging.acme.com")} == {"h:acme", "b:other"}
    assert match_host(idx, "acme.com") == []


def test_exclusions_win():
    idx = build_index()
    assert [m.rule.program_id for m in match_host(idx, "vpn.corp.acme.com")] == ["b:other"]
    assert [m.rule.program_id for m in match_host(idx, "legacy.acme.com")] == ["b:other"]


def test_most_specific_rule_per_program():
    idx = build_index()
    ms = {m.rule.program_id: m.rule.kind for m in match_host(idx, "shop.acme.com")}
    assert ms["b:other"] == "exact"


def test_glob():
    idx = build_index()
    assert [m.rule.pattern for m in match_host(idx, "api-prod.arlo.com")] == ["*-prod.arlo.com"]
    assert [m.rule.pattern for m in match_host(idx, "mydev2.arlo.com")] == ["*dev*.arlo.com"]
    assert match_host(idx, "www.arlo.com") == []


def test_wildcard_cert_and_case():
    idx = build_index()
    ms = match_host(idx, "*.Internal.ACME.com.")
    assert ms and ms[0].host == "internal.acme.com" and ms[0].is_wildcard_cert


def test_invalid_hosts_ignored():
    idx = build_index()
    assert match_host(idx, "not a host") == [] and match_host(idx, "com") == []


def test_match_cert_dedupes_within_cert():
    idx = build_index()
    ms = match_cert(idx, ["a.acme.com", "A.acme.com", "*.a.acme.com"])
    assert sorted(m.dedupe_key for m in ms) == ["b:other|a.acme.com", "h:acme|a.acme.com"]


@pytest.fixture
async def r():
    client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    yield client
    await client.aclose()


async def test_redis_index_roundtrip_and_switch(r):
    rules = [make_rule("h:acme", "hackerone", "*.acme.com", True),
             make_rule("h:acme", "hackerone", "x.acme.com", True, exclude=True),
             make_rule("h:arlo", "hackerone", "*dev*.arlo.com", False)]
    await write_index(r, 1, rules, {"h:acme": {"name": "Acme"}})
    await activate_version(r, 1)
    assert await r.smembers("scope:v1:suffix:acme.com") == {f"h:acme|{rules[0].rule_id}"}
    idx = await load_index(r)
    assert idx.version == 1 and len(idx) == 2 and idx.excluded("h:acme", "x.acme.com")
    await write_index(r, 2, rules[:1], {})
    await activate_version(r, 2)
    assert await r.get("scope:current") == "2"
    assert [k async for k in r.scan_iter("scope:v1:*")] == []  # old version cleaned up


async def test_matcher_dedupe(r):
    await write_index(r, 1, [make_rule("h:acme", "hackerone", "*.acme.com", True)],
                      {"h:acme": {"name": "Acme", "offers_bounty": True, "url": "u"}})
    await activate_version(r, 1)
    m = Matcher(r)
    await m.reload()
    cert = {"domains": ["staging.acme.com"], "seen": 1.0, "issuer": "LE"}
    first = await m.process(cert)
    assert len(first) == 1 and first[0]["score"] >= 50 and first[0]["program_name"] == "Acme"
    assert await m.process(cert) == []  # seen within 30 days -> not new
