from collections import Counter

import pytest

from bounty_radar.scope.normalize import SkipRule, make_rule, normalize_scope_string
from bounty_radar.scope.platforms import normalize_program


@pytest.mark.parametrize("raw,kind,pattern,rd", [
    ("*.arlocloud.com", "suffix", "arlocloud.com", "arlocloud.com"),
    ("*-prod.arlo.com", "glob", "*-prod.arlo.com", "arlo.com"),
    ("*dev*.arlo.com", "glob", "*dev*.arlo.com", "arlo.com"),
    ("*app.simple-reports.com", "glob", "*app.simple-reports.com", "simple-reports.com"),
    ("https://fcu.eu-west-2.outscale.com", "exact", "fcu.eu-west-2.outscale.com", "outscale.com"),
    ("https://api.example.com:8443/v2?x=1", "exact", "api.example.com", "example.com"),
    ("Example.COM", "exact", "example.com", "example.com"),
    ("<your-own-1password-account>.1password.com", "suffix", "1password.com", "1password.com"),
    ("https://*.Shop.example.co.uk/path", "suffix", "shop.example.co.uk", "example.co.uk"),
    (".example.org", "suffix", "example.org", "example.org"),
    ("example.com (production)", "exact", "example.com", "example.com"),
    ("casino.*.betmgm.com", "glob", "casino.*.betmgm.com", "betmgm.com"),
])
def test_normalize_messy(raw, kind, pattern, rd):
    assert normalize_scope_string(raw) == (kind, pattern, rd)


@pytest.mark.parametrize("raw,reason", [
    ("", "empty"),
    ("10.0.0.0/8", "ip"),
    ("192.168.1.1", "ip"),
    ("*.com", "public_suffix"),
    ("*.co.uk", "public_suffix"),
    ("example.*", "unindexable_glob"),
    ("localhost", "no_dot"),
    ("com.example.android", None),  # looks like a host; platform type filter removes app ids
])
def test_skips(raw, reason):
    if reason is None:
        normalize_scope_string(raw)
        return
    with pytest.raises(SkipRule) as e:
        normalize_scope_string(raw)
    assert e.value.reason == reason


def test_glob_regex_semantics():
    r = make_rule("p", "hackerone", "*-prod.arlo.com", True)
    assert r.matches("api-prod.arlo.com")
    assert r.matches("a.b-prod.arlo.com")  # leading * spans labels
    assert not r.matches("api-dev.arlo.com")
    inner = make_rule("p", "hackerone", "casino.*.betmgm.com", True)
    assert inner.matches("casino.nj.betmgm.com")
    assert not inner.matches("casino.a.b.betmgm.com")  # inner * stays in one label


def test_suffix_excludes_apex():
    r = make_rule("p", "hackerone", "*.example.com", True)
    assert r.matches("a.example.com") and not r.matches("example.com")


def test_rule_id_stable_and_distinct():
    a = make_rule("p1", "hackerone", "*.x.com", True)
    b = make_rule("p1", "hackerone", "*.x.com", False)
    c = make_rule("p2", "hackerone", "*.x.com", True)
    d = make_rule("p1", "hackerone", "*.x.com", True, exclude=True)
    assert a.rule_id == b.rule_id
    assert len({a.rule_id, c.rule_id, d.rule_id}) == 3


H1 = {"handle": "acme", "name": "Acme", "url": "https://hackerone.com/acme", "offers_bounties": True,
      "submission_state": "open", "targets": {
          "in_scope": [
              {"asset_identifier": "*.acme.com", "asset_type": "WILDCARD", "eligible_for_bounty": True},
              {"asset_identifier": "https://api.acme.io/v1", "asset_type": "URL", "eligible_for_bounty": False},
              {"asset_identifier": "com.acme.app", "asset_type": "GOOGLE_PLAY_APP_ID", "eligible_for_bounty": True},
              {"asset_identifier": "10.0.0.0/8", "asset_type": "CIDR", "eligible_for_bounty": True},
          ],
          "out_of_scope": [{"asset_identifier": "blog.acme.com", "asset_type": "URL"}]}}
BC = {"name": "Bc ", "url": "https://bugcrowd.com/engagements/bc-prog", "max_payout": 5000, "targets": {
    "in_scope": [{"type": "website", "target": "https://*.bc.com", "uri": ""},
                 {"type": "android", "target": "com.bc"}], "out_of_scope": []}}
IT = {"handle": "prog", "company_handle": "co", "name": "It", "url": "u", "status": "open",
      "max_bounty": {"value": 1000, "currency": "EUR"}, "targets": {
          "in_scope": [{"type": "url", "endpoint": "<tenant>.it.com"}], "out_of_scope": []}}
YWH = {"id": "ywh-prog", "name": "Y", "public": True, "disabled": True, "max_bounty": 0, "targets": {
    "in_scope": [{"type": "web-application", "target": "https://y.fr/"}], "out_of_scope": []}}


@pytest.mark.parametrize("platform,rec,pid,n_in,n_out,active,bounty", [
    ("hackerone", H1, "hackerone:acme", 2, 1, True, True),
    ("bugcrowd", BC, "bugcrowd:bc-prog", 1, 0, True, True),
    ("intigriti", IT, "intigriti:co-prog", 1, 0, True, True),
    ("yeswehack", YWH, "yeswehack:ywh-prog", 1, 0, False, False),
])
def test_platforms(platform, rec, pid, n_in, n_out, active, bounty):
    stats = Counter()
    doc, rules = normalize_program(platform, rec, stats)
    assert doc["_id"] == pid and doc["active"] is active and doc["offers_bounty"] is bounty
    assert sum(not r.exclude for r in rules) == n_in
    assert sum(r.exclude for r in rules) == n_out


def test_h1_eligibility_and_skip_stats():
    stats = Counter()
    _, rules = normalize_program("hackerone", H1, stats)
    by = {r.pattern: r for r in rules}
    assert by["acme.com"].bounty_eligible and not by["api.acme.io"].bounty_eligible
    assert stats["skipped_type:GOOGLE_PLAY_APP_ID"] == 1 and stats["skipped_type:CIDR"] == 1
