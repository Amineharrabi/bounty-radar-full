"""Per-platform adapters: raw bounty-targets-data records -> common program doc + ScopeRules."""
from __future__ import annotations

import re
from collections import Counter

from bounty_radar.scope.normalize import ScopeRule, SkipRule, make_rule

PLATFORMS = ("hackerone", "bugcrowd", "intigriti", "yeswehack")

# Only web assets are indexed; everything else is counted as skipped (verified type lists).
WEB_TYPES = {
    "hackerone": {"URL", "WILDCARD", "API"},
    "bugcrowd": {"website", "api"},
    "intigriti": {"url", "wildcard"},
    "yeswehack": {"web-application", "api", "wildcard"},
}


def _num(v) -> float | None:
    if isinstance(v, dict):
        v = v.get("value")
    try:
        return float(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def _slug(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "-", s or "").strip("-")


def program_doc(platform: str, rec: dict) -> dict:
    if platform == "hackerone":
        handle = rec.get("handle")
        offers = bool(rec.get("offers_bounties"))
        return dict(handle=handle, name=rec.get("name"), url=rec.get("url"), website=rec.get("website"),
                    offers_bounty=offers, max_bounty=None, active=rec.get("submission_state") == "open")
    if platform == "bugcrowd":
        url = rec.get("url") or ""
        handle = url.rstrip("/").rsplit("/", 1)[-1]
        mp = _num(rec.get("max_payout"))
        return dict(handle=handle, name=(rec.get("name") or "").strip(), url=url, offers_bounty=bool(mp and mp > 0),
                    max_bounty=mp, active=True, safe_harbor=rec.get("safe_harbor"))
    if platform == "intigriti":
        handle = f"{rec.get('company_handle')}-{rec.get('handle')}"
        mb = _num(rec.get("max_bounty"))
        return dict(handle=handle, name=rec.get("name"), url=rec.get("url"), offers_bounty=bool(mb and mb > 0),
                    max_bounty=mb, active=(rec.get("status") or "open") == "open")
    if platform == "yeswehack":
        handle = rec.get("id")
        mb = _num(rec.get("max_bounty"))
        return dict(handle=handle, name=rec.get("name"), url=f"https://yeswehack.com/programs/{handle}",
                    offers_bounty=bool(mb and mb > 0), max_bounty=mb,
                    active=not rec.get("disabled") and rec.get("public", True) is not False)
    raise ValueError(platform)


def _target_fields(platform: str, t: dict) -> tuple[str, str, bool | None]:
    if platform == "hackerone":
        return t.get("asset_identifier") or "", t.get("asset_type") or "", t.get("eligible_for_bounty")
    if platform == "bugcrowd":
        return t.get("target") or t.get("uri") or "", t.get("type") or "", None
    if platform == "intigriti":
        return t.get("endpoint") or "", t.get("type") or "", None
    return t.get("target") or "", t.get("type") or "", None


def normalize_program(platform: str, rec: dict, stats: Counter | None = None) -> tuple[dict, list[ScopeRule]]:
    """Return (program document, rules incl. exclusions)."""
    stats = stats if stats is not None else Counter()
    doc = program_doc(platform, rec)
    pid = f"{platform}:{_slug(str(doc['handle']))}"
    doc["_id"] = pid
    doc["platform"] = platform
    rules: dict[str, ScopeRule] = {}
    targets = rec.get("targets") or {}
    for exclude, key in ((False, "in_scope"), (True, "out_of_scope")):
        for t in targets.get(key) or []:
            raw, typ, eligible = _target_fields(platform, t)
            if typ not in WEB_TYPES[platform]:
                stats[f"skipped_type:{typ or 'none'}"] += 1
                continue
            bounty_eligible = doc["offers_bounty"] if eligible is None else bool(eligible)
            try:
                rule = make_rule(pid, platform, raw, bounty_eligible, exclude)
            except SkipRule as e:
                stats[f"skipped:{e.reason}"] += 1
                continue
            rules[rule.rule_id] = rule
            stats["rules_out" if exclude else "rules_in"] += 1
    return doc, list(rules.values())
