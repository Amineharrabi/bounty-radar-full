"""Explainable 0-100 interest score (README §4.3)."""
from __future__ import annotations

import re

KEYWORDS = {
    "dev", "staging", "stage", "stg", "test", "qa", "uat", "preprod", "beta", "internal", "admin",
    "jenkins", "gitlab", "grafana", "kibana", "vpn", "sso", "api", "old", "legacy", "backup", "debug", "sandbox",
}
_TOKEN = re.compile(r"[.\-_]+")
_RANDOMISH = re.compile(r"^(?=.*\d)[a-z0-9]{20,}$|^[a-f0-9]{16,}$")


def tokens(label_part: str) -> set[str]:
    out = set()
    for t in _TOKEN.split(label_part):
        t = t.rstrip("0123456789")
        if t:
            out.add(t)
    return out


def score_hit(host: str, regdomain: str, *, offers_bounty: bool, bounty_eligible: bool,
              wildcard: bool) -> tuple[int, list[str]]:
    score = 20
    reasons = ["base +20"]
    sub = host[: -len(regdomain)].rstrip(".") if host.endswith(regdomain) else host
    found = sorted(tokens(sub) & KEYWORDS)
    if found:
        bonus = min(45, 15 * len(found))
        score += bonus
        reasons.append(f"keywords {','.join(found)} +{bonus}")
    if offers_bounty:
        score += 15
        reasons.append("program pays bounties +15")
    if bounty_eligible:
        score += 10
        reasons.append("rule bounty-eligible +10")
    if wildcard:
        score += 10
        reasons.append("wildcard namespace +10")
    labels = [lab for lab in sub.split(".") if lab]
    if len(labels) >= 4:
        score += 5
        reasons.append("deep host +5")
    if any(_RANDOMISH.match(lab) for lab in labels):
        score -= 20
        reasons.append("random/tenant-looking label -20")
    return max(0, min(100, score)), reasons
