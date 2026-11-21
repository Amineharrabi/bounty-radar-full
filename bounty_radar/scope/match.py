"""Match certificate hostnames against the scope index (README §4.2)."""
from __future__ import annotations

from dataclasses import dataclass

from bounty_radar.scope.index import ScopeIndex
from bounty_radar.scope.normalize import ScopeRule
from bounty_radar.util import regdomain, valid_hostname

_SPECIFICITY = {"exact": 0, "suffix": 1, "glob": 2}


@dataclass
class Match:
    rule: ScopeRule
    host: str
    is_wildcard_cert: bool

    @property
    def dedupe_key(self) -> str:
        return f"{self.rule.program_id}|{self.host}"


def parents(host: str, rd: str):
    """a.b.example.com -> b.example.com, example.com (stop at the registrable domain)."""
    if host == rd:
        return
    labels = host.split(".")
    for i in range(1, len(labels)):
        parent = ".".join(labels[i:])
        yield parent
        if parent == rd:
            return


def clean_host(raw: str) -> tuple[str, bool] | None:
    host = raw.strip().lower().rstrip(".")
    wildcard = host.startswith("*.")
    if wildcard:
        host = host[2:]
    if not valid_hostname(host):
        return None
    return host, wildcard


def match_host(index: ScopeIndex, raw: str) -> list[Match]:
    """Return one Match per program (most specific rule wins), exclusions applied."""
    cleaned = clean_host(raw)
    if not cleaned:
        return []
    host, wildcard = cleaned
    rd = regdomain(host)
    if not rd:
        return []
    candidates: list[ScopeRule] = list(index.exact.get(host, ()))
    for parent in parents(host, rd):
        candidates.extend(index.suffix.get(parent, ()))
    for rule in index.glob.get(rd, ()):
        if rule.regex.match(host):
            candidates.append(rule)
    best: dict[str, ScopeRule] = {}
    for rule in candidates:
        cur = best.get(rule.program_id)
        if cur is None or _SPECIFICITY[rule.kind] < _SPECIFICITY[cur.kind]:
            best[rule.program_id] = rule
    return [Match(rule, host, wildcard) for pid, rule in best.items() if not index.excluded(pid, host)]


def match_cert(index: ScopeIndex, domains: list[str]) -> list[Match]:
    seen: set[str] = set()
    out: list[Match] = []
    for raw in domains:
        for m in match_host(index, raw):
            if m.dedupe_key not in seen:
                seen.add(m.dedupe_key)
                out.append(m)
    return out
