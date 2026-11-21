"""Normalize messy bug bounty scope strings into ScopeRules (README §4.1)."""
from __future__ import annotations

import functools
import hashlib
import ipaddress
import re
from dataclasses import asdict, dataclass

from bounty_radar.util import regdomain, valid_hostname

KINDS = ("exact", "suffix", "glob")


class SkipRule(Exception):
    """Raised when a scope string is not an indexable web asset. `reason` feeds sync stats."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class ScopeRule:
    program_id: str
    platform: str
    kind: str  # exact | suffix | glob
    pattern: str  # host, base domain, or glob string
    regdomain: str
    bounty_eligible: bool
    raw: str
    exclude: bool = False

    @property
    def rule_id(self) -> str:
        h = hashlib.sha1(f"{self.program_id}|{int(self.exclude)}|{self.kind}|{self.pattern}".encode()).hexdigest()
        return h[:12]

    @property
    def regex(self) -> re.Pattern | None:
        return compile_glob(self.pattern) if self.kind == "glob" else None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["rule_id"] = self.rule_id
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "ScopeRule":
        return cls(
            program_id=d["program_id"], platform=d["platform"], kind=d["kind"], pattern=d["pattern"],
            regdomain=d["regdomain"], bounty_eligible=bool(d.get("bounty_eligible")), raw=d.get("raw", ""),
            exclude=bool(d.get("exclude", False)),
        )

    def matches(self, host: str) -> bool:
        if self.kind == "exact":
            return host == self.pattern
        if self.kind == "suffix":
            return host.endswith("." + self.pattern)
        return bool(self.regex.match(host))


def glob_to_regex(pattern: str) -> str:
    out = []
    for i, ch in enumerate(pattern):
        if ch == "*":
            # A leading * may span labels; an inner * stays inside one label.
            out.append("[a-z0-9.-]*" if i == 0 else "[a-z0-9-]*")
        else:
            out.append(re.escape(ch))
    return "^" + "".join(out) + "$"


@functools.lru_cache(maxsize=50_000)
def compile_glob(pattern: str) -> re.Pattern:
    return re.compile(glob_to_regex(pattern))


_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://")
_PORT = re.compile(r":(\d+|\*)$")
_PLACEHOLDER = re.compile(r"<[^>]*>|\{[^}]*\}")
_ALLOWED = re.compile(r"^[a-z0-9.*_-]+$")


def _looks_like_ip(s: str) -> bool:
    try:
        ipaddress.ip_network(s, strict=False)
        return True
    except ValueError:
        pass
    return bool(re.fullmatch(r"[\d.*/-]+", s)) and s.count(".") >= 2


def normalize_scope_string(raw: str) -> tuple[str, str, str]:
    """Return (kind, pattern, regdomain) or raise SkipRule."""
    s = (raw or "").strip().lower()
    if not s:
        raise SkipRule("empty")
    s = s.split()[0]  # "example.com (prod)" -> "example.com"
    s = _SCHEME.sub("", s)
    s = re.split(r"[/?#\\]", s, maxsplit=1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    if s.startswith("["):
        raise SkipRule("ip")
    s = _PORT.sub("", s)
    s = _PLACEHOLDER.sub("*", s)
    s = re.sub(r"\*+", "*", s)
    if s.startswith("."):
        s = "*" + s
    s = s.rstrip(".")
    if not s or s == "*":
        raise SkipRule("empty")
    if _looks_like_ip(s):
        raise SkipRule("ip")
    if not _ALLOWED.match(s):
        raise SkipRule("invalid_chars")
    if "." not in s:
        raise SkipRule("no_dot")

    if "*" not in s:
        if not valid_hostname(s):
            raise SkipRule("invalid_host")
        rd = regdomain(s)
        if not rd:
            raise SkipRule("public_suffix")
        return "exact", s, rd

    if s.startswith("*.") and "*" not in s[2:]:
        base = s[2:]
        rd = regdomain(base)
        if not rd:
            raise SkipRule("public_suffix")  # e.g. *.com, *.co.uk
        if not valid_hostname(base):
            raise SkipRule("invalid_host")
        return "suffix", base, rd

    labels = s.split(".")
    last_wild = max(i for i, lab in enumerate(labels) if "*" in lab)
    tail = ".".join(labels[last_wild + 1:])
    if not tail:
        raise SkipRule("unindexable_glob")  # e.g. example.*
    rd = regdomain(tail)
    if not rd:
        raise SkipRule("unindexable_glob")  # e.g. *dev*.co.uk, example.*.com
    return "glob", s, rd


def make_rule(program_id: str, platform: str, raw: str, bounty_eligible: bool, exclude: bool = False) -> ScopeRule:
    kind, pattern, rd = normalize_scope_string(raw)
    return ScopeRule(program_id, platform, kind, pattern, rd, bounty_eligible, raw, exclude)
