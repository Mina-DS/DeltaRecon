"""Scope intake and filter (flowchart box 1).

Every hostname or URL goes through Scope.allows() before any tool touches it
and again before results are stored. Out-of-scope rules always win.

Pattern rules (case-insensitive, shell-style wildcards):
  example.com        matches only example.com
  *.example.com      matches any subdomain at any depth, NOT example.com itself
  admin.example.com  excludes only that exact host (use *.admin.example.com
                     to exclude everything beneath it as well)
"""
from __future__ import annotations

import re
from fnmatch import fnmatchcase
from urllib.parse import urlparse

_LABEL = r"(?!-)[a-z0-9_-]{1,63}(?<!-)"
DOMAIN_RE = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(\.{_LABEL})+$")


def normalize_host(value: str) -> str:
    """Reduce a hostname, host:port, or URL to a bare lowercase hostname."""
    v = (value or "").strip().lower()
    if not v:
        return ""
    if "://" in v:
        try:
            v = urlparse(v).hostname or ""
        except ValueError:
            return ""
    else:
        v = re.split(r"[/?#]", v, maxsplit=1)[0]
        if v.count(":") == 1:
            v = v.split(":", 1)[0]
    v = v.strip(".")
    if v.startswith("*."):
        v = v[2:]
    return v


def is_valid_domain(value: str) -> bool:
    """True for a real hostname. IP addresses (all-numeric last label) are rejected."""
    host = normalize_host(value)
    return bool(DOMAIN_RE.match(host)) and not host.rsplit(".", 1)[-1].isdigit()


class Scope:
    def __init__(self, in_scope, out_of_scope=()):
        self.include = [p.strip().lower() for p in in_scope if p and p.strip()]
        self.exclude = [p.strip().lower() for p in out_of_scope if p and p.strip()]
        if not self.include:
            raise ValueError("in_scope must contain at least one pattern")

    def explain(self, value: str) -> str:
        """Why a value is NOT in scope, or an empty string when it is in scope."""
        host = normalize_host(value)
        if not host or not DOMAIN_RE.match(host):
            return "not a valid hostname"
        for p in self.exclude:
            if fnmatchcase(host, p):
                return f"excluded by out-of-scope rule '{p}'"
        if not any(fnmatchcase(host, p) for p in self.include):
            return "does not match any in-scope pattern"
        return ""

    def allows(self, value: str) -> bool:
        return not self.explain(value)

    def partition(self, values) -> tuple[list[str], int]:
        """Return (sorted unique hosts that are in scope, number dropped)."""
        kept: set[str] = set()
        dropped = 0
        for v in values:
            host = normalize_host(v)
            if self.allows(host):
                kept.add(host)
            elif host:
                dropped += 1
        return sorted(kept), dropped

    def __repr__(self) -> str:
        return f"Scope(include={self.include}, exclude={self.exclude})"
