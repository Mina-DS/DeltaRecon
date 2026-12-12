"""Diff engine (flowchart box 7).

Compares what the latest run found with what the database already knows, and
returns only what is new or changed. Each function also writes the new state
to the database, so the next run diffs against this one.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from .db import Database
from .scope import normalize_host

# A live host must be missing from this many consecutive probes before it is
# reported as gone, so one flaky scan does not raise a false alarm.
GONE_AFTER = 2


@dataclass(frozen=True)
class Change:
    kind: str
    key: str
    detail: str = ""
    severity: str = ""


def diff_enumeration(db: Database, program: str, hosts, now: str) -> set[str]:
    """Store enumerated hosts. Returns the set of hosts never seen before."""
    new_hosts: set[str] = set()
    for host in sorted(hosts):
        if db.get_host(program, host) is None:
            db.insert_host(program, host, now)
            new_hosts.add(host)
        else:
            db.touch_host(program, host, now)
    return new_hosts


def _describe(r: dict) -> str:
    parts = [f"[{r.get('status_code')}]"]
    if r.get("title"):
        parts.append(r["title"])
    extra = [x for x in (r.get("server"), ", ".join(r.get("tech") or [])) if x]
    if extra:
        parts.append("(" + "; ".join(extra) + ")")
    return " ".join(parts)


def diff_probe(db: Database, program: str, probed: set[str], results: list[dict],
               now: str, new_hosts: set[str]) -> list[Change]:
    changes: list[Change] = []
    responders: set[str] = set()

    for r in results:
        host = r["host"]
        responders.add(host)
        row = db.get_host(program, host)
        if row is None:
            db.insert_host(program, host, now)
            new_hosts.add(host)
            row = db.get_host(program, host)

        if host in new_hosts:
            changes.append(Change("new_live_host", host, _describe(r)))
        elif not row["alive"]:
            changes.append(Change("host_alive", host, _describe(r)))
        else:
            if row["status_code"] is not None and row["status_code"] != r.get("status_code"):
                changes.append(Change("status_changed", host,
                                      f"{row['status_code']} -> {r.get('status_code')}"))
            old = set(json.loads(row["tech"] or "[]"))
            new = set(r.get("tech") or [])
            if old != new:
                delta = " ".join([f"+{t}" for t in sorted(new - old)] +
                                 [f"-{t}" for t in sorted(old - new)])
                changes.append(Change("tech_changed", host, delta))
        db.mark_alive(program, host, now, r)

    # New hosts that never answered over HTTP
    for host in sorted(new_hosts - responders):
        changes.append(Change("new_host", host, "no HTTP response"))

    # Previously live hosts that stopped answering
    for row in db.alive_hosts(program):
        host = row["host"]
        if host in probed and host not in responders:
            if db.bump_missed(program, host) >= GONE_AFTER:
                db.mark_dead(program, host)
                changes.append(Change("host_gone", host,
                                      f"no response in {GONE_AFTER} consecutive runs"))
    db.commit()
    return changes


def diff_urls(db: Database, program: str, urls: dict[str, str], now: str) -> list[Change]:
    changes = []
    for url, source in sorted(urls.items()):
        if db.upsert_url(program, url, normalize_host(url), source, now):
            changes.append(Change("new_url", url, source))
    db.commit()
    return changes


def diff_findings(db: Database, program: str, findings: list[dict], now: str) -> list[Change]:
    changes = []
    for f in findings:
        if db.upsert_finding(program, f, now):
            changes.append(Change("new_finding", f["matched_at"],
                                  f"{f['name']} ({f['template_id']})", f["severity"]))
    db.commit()
    return changes
