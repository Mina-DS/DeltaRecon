"""Ties the stages together in the order shown in the flowchart."""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import diff
from .db import Database
from .diff import Change
from .notify import Notifier, format_changes
from .report import build_report
from .stages.discover import discover_urls
from .stages.enumerate import enumerate_subdomains
from .stages.probe import probe_hosts
from .stages.scan import scan_targets

log = logging.getLogger("deltarecon")


@dataclass
class RunResult:
    program: str
    run_id: int
    baseline: bool
    changes: list[Change]
    stats: dict
    message: str
    report_path: Path | None = None
    notified: bool = False


def run_program(cfg, db: Database, program, stages: list[str],
                notifier: Notifier | None = None, write_report: bool = True) -> RunResult:
    name = program.name
    baseline = not db.has_completed_run(name)
    run_id = db.start_run(name, baseline)
    now = db.now()
    changes: list[Change] = []
    stats: dict = {}
    log.info("[%s] run #%d started (%s)", name, run_id, "baseline" if baseline else "incremental")

    try:
        # Stage 1 + 2: scope filter is applied inside enumeration and again below
        enumerated: set[str] = set()
        new_hosts: set[str] = set()
        if "enum" in stages:
            enumerated = enumerate_subdomains(cfg, program)
            new_hosts = diff.diff_enumeration(db, name, enumerated, now)
            db.commit()
        stats["enumerated"] = len(enumerated)

        # Stage 3: probing. Previously live hosts are re-probed even if enumeration missed them.
        if "probe" in stages:
            known_live = {r["host"] for r in db.alive_hosts(name)}
            targets, _ = program.scope.partition(enumerated | known_live)
            results = probe_hosts(cfg, targets)
            results = [r for r in results if program.scope.allows(r["host"])]
            changes += diff.diff_probe(db, name, set(targets), results, now, new_hosts)
        else:
            changes += [Change("new_host", h) for h in sorted(new_hosts)]

        live_rows = db.alive_hosts(name)
        live_urls = sorted({r["url"] for r in live_rows
                            if r["url"] and program.scope.allows(r["url"])})
        stats["live"] = len(live_rows)

        # Stage 4: URL discovery
        urls: dict[str, str] = {}
        if "discover" in stages and live_urls:
            urls = discover_urls(cfg, program, live_urls)
            changes += diff.diff_urls(db, name, urls, now)
        stats["urls"] = len(urls)

        # Stage 5: vulnerability scanning
        findings: list[dict] = []
        if "scan" in stages and live_urls:
            findings = scan_targets(cfg, program, live_urls)
            changes += diff.diff_findings(db, name, findings, now)
        stats["findings"] = len(findings)

        # Stage 6: record events (host/url/finding rows were stored during diffing)
        db.add_events(run_id, name, changes)
        db.finish_run(run_id, "ok", stats)
    except Exception as exc:
        db.finish_run(run_id, "failed", {"error": str(exc)})
        raise

    # Stage 8: alerts and report
    message = format_changes(name, changes, baseline, stats)
    notified = False
    if notifier and notifier.enabled and (changes or baseline):
        notified = notifier.send(message)

    report_path = None
    if write_report:
        cfg.reports_dir.mkdir(parents=True, exist_ok=True)
        report_path = cfg.reports_dir / f"{name}-run{run_id}-{datetime.now().strftime('%Y%m%d-%H%M%S')}.md"
        report_path.write_text(build_report(db, name, run_id), encoding="utf-8")

    return RunResult(name, run_id, baseline, changes, stats, message, report_path, notified)
