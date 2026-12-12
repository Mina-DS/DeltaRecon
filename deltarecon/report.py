"""Markdown report written after every run."""
from __future__ import annotations

import json

from .db import Database
from .notify import ORDER, TITLES

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


def build_report(db: Database, program: str, run_id: int) -> str:
    run = db.get_run(run_id)
    summary = json.loads(run["summary"] or "{}") if run else {}
    out = [f"# Recon report: {program}", "",
           f"- Run #{run_id} started {run['started'] if run else '?'} (status: {run['status'] if run else '?'})"
           + (" - baseline run" if run and run["baseline"] else "")]
    for k in ("enumerated", "live", "urls", "findings"):
        if k in summary:
            out.append(f"- {k.capitalize()}: {summary[k]}")

    events = db.events(program, run_id)
    out += ["", "## Changes in this run", ""]
    if not events:
        out.append("None.")
    for kind in ORDER:
        group = [e for e in events if e["kind"] == kind]
        if not group:
            continue
        out += [f"### {TITLES[kind]} ({len(group)})", ""]
        out += [f"- `{e['key']}`" + (f" - {e['detail']}" if e["detail"] else "") for e in group]
        out.append("")

    hosts = db.alive_hosts(program)
    out += [f"## Live hosts ({len(hosts)})", "",
            "| Host | Status | Title | Server | Technology |", "|---|---|---|---|---|"]
    for h in hosts:
        tech = ", ".join(json.loads(h["tech"] or "[]"))
        out.append(f"| {h['host']} | {h['status_code']} | {(h['title'] or '').replace('|', '/')} "
                   f"| {h['server'] or ''} | {tech} |")

    findings = sorted(db.rows("findings", program),
                      key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["matched_at"]))
    out += ["", f"## All known findings ({len(findings)})", ""]
    for f in findings:
        out.append(f"- **{f['severity']}** {f['name']} (`{f['template_id']}`) at `{f['matched_at']}` "
                   f"- first seen {f['first_seen']}")
    out += ["", "_Scanner findings are leads. Verify each one manually before reporting._", ""]
    return "\n".join(out)
