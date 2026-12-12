"""Stage 5: vulnerability scanning with nuclei templates."""
from __future__ import annotations

import json
import logging

from ..runner import run_tool, temp_lines
from ..scope import normalize_host

log = logging.getLogger("deltarecon")


def scan_targets(cfg, program, live_urls: list[str]) -> list[dict]:
    targets = [u for u in live_urls if program.scope.allows(u)]
    if not targets:
        return []
    with temp_lines(targets) as path:
        cmd = [cfg.tool("nuclei"), "-l", path, "-jsonl", "-silent", "-duc",
               "-rl", str(cfg.rate_limit), "-timeout", "10", "-retries", "1",
               "-severity", ",".join(cfg.nuclei_severity)]
        lines = run_tool(cmd, cfg.tool_timeout)

    findings = []
    for line in lines:
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = d.get("info") or {}
        matched = d.get("matched-at") or d.get("matched_at") or d.get("host") or ""
        if not program.scope.allows(matched):
            continue
        findings.append({
            "template_id": d.get("template-id") or d.get("template_id") or "unknown",
            "name": info.get("name") or "unknown",
            "severity": (info.get("severity") or "unknown").lower(),
            "host": normalize_host(matched),
            "matched_at": matched,
        })
    log.info("nuclei: %d findings across %d targets", len(findings), len(targets))
    return findings
