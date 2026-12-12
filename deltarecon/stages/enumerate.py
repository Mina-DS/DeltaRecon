"""Stage 2: subdomain enumeration with subfinder and assetfinder (passive sources only)."""
from __future__ import annotations

import logging

from ..runner import run_tool
from ..scope import normalize_host

log = logging.getLogger("deltarecon")


def enumerate_subdomains(cfg, program) -> set[str]:
    raw: set[str] = set(program.domains)

    for domain in program.domains:  # domains were validated at config load, so no option injection
        subfinder = cfg.tool("subfinder")
        if subfinder:
            lines = run_tool([subfinder, "-d", domain, "-silent"], cfg.tool_timeout)
            log.info("subfinder %s: %d results", domain, len(lines))
            raw.update(lines)

        assetfinder = cfg.tool("assetfinder")
        if assetfinder:
            lines = run_tool([assetfinder, "--subs-only", domain], cfg.tool_timeout)
            log.info("assetfinder %s: %d results", domain, len(lines))
            raw.update(lines)

    kept: set[str] = set()
    dropped: list[tuple[str, str]] = []
    for host in sorted({normalize_host(x) for x in raw} - {""}):
        reason = program.scope.explain(host)
        if reason:
            dropped.append((host, reason))
        else:
            kept.add(host)

    log.info("enumeration: %d in scope, %d dropped as out of scope", len(kept), len(dropped))
    for host, reason in dropped[:20]:
        log.info("  dropped %s (%s)", host, reason)
    if len(dropped) > 20:
        log.info("  ... and %d more", len(dropped) - 20)
    if dropped:
        cfg.reports_dir.mkdir(parents=True, exist_ok=True)
        out = cfg.reports_dir / f"{program.name}-dropped.txt"
        out.write_text("".join(f"{h}\t{r}\n" for h, r in dropped), encoding="utf-8")
        log.info("  full list saved to %s", out)
    return kept
