"""Stage 3: live host probing with ProjectDiscovery httpx."""
from __future__ import annotations

import json
import logging

from ..runner import run_tool, temp_lines
from ..scope import normalize_host

log = logging.getLogger("deltarecon")


def probe_hosts(cfg, hosts: list[str]) -> list[dict]:
    if not hosts:
        return []
    with temp_lines(hosts) as path:
        cmd = [cfg.tool("httpx"), "-l", path, "-json", "-silent",
               "-status-code", "-title", "-web-server", "-tech-detect", "-ip",
               "-follow-redirects", "-rl", str(cfg.rate_limit),
               "-timeout", "10", "-retries", "1"]
        lines = run_tool(cmd, cfg.tool_timeout)

    results: dict[str, dict] = {}
    for line in lines:
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = normalize_host(r.get("input") or r.get("url") or "")
        if not host or host in results:
            continue
        ip = r.get("host_ip") or (r.get("a") or [None])[0]
        results[host] = {
            "host": host,
            "url": r.get("url") or f"https://{host}",
            "status_code": r.get("status_code") or r.get("status-code"),
            "title": (r.get("title") or "").strip()[:200] or None,
            "server": r.get("webserver"),
            "tech": sorted(r.get("tech") or []),
            "ip": ip,
        }
    log.info("httpx: %d of %d hosts responded", len(results), len(hosts))
    return list(results.values())
