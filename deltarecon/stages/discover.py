"""Stage 4: URL discovery. katana crawls live sites; gau reads archives (passive)."""
from __future__ import annotations

import logging
from urllib.parse import urlparse

from ..runner import run_tool, temp_lines

log = logging.getLogger("deltarecon")

STATIC_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".css", ".woff",
              ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".avi", ".map")


def _clean(url: str) -> str | None:
    url = url.strip().split("#", 1)[0]
    if not url.lower().startswith(("http://", "https://")):
        return None
    if urlparse(url).path.lower().endswith(STATIC_EXT):
        return None
    return url


def discover_urls(cfg, program, live_urls: list[str]) -> dict[str, str]:
    """Return {url: source}. Everything is scope-checked and capped at cfg.max_urls."""
    found: dict[str, str] = {}

    def add(raw: str, source: str) -> None:
        if len(found) >= cfg.max_urls:
            return
        url = _clean(raw)
        if url and url not in found and program.scope.allows(url):
            found[url] = source

    katana = cfg.tool("katana")
    if katana and live_urls:
        with temp_lines(live_urls) as path:
            cmd = [katana, "-list", path, "-silent", "-d", "2", "-jc", "-fs", "fqdn",
                   "-rl", str(cfg.rate_limit), "-timeout", "10"]
            lines = run_tool(cmd, cfg.tool_timeout)
        log.info("katana: %d lines", len(lines))
        for line in lines:
            add(line, "katana")
    elif not katana:
        log.warning("katana not installed; skipping crawl")

    gau = cfg.tool("gau")
    if gau:
        for domain in program.domains:
            lines = run_tool([gau, "--subs", domain], cfg.tool_timeout)
            log.info("gau %s: %d lines", domain, len(lines))
            for line in lines:
                add(line, "gau")
    else:
        log.warning("gau not installed; skipping archive lookup")

    if len(found) >= cfg.max_urls:
        log.warning("URL cap of %d reached; raise max_urls to store more", cfg.max_urls)
    return found
