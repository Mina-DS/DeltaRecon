"""Alerts (flowchart box 8): Discord or Slack webhook."""
from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.request

log = logging.getLogger("deltarecon")

TITLES = {
    "new_finding": "New findings",
    "new_live_host": "New live hosts",
    "host_alive": "Hosts back online",
    "status_changed": "Status code changes",
    "tech_changed": "Technology changes",
    "new_url": "New URLs",
    "new_host": "New hosts (no HTTP response)",
    "host_gone": "Hosts gone",
}
ORDER = list(TITLES)
SEND_DELAY = 0.4  # seconds between messages, to stay under webhook rate limits


def format_changes(program: str, changes, baseline: bool, stats: dict, max_per_kind: int = 15) -> str:
    if baseline:
        head = (f"[{program}] Baseline run complete: {stats.get('enumerated', 0)} hosts enumerated, "
                f"{stats.get('live', 0)} live, {stats.get('urls', 0)} URLs, "
                f"{stats.get('findings', 0)} findings. From now on alerts report changes only.")
        findings = [c for c in changes if c.kind == "new_finding"]
        if not findings:
            return head
        changes = findings
    elif not changes:
        return f"[{program}] No changes since the last run."
    else:
        head = f"[{program}] {len(changes)} change(s) since the last run"

    lines = [head]
    for kind in ORDER:
        group = [c for c in changes if c.kind == kind]
        if not group:
            continue
        lines.append(f"\n{TITLES[kind]} ({len(group)})")
        for c in group[:max_per_kind]:
            sev = f"[{c.severity}] " if c.severity else ""
            detail = f" - {c.detail}" if c.detail else ""
            lines.append(f"  {sev}{c.key}{detail}")
        if len(group) > max_per_kind:
            lines.append(f"  ... and {len(group) - max_per_kind} more (see the report)")
    return "\n".join(lines)


def chunk_text(text: str, limit: int = 1900) -> list[str]:
    chunks, current = [], ""
    for line in text.splitlines():
        while len(line) > limit:  # a single very long line
            if current:
                chunks.append(current)
                current = ""
            chunks.append(line[:limit])
            line = line[limit:]
        if len(current) + len(line) + 1 > limit and current:
            chunks.append(current)
            current = ""
        current = f"{current}\n{line}" if current else line
    if current:
        chunks.append(current)
    return chunks


def _retry_after(exc) -> float:
    try:
        return min(max(float(exc.headers.get("Retry-After", 2)), 1.0), 10.0)
    except (TypeError, ValueError, AttributeError):
        return 2.0


class Notifier:
    def __init__(self, url: str | None, kind: str = "discord"):
        if url and not url.lower().startswith("https://"):
            raise ValueError("Webhook URL must start with https://")
        self.url = url
        self.kind = kind

    @property
    def enabled(self) -> bool:
        return bool(self.url)

    def send(self, text: str) -> bool:
        if not self.url:
            return False
        ok = True
        for chunk in chunk_text(text):
            if self.kind == "slack":
                payload = {"text": f"```{chunk}```"}
            else:
                payload = {"content": f"```\n{chunk}\n```", "allowed_mentions": {"parse": []}}
            req = urllib.request.Request(
                self.url, data=json.dumps(payload).encode("utf-8"), method="POST",
                headers={"Content-Type": "application/json", "User-Agent": "deltarecon/0.1"})
            for attempt in range(2):
                try:
                    with urllib.request.urlopen(req, timeout=15):
                        pass
                    break
                except urllib.error.HTTPError as exc:
                    if exc.code == 429 and attempt == 0:
                        wait = _retry_after(exc)
                        log.warning("webhook rate limited; retrying in %.0fs", wait)
                        time.sleep(wait)
                        continue
                    log.error("webhook failed: HTTP %s", exc.code)
                    ok = False
                    break
                except (urllib.error.URLError, TimeoutError) as exc:
                    log.error("webhook failed: %s", exc)  # URL is not logged: it is a secret
                    ok = False
                    break
            time.sleep(SEND_DELAY)
        return ok
