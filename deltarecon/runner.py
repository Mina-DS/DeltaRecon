"""Safe wrapper around external tools. Never uses a shell."""
from __future__ import annotations

import contextlib
import logging
import os
import shlex
import subprocess
import tempfile

log = logging.getLogger("deltarecon")


class ToolError(RuntimeError):
    pass


def run_tool(cmd: list[str], timeout: int) -> list[str]:
    """Run a command and return stdout lines. Partial output is kept on timeout."""
    log.debug("exec: %s", " ".join(shlex.quote(c) for c in cmd))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout, check=False)
    except FileNotFoundError as exc:
        raise ToolError(f"{cmd[0]} not found") from exc
    except subprocess.TimeoutExpired as exc:
        log.warning("%s timed out after %ss; keeping partial output", cmd[0], timeout)
        out = exc.stdout or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        return out.splitlines()
    if proc.returncode != 0:
        tail = " | ".join((proc.stderr or "").strip().splitlines()[-3:])
        log.warning("%s exited with code %s: %s", os.path.basename(cmd[0]), proc.returncode, tail)
    return proc.stdout.splitlines()


@contextlib.contextmanager
def temp_lines(lines):
    """Write lines to a temp file, yield its path, always clean up."""
    fd, path = tempfile.mkstemp(prefix="deltarecon-", suffix=".txt")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        yield path
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)


def is_projectdiscovery_httpx(path: str) -> bool:
    """The Python 'httpx' package also installs a command named httpx. Detect which one we have."""
    try:
        p = subprocess.run([path, "-version"], capture_output=True, text=True,
                           errors="replace", timeout=15)
    except Exception:
        return False
    blob = (p.stdout + p.stderr).lower()
    return "projectdiscovery" in blob or "current version" in blob


# stage -> (tools, "all" | "any")
STAGE_TOOLS = {
    "enum": (["subfinder", "assetfinder"], "any"),
    "probe": (["httpx"], "all"),
    "discover": (["katana", "gau"], "any"),
    "scan": (["nuclei"], "all"),
}


def preflight(cfg, stages) -> list[str]:
    """Return a list of problems that should stop a run before any traffic is sent."""
    problems = []
    for stage in stages:
        names, mode = STAGE_TOOLS[stage]
        present = [n for n in names if cfg.tool(n)]
        if (mode == "all" and len(present) != len(names)) or (mode == "any" and not present):
            missing = [n for n in names if n not in present]
            problems.append(f"stage '{stage}' needs {' / '.join(names)} (missing: {', '.join(missing)})")
    if "probe" in stages and cfg.tool("httpx") and not is_projectdiscovery_httpx(cfg.tool("httpx")):
        problems.append("'httpx' on PATH is not ProjectDiscovery httpx (is the Python package shadowing it?)")
    return problems


def check_tools(cfg) -> list[tuple[str, bool, str]]:
    out = []
    for name in cfg.tools:
        path = cfg.tool(name)
        if not path:
            out.append((name, False, "not found on PATH"))
        elif name == "httpx" and not is_projectdiscovery_httpx(path):
            out.append((name, False, f"{path} is not ProjectDiscovery httpx"))
        else:
            out.append((name, True, path))
    return out
