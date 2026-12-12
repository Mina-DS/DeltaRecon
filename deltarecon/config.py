"""Configuration loading and validation."""
from __future__ import annotations

import os
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

from .scope import Scope, is_valid_domain, normalize_host

ALL_STAGES = ["enum", "probe", "discover", "scan"]
SEVERITIES = {"info", "low", "medium", "high", "critical", "unknown"}
DEFAULT_TOOLS = {
    "subfinder": "subfinder",
    "assetfinder": "assetfinder",
    "httpx": "httpx",
    "katana": "katana",
    "gau": "gau",
    "nuclei": "nuclei",
}

TEMPLATE = """\
# deltarecon configuration
database: recon.db
reports_dir: reports
rate_limit: 20          # max requests per second for httpx, katana and nuclei. Stay within each program's rules.
tool_timeout: 900       # seconds allowed per external tool call
max_urls: 5000          # cap on discovered URLs stored per program per run
nuclei_severity: [medium, high, critical]

tools:                  # change these if a binary has a different name or path
  subfinder: subfinder
  assetfinder: assetfinder
  httpx: httpx          # must be ProjectDiscovery httpx (Go), not the Python library
  katana: katana
  gau: gau
  nuclei: nuclei

notify:
  kind: discord                    # discord or slack
  webhook_env: RECON_WEBHOOK_URL   # name of the environment variable holding the webhook URL

programs:
  - name: example
    domains: [example.com]
    in_scope: ["example.com", "*.example.com"]
    out_of_scope: ["admin.example.com", "*.internal.example.com"]
    stages: [enum, probe, discover, scan]
"""


class ConfigError(ValueError):
    pass


@dataclass
class Program:
    name: str
    domains: list[str]
    scope: Scope
    stages: list[str]

    def matches(self, target: str) -> bool:
        t = target.strip().lower()
        return t == self.name.lower() or normalize_host(t) in self.domains


@dataclass
class Config:
    path: Path
    database: Path
    reports_dir: Path
    lock_file: Path
    rate_limit: int
    tool_timeout: int
    max_urls: int
    nuclei_severity: list[str]
    tools: dict[str, str]
    notify_kind: str
    webhook_env: str
    programs: list[Program]

    def tool(self, name: str) -> str | None:
        """Absolute path of a configured tool, or None if it is not installed."""
        return shutil.which(self.tools.get(name, name))

    def webhook_url(self) -> str | None:
        return os.environ.get(self.webhook_env) or None

    def select(self, target: str | None, all_programs: bool) -> list[Program]:
        if all_programs:
            return list(self.programs)
        if not target:
            raise ConfigError("Give a program name or domain, or use --all.")
        found = [p for p in self.programs if p.matches(target)]
        if not found:
            names = ", ".join(p.name for p in self.programs)
            raise ConfigError(f"No program matches '{target}'. Configured programs: {names}")
        return found


def _int(raw: dict, key: str, default: int, lo: int, hi: int) -> int:
    value = raw.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool) or not lo <= value <= hi:
        raise ConfigError(f"'{key}' must be an integer between {lo} and {hi}")
    return value


def load_config(path, require_programs: bool = True) -> Config:
    path = Path(path)
    if not path.exists():
        raise ConfigError(f"Config file not found: {path}. Run 'deltarecon init' first.")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"Could not parse {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("Config file must contain a YAML mapping")

    base = path.resolve().parent

    def rel(p: str) -> Path:
        p = Path(p)
        return p if p.is_absolute() else base / p

    severity = [str(s).lower() for s in raw.get("nuclei_severity", ["medium", "high", "critical"])]
    bad = [s for s in severity if s not in SEVERITIES]
    if bad or not severity:
        raise ConfigError(f"Invalid nuclei_severity values: {bad or 'empty list'}")

    tools = dict(DEFAULT_TOOLS)
    tools.update({str(k): str(v) for k, v in (raw.get("tools") or {}).items()})

    notify = raw.get("notify") or {}
    kind = str(notify.get("kind", "discord")).lower()
    if kind not in {"discord", "slack"}:
        raise ConfigError("notify.kind must be 'discord' or 'slack'")

    programs: list[Program] = []
    seen: set[str] = set()
    for item in raw.get("programs") or []:
        name = str(item.get("name", "")).strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
            raise ConfigError(f"Program name '{name}' may only use letters, digits, '_', '.', '-'")
        if name.lower() in seen:
            raise ConfigError(f"Duplicate program name '{name}'")
        seen.add(name.lower())

        domains = [normalize_host(d) for d in item.get("domains") or []]
        if not domains or not all(is_valid_domain(d) for d in domains):
            raise ConfigError(f"Program '{name}' needs a list of valid root domains")
        if not item.get("in_scope"):
            raise ConfigError(
                f"Program '{name}' needs an explicit in_scope list "
                "(for example ['example.com', '*.example.com'])"
            )
        scope = Scope(item["in_scope"], item.get("out_of_scope") or [])
        for d in domains:
            if not scope.allows(d):
                raise ConfigError(f"Program '{name}': domain '{d}' is not allowed by its own scope rules")

        stages = [str(s).lower() for s in item.get("stages", ALL_STAGES)]
        unknown = [s for s in stages if s not in ALL_STAGES]
        if unknown:
            raise ConfigError(f"Program '{name}': unknown stages {unknown}. Valid: {ALL_STAGES}")
        programs.append(Program(name, domains, scope, stages))

    if not programs and require_programs:
        raise ConfigError("No programs configured")

    return Config(
        path=path,
        database=rel(raw.get("database", "recon.db")),
        reports_dir=rel(raw.get("reports_dir", "reports")),
        lock_file=rel(raw.get("lock_file", ".deltarecon.lock")),
        rate_limit=_int(raw, "rate_limit", 20, 1, 1000),
        tool_timeout=_int(raw, "tool_timeout", 900, 10, 86400),
        max_urls=_int(raw, "max_urls", 5000, 1, 1_000_000),
        nuclei_severity=severity,
        tools=tools,
        notify_kind=kind,
        webhook_env=str(notify.get("webhook_env", "RECON_WEBHOOK_URL")),
        programs=programs,
    )


# --- running without a config file, and ad-hoc domain lists ----------------------

def default_config(base: Path | None = None) -> Config:
    """Settings used when no config file exists (results go in the current directory)."""
    base = Path(base) if base else Path.cwd()
    return Config(
        path=base / "config.yaml", database=base / "recon.db", reports_dir=base / "reports",
        lock_file=base / ".deltarecon.lock", rate_limit=20, tool_timeout=900, max_urls=5000,
        nuclei_severity=["medium", "high", "critical"], tools=dict(DEFAULT_TOOLS),
        notify_kind="discord", webhook_env="RECON_WEBHOOK_URL", programs=[])


def load_config_or_default(path) -> tuple[Config, bool]:
    """Load the config if it exists (programs optional), else use defaults. Returns (config, loaded)."""
    if Path(path).exists():
        return load_config(path, require_programs=False), True
    return default_config(), False


def read_domains(domains=(), list_file: str | None = None, stdin=None) -> tuple[list[str], list[str]]:
    """Collect root domains from -d values and a list file ('-' means stdin).

    Accepts one entry per line; blank lines and # comments are ignored; URLs,
    ports and '*.' prefixes are reduced to the bare domain. Returns (valid, invalid).
    """
    lines = list(domains)
    if list_file:
        if list_file == "-":
            lines += (stdin or sys.stdin).read().splitlines()
        else:
            p = Path(list_file)
            if not p.is_file():
                raise ConfigError(f"List file not found: {list_file}")
            lines += p.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    valid: list[str] = []
    invalid: list[str] = []
    seen: set[str] = set()
    for line in lines:
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        token = entry.split()[0].split(",")[0]
        host = normalize_host(token)
        if not is_valid_domain(host):
            invalid.append(token)
        elif host not in seen:
            seen.add(host)
            valid.append(host)
    return valid, invalid


def load_exclusions(values) -> list[str]:
    """Each value is a file of patterns (one per line) or a comma-separated list of patterns."""
    patterns: list[str] = []
    for v in values or []:
        try:
            is_file = Path(v).is_file()
        except OSError:
            is_file = False
        lines = Path(v).read_text(encoding="utf-8-sig").splitlines() if is_file else v.split(",")
        for line in lines:
            line = line.split("#", 1)[0].strip().lower()
            if line:
                patterns.append(line)
    return patterns


def adhoc_program(domain: str, exclude=(), stages=None) -> Program | None:
    """Program for one domain from a list: the domain and all its subdomains are in scope.
    Returns None if an exclusion rule removes the domain itself."""
    scope = Scope([domain, f"*.{domain}"], list(exclude))
    if not scope.allows(domain):
        return None
    return Program(domain, [domain], scope, list(stages or ALL_STAGES))
