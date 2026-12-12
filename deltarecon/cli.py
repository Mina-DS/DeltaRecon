"""Command line interface."""
from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import sys
from pathlib import Path

from . import __version__
from .config import (ALL_STAGES, TEMPLATE, ConfigError, Program, adhoc_program, load_config,
                     load_config_or_default, load_exclusions, read_domains)
from .db import Database
from .diff import Change
from .lock import LockBusy, RunLock
from .notify import Notifier, format_changes
from .pipeline import run_program
from .report import build_report
from .runner import check_tools, preflight
from .scope import Scope, is_valid_domain, normalize_host

log = logging.getLogger("deltarecon")

COMMANDS = {"init", "check-tools", "scope-test", "run", "diff", "list", "report"}
VALUE_OPTS = {"-c", "--config", "-l", "--list", "-d", "--domain", "-x", "--exclude", "--stages"}
RUN_OPTS = {"-l", "--list", "-d", "--domain", "-x", "--exclude", "--stages",
            "--all", "--no-notify", "--no-report"}


def _inject_run(argv: list[str]) -> list[str]:
    """Let people write `deltarecon -l domains.txt` without the word 'run'."""
    first_run_opt = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in COMMANDS:
            return argv
        if a.split("=", 1)[0] in RUN_OPTS and first_run_opt is None:
            first_run_opt = i
        i += 2 if a in VALUE_OPTS else 1
    if first_run_opt is None:
        return argv
    return argv[:first_run_opt] + ["run"] + argv[first_run_opt:]


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="deltarecon",
        description="Recon orchestrator with scope enforcement and change detection.",
        epilog="quick start:  deltarecon -l domains.txt     (one domain per line)")
    p.add_argument("-c", "--config", default="config.yaml", help="path to config file (default: config.yaml)")
    p.add_argument("-v", "--verbose", action="store_true", help="show debug logging")
    p.add_argument("--version", action="version", version=f"deltarecon {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("init", help="write a starter config and create the database")
    s.add_argument("--force", action="store_true", help="overwrite an existing config")

    sub.add_parser("check-tools", help="verify the external tools are installed")

    s = sub.add_parser("scope-test", help="check whether hosts or URLs are in scope")
    s.add_argument("program", help="program name, or a domain")
    s.add_argument("values", nargs="+")

    s = sub.add_parser("run", help="run the full pipeline once, then exit")
    s.add_argument("target", nargs="?", help="configured program name or one of its root domains")
    s.add_argument("-l", "--list", metavar="FILE", help="file with one domain per line ('-' reads stdin)")
    s.add_argument("-d", "--domain", action="append", metavar="DOMAIN", help="a single domain (repeatable)")
    s.add_argument("-x", "--exclude", action="append", metavar="PATTERN_OR_FILE",
                   help="out-of-scope pattern(s), comma separated, or a file of patterns. "
                        "Used with -l/-d, e.g. -x 'admin.example.com,*.internal.example.com'")
    s.add_argument("--all", action="store_true", help="run every program in the config file")
    s.add_argument("--stages", help=f"comma-separated subset of: {','.join(ALL_STAGES)}")
    s.add_argument("--no-notify", action="store_true", help="do not send webhook alerts")
    s.add_argument("--no-report", action="store_true", help="do not write a markdown report")
    # accepted after the subcommand too; SUPPRESS keeps the global value when not given
    s.add_argument("-c", "--config", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    s.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)

    s = sub.add_parser("diff", help="show the changes found by the latest run")
    s.add_argument("target", help="program name or domain")
    s.add_argument("--run", type=int, help="show a specific run id instead of the latest")

    s = sub.add_parser("list", help="list stored data")
    s.add_argument("what", choices=["hosts", "urls", "findings"])
    s.add_argument("target", help="program name or domain")
    s.add_argument("--alive", action="store_true", help="hosts: only live ones")

    s = sub.add_parser("report", help="print or save a markdown report for the latest run")
    s.add_argument("target", help="program name or domain")
    s.add_argument("--out", help="write to this file instead of printing")
    return p


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s", datefmt="%H:%M:%S",
                        stream=sys.stderr)


def _find_program(cfg, target: str) -> Program:
    """A configured program (by name or domain), or an ad-hoc one for a plain domain."""
    found = [p for p in cfg.programs if p.matches(target)]
    if found:
        return found[0]
    host = normalize_host(target)
    if is_valid_domain(host):
        return adhoc_program(host)
    raise ConfigError(f"'{target}' is neither a configured program nor a valid domain")


def _programs_for_run(cfg, loaded: bool, args) -> list[Program]:
    if not (args.list or args.domain):
        if not cfg.programs:
            hint = "" if loaded else f" (no config file found at {args.config})"
            raise ConfigError("Nothing to run" + hint + ". Use -l domains.txt, -d example.com, "
                              "or add programs to config.yaml.")
        return cfg.select(args.target, args.all)

    if args.target or args.all:
        raise ConfigError("Use either -l/-d, or a program name / --all, not both.")
    domains, invalid = read_domains(args.domain or [], args.list)
    for bad in invalid:
        log.warning("skipping invalid entry: %r", bad)
    if not domains:
        raise ConfigError("No valid domains found in the input.")
    excludes = load_exclusions(args.exclude)

    programs: list[Program] = []
    used: set[str] = set()
    for domain in domains:
        existing = next((p for p in cfg.programs if domain in p.domains), None)
        if existing:
            log.info("%s: using scope rules from config program '%s'", domain, existing.name)
            prog = existing
            if excludes:
                prog = dataclasses.replace(
                    existing, scope=Scope(existing.scope.include, existing.scope.exclude + excludes))
        else:
            prog = adhoc_program(domain, excludes)
            if prog is None:
                log.warning("skipping %s: removed by an --exclude rule", domain)
                continue
        if prog.name not in used:
            used.add(prog.name)
            programs.append(prog)
    if not programs:
        raise ConfigError("Every domain was excluded; nothing to run.")
    return programs


def _cmd_init(args) -> int:
    path = Path(args.config)
    if path.exists() and not args.force:
        print(f"{path} already exists. Use --force to overwrite.", file=sys.stderr)
        return 1
    path.write_text(TEMPLATE, encoding="utf-8")
    cfg = load_config(path)
    Database(cfg.database).close()
    print(f"Wrote {path} and created {cfg.database}.")
    print("Next: edit the programs section (domains and scope), then run 'deltarecon check-tools'.")
    print("Or skip the config and just run:  deltarecon -l domains.txt")
    return 0


def _cmd_check_tools(cfg) -> int:
    bad = 0
    for name, ok, msg in check_tools(cfg):
        print(f"{'OK     ' if ok else 'MISSING'} {name:12} {msg}")
        bad += not ok
    return 1 if bad else 0


def _cmd_scope_test(cfg, args) -> int:
    program = _find_program(cfg, args.program)
    for v in args.values:
        print(f"{'IN ' if program.scope.allows(v) else 'OUT'}  {v}")
    return 0


def _cmd_run(cfg, loaded, args) -> int:
    programs = _programs_for_run(cfg, loaded, args)
    if not loaded:
        log.info("no config file at %s; using defaults. Results go in %s", args.config, cfg.database)

    notifier = None
    if not args.no_notify:
        try:
            notifier = Notifier(cfg.webhook_url(), cfg.notify_kind)
        except ValueError as exc:
            print(f"Webhook config error: {exc}", file=sys.stderr)
            return 1
        if not notifier.enabled:
            log.info("no webhook configured (set %s); alerts print to the terminal only", cfg.webhook_env)

    wanted = None
    if args.stages:
        wanted = [s.strip().lower() for s in args.stages.split(",") if s.strip()]
        unknown = [s for s in wanted if s not in ALL_STAGES]
        if unknown:
            print(f"Unknown stage(s): {unknown}. Valid: {ALL_STAGES}", file=sys.stderr)
            return 1

    plan, checked = [], {}
    for program in programs:
        stages = [s for s in ALL_STAGES if s in (wanted or program.stages)]
        key = tuple(stages)
        if key not in checked:
            checked[key] = preflight(cfg, stages)
        if checked[key]:
            print("Cannot start:", file=sys.stderr)
            for pr in checked[key]:
                print(f"  - {pr}", file=sys.stderr)
            print("Run 'deltarecon check-tools' or choose fewer stages with --stages.", file=sys.stderr)
            return 1
        plan.append((program, stages))

    try:
        with RunLock(cfg.lock_file):
            db = Database(cfg.database)
            failures = 0
            try:
                for i, (program, stages) in enumerate(plan, 1):
                    if len(plan) > 1:
                        log.info("(%d/%d) %s", i, len(plan), program.name)
                    try:
                        result = run_program(cfg, db, program, stages, notifier,
                                             write_report=not args.no_report)
                    except Exception as exc:  # keep going with the other targets
                        failures += 1
                        log.exception("[%s] run failed: %s", program.name, exc)
                        if notifier and notifier.enabled:
                            notifier.send(f"[{program.name}] run FAILED: {exc}")
                        continue
                    print(result.message)
                    if result.report_path:
                        print(f"Report: {result.report_path}")
            finally:
                db.close()
            if len(plan) > 1:
                print(f"\nFinished {len(plan)} target(s), {failures} failed.")
            return 1 if failures else 0
    except LockBusy as exc:
        print(str(exc), file=sys.stderr)
        return 2


def _cmd_diff(cfg, args) -> int:
    program = _find_program(cfg, args.target)
    db = Database(cfg.database)
    try:
        run_id = args.run or db.latest_run_id(program.name)
        if not run_id:
            print("No runs yet.")
            return 0
        run = db.get_run(run_id)
        changes = [Change(e["kind"], e["key"], e["detail"] or "", e["severity"] or "")
                   for e in db.events(program.name, run_id)]
        stats = json.loads(run["summary"] or "{}")
        print(format_changes(program.name, changes, bool(run["baseline"]), stats, max_per_kind=100))
        return 0
    finally:
        db.close()


def _cmd_list(cfg, args) -> int:
    program = _find_program(cfg, args.target)
    db = Database(cfg.database)
    try:
        where = "AND alive=1" if args.what == "hosts" and args.alive else ""
        for r in db.rows(args.what, program.name, where):
            if args.what == "hosts":
                print(f"{r['host']}\t{'live' if r['alive'] else 'down'}\t{r['status_code'] or '-'}\t{r['title'] or ''}")
            elif args.what == "urls":
                print(f"{r['url']}\t{r['source']}")
            else:
                print(f"{r['severity']}\t{r['name']}\t{r['matched_at']}")
        return 0
    finally:
        db.close()


def _cmd_report(cfg, args) -> int:
    program = _find_program(cfg, args.target)
    db = Database(cfg.database)
    try:
        run_id = db.latest_run_id(program.name)
        if not run_id:
            print("No runs yet.")
            return 0
        text = build_report(db, program.name, run_id)
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"Wrote {args.out}")
        else:
            print(text)
        return 0
    finally:
        db.close()


def main(argv=None) -> int:
    argv = _inject_run(list(sys.argv[1:] if argv is None else argv))
    args = _parser().parse_args(argv)
    _setup_logging(args.verbose)
    try:
        if args.command == "init":
            return _cmd_init(args)
        cfg, loaded = load_config_or_default(args.config)
        handlers = {
            "check-tools": lambda: _cmd_check_tools(cfg),
            "scope-test": lambda: _cmd_scope_test(cfg, args),
            "run": lambda: _cmd_run(cfg, loaded, args),
            "diff": lambda: _cmd_diff(cfg, args),
            "list": lambda: _cmd_list(cfg, args),
            "report": lambda: _cmd_report(cfg, args),
        }
        return handlers[args.command]()
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
