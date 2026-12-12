# deltarecon

A small recon orchestrator for **authorized** bug bounty and pentesting work. It chains well-known
open-source tools, enforces your scope on every target, stores results in SQLite, and alerts you only
on what changed since the last run.

It is a terminal tool: one command does a full run and exits, so you can run it by hand or schedule it with cron.

## Quick mode: just give it a list of domains

No config file needed:

```bash
./run.sh -l domains.txt                  # one domain per line
./run.sh -d example.com                  # a single domain (repeat -d for more)
cat domains.txt | ./run.sh -l -          # read the list from stdin
./run.sh -l domains.txt -x 'admin.example.com,*.internal.example.com'   # out-of-scope patterns
./run.sh -l domains.txt --stages enum,probe                             # only some stages
```

Without `run.sh` the same works as `deltarecon -l domains.txt` (venv active) or `python3 recon.py -l domains.txt`.
The word `run` is optional.

The list file ignores blank lines and `#` comments, and cleans up entries such as `https://example.com/path`
or `*.example.com` down to `example.com`. IP addresses and invalid entries are skipped with a warning.

How scope works in this mode: **each listed domain is its own target, and only that domain and its subdomains
are in scope.** Everything else the tools return (for example third-party hosts from passive sources) is dropped.
Each domain gets its own database history, so it gets its own baseline run, and adding a new domain to the list
later will not flood you with "new host" alerts for the old ones. Targets run one after another.

If a listed domain also appears in a program in `config.yaml`, that program's scope rules (including its
out-of-scope list) are used instead, so a config can never be bypassed by listing the domain. Settings such as
`rate_limit` and the webhook still come from `config.yaml` if it exists, otherwise defaults apply
(results go in `./recon.db` and `./reports/`).

Afterwards the other commands accept the domain directly:

```bash
./run.sh list hosts example.com --alive
./run.sh diff example.com
./run.sh report example.com
```

## Pipeline

| # | Stage | Tools | Module |
|---|---|---|---|
| 1 | Scope intake and filter | built in | `scope.py` |
| 2 | Subdomain enumeration | subfinder, assetfinder | `stages/enumerate.py` |
| 3 | Live host probing | httpx | `stages/probe.py` |
| 4 | Tech and URL discovery | katana, gau (technology fingerprints come from httpx `-tech-detect`, which uses Wappalyzer data) | `stages/discover.py` |
| 5 | Vulnerability scanning | nuclei | `stages/scan.py` |
| 6 | Results store | SQLite | `db.py` |
| 7 | Diff engine | built in | `diff.py` |
| 8 | Alerts and reports | Discord or Slack webhook, markdown | `notify.py`, `report.py` |

`pipeline.py` runs the stages in order. A scheduler (cron) provides the loop back to the start.

## Easiest way: one command

```bash
bash setup.sh
```

This creates the Python environment, installs the six Go tools, updates nuclei templates, writes `run.sh`
and creates `config.yaml`. Needs Python 3.10+ and Go 1.21+ already installed. Afterwards run everything
with `./run.sh` (it sets up PATH for you, which also makes cron simpler):

```bash
./run.sh run example
0 3 * * * /home/you/deltarecon-project/run.sh run --all >> /home/you/recon.log 2>&1
```

`requirements.txt` lists only the Python dependency (PyYAML). The recon tools are Go programs, which
is why `setup.sh` exists. Use `bash setup.sh --skip-tools` to set up the Python side only.

The manual steps are below if you prefer them.

## Install

```bash
# 1. External tools (needs Go). Make sure $(go env GOPATH)/bin is FIRST on your PATH.
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/tomnomnom/assetfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -update-templates

# 2. This project
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

Warning: the Python package `httpx` installs a command with the same name. `deltarecon check-tools`
detects this, and the pipeline refuses to start if the wrong one is found.

## Quick start with a config file (several programs, custom scope rules)

```bash
deltarecon init                 # writes config.yaml and creates recon.db
nano config.yaml                # set your program's domains and scope rules
deltarecon check-tools          # confirm every tool is found
deltarecon scope-test example admin.example.com www.example.com
deltarecon run example          # first run is a baseline: it records, but does not flood you with alerts
deltarecon run example          # later runs report only what is new or changed
```

## Commands

```
deltarecon init [--force]
deltarecon check-tools
deltarecon scope-test PROGRAM_OR_DOMAIN HOST_OR_URL...
deltarecon [run] -l FILE | -d DOMAIN [-x PATTERNS] [--stages ...] [--no-notify] [--no-report]
deltarecon run [PROGRAM_OR_DOMAIN | --all] [--stages enum,probe,discover,scan] [--no-notify] [--no-report]
deltarecon diff PROGRAM_OR_DOMAIN [--run N]
deltarecon list hosts|urls|findings PROGRAM_OR_DOMAIN [--alive]
deltarecon report PROGRAM_OR_DOMAIN [--out report.md]
```

Exit codes: `0` success, `1` error, `2` another run holds the lock (safe for cron to ignore).

## Scope rules

Patterns are case-insensitive. Exclusions always win.

| Pattern | Matches |
|---|---|
| `example.com` | only `example.com` |
| `*.example.com` | any subdomain at any depth, not `example.com` itself |
| `admin.example.com` (out of scope) | only that exact host. Add `*.admin.example.com` to exclude everything beneath it |

Every enumerated host, probe result, discovered URL, scan target and finding is scope-checked.
Redirects to out-of-scope hosts are not crawled or scanned. A program must list its in-scope patterns explicitly.

## What the diff engine reports

`new_live_host`, `new_host` (no HTTP response), `host_alive`, `host_gone` (after 2 consecutive misses),
`status_changed`, `tech_changed`, `new_url`, `new_finding`. The first run for a program is a baseline:
it stores everything and sends a summary plus any findings, but no per-asset alerts.
Previously live hosts are re-probed every run even if passive enumeration misses them, which cuts false "gone" alerts.

## Alerts

Create a webhook in Discord (Channel settings > Integrations > Webhooks) or Slack, then export it:

```bash
export RECON_WEBHOOK_URL='https://discord.com/api/webhooks/...'
```

With long lists the notifier spaces messages out and retries once if the webhook is rate limited.
The URL is read from the environment and never written to the config or logs. No webhook means alerts
print to the terminal only. A message is sent only when something changed.

## Scheduling

Edit with `crontab -e`. Cron has a minimal environment, so set the PATH and webhook in the crontab itself:

```
PATH=/home/you/go/bin:/home/you/deltarecon/.venv/bin:/usr/local/bin:/usr/bin:/bin
RECON_WEBHOOK_URL=https://discord.com/api/webhooks/...
0 3 * * * cd /home/you/deltarecon && deltarecon run --all >> recon.log 2>&1
```

A lock file prevents overlapping runs. Stale locks from crashed processes are cleared automatically on Linux and macOS.

## Responsible use

- Only test programs and targets you are authorized to test, and re-read each program's rules on automated scanning.
- Keep `rate_limit` low. It applies to httpx, katana and nuclei. subfinder, assetfinder and gau query third-party sources, not the target.
- Nuclei findings are leads, not confirmed vulnerabilities. Verify manually before reporting.

## Development

```bash
pip install -e '.[dev]'
pytest
```

The end-to-end test in `tests/test_pipeline.py` replaces the real tools with small stub scripts, so it runs
with no network access. It covers baseline runs, new-host detection, scope dropping, the two-miss "gone" rule,
status changes, stage subsets and missing-tool handling.

## Extending

Add a tool by writing a function in `stages/` that takes the config and returns normalized data, then call it
from `pipeline.py`. To add amass back as a deep-scan option, add a block to `enumerate_subdomains()` next to the
assetfinder one.
