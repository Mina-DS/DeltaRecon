#!/usr/bin/env bash
# One-command setup for deltarecon on Linux/macOS.
#   bash setup.sh               full setup (Python env + Go recon tools)
#   bash setup.sh --skip-tools  Python part only
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

SKIP_TOOLS=0
[[ "${1:-}" == "--skip-tools" ]] && SKIP_TOOLS=1

say()  { printf '\n==> %s\n' "$*"; }
fail() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

# 1. Python ---------------------------------------------------------------
say "Checking Python"
command -v python3 >/dev/null || fail "python3 not found. Install it first: sudo apt install python3 python3-venv python3-pip"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' \
  || fail "Python 3.10 or newer is required (found $(python3 --version))."

say "Creating virtual environment and installing Python packages"
python3 -m venv .venv || fail "Could not create a virtual environment. On Debian/Ubuntu run: sudo apt install python3-venv"
PIPLOG="$(mktemp)"
trap 'rm -f "$PIPLOG"' EXIT
if ! { .venv/bin/pip install --quiet --upgrade pip \
       && .venv/bin/pip install --quiet -r requirements.txt \
       && .venv/bin/pip install --quiet -e . ; } >"$PIPLOG" 2>&1; then
  cat "$PIPLOG" >&2
  fail "pip install failed (see the output above)."
fi

# 2. Launcher -------------------------------------------------------------
say "Writing launcher (run.sh)"
cat > run.sh << 'LAUNCH'
#!/usr/bin/env bash
# Runs deltarecon with the right Python environment and Go tools on PATH.
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="${GOBIN:-${GOPATH:-$HOME/go}/bin}:$PATH"
exec "$DIR/.venv/bin/deltarecon" "$@"
LAUNCH
chmod +x run.sh

# 3. Go tools -------------------------------------------------------------
FAILED=()
if [[ $SKIP_TOOLS -eq 0 ]]; then
  say "Checking Go"
  command -v go >/dev/null || fail "Go not found. Install it from https://go.dev/dl (or: sudo apt install golang-go on Kali/Debian 12+), then run this script again."
  read -r major minor <<< "$(go version | sed -E 's/.*go([0-9]+)\.([0-9]+).*/\1 \2/')"
  if (( major < 1 || (major == 1 && minor < 21) )); then
    fail "Go 1.21 or newer is required (found $(go version)). Install a current version from https://go.dev/dl"
  fi

  GOBIN_DIR="$(go env GOBIN)"
  [[ -n "$GOBIN_DIR" ]] || GOBIN_DIR="$(go env GOPATH)/bin"

  TOOLS=(
    "subfinder|github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    "assetfinder|github.com/tomnomnom/assetfinder@latest"
    "httpx|github.com/projectdiscovery/httpx/cmd/httpx@latest"
    "katana|github.com/projectdiscovery/katana/cmd/katana@latest"
    "gau|github.com/lc/gau/v2/cmd/gau@latest"
    "nuclei|github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  )
  for entry in "${TOOLS[@]}"; do
    name="${entry%%|*}"; pkg="${entry#*|}"
    if [[ -x "$GOBIN_DIR/$name" ]]; then
      say "$name already installed, skipping"
    else
      say "Installing $name (this can take a minute)"
      go install "$pkg" || FAILED+=("$name")
    fi
  done

  if [[ -x "$GOBIN_DIR/nuclei" ]]; then
    say "Updating nuclei templates"
    "$GOBIN_DIR/nuclei" -update-templates || echo "Template update failed; run '$GOBIN_DIR/nuclei -update-templates' later."
  fi
fi

# 4. Config ---------------------------------------------------------------
if [[ ! -f config.yaml ]]; then
  say "Creating config.yaml"
  ./run.sh init
else
  say "config.yaml already exists, leaving it alone"
fi

# 5. Summary --------------------------------------------------------------
say "Tool check"
./run.sh check-tools || true

printf '\n'
if [[ ${#FAILED[@]} -gt 0 ]]; then
  printf 'These tools failed to install: %s\nRe-run this script, or install them by hand (see README.md).\n\n' "${FAILED[*]}"
fi
cat << 'DONE'
Setup finished. Quickest way to use it:
  echo "yourdomain.com" > domains.txt        # only domains you are authorized to test
  ./run.sh -l domains.txt

Or, for custom scope rules per program, edit config.yaml and run:  ./run.sh run NAME
DONE
