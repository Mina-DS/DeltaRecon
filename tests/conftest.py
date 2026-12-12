import os
import stat
import sys

import pytest

STUBS = {
    "subfinder": """
import os
print("\\n".join(os.environ.get("STUB_SUBS", "").split(",")))
""",
    "assetfinder": """
print("admin.example.com")
print("evil.org")
""",
    "httpx": """
import json, os, sys
if "-version" in sys.argv:
    print("[INF] Current Version: v1.6.0", file=sys.stderr); sys.exit(0)
path = sys.argv[sys.argv.index("-l") + 1]
dead = set(filter(None, os.environ.get("STUB_DEAD", "").split(",")))
for h in open(path).read().split():
    if h in dead:
        continue
    print(json.dumps({"input": h, "url": "https://" + h, "status_code": int(os.environ.get("STUB_STATUS", "200")),
                      "title": "Home", "webserver": "nginx", "tech": ["Nginx"], "host_ip": "10.0.0.1"}))
""",
    "katana": """
import sys
path = sys.argv[sys.argv.index("-list") + 1]
for u in open(path).read().split():
    print(u + "/login")
print("https://evil.org/phish")
""",
    "gau": """
import sys
d = sys.argv[-1]
print("https://" + d + "/old?id=1")
print("https://www." + d + "/logo.png")
print("https://evil.org/x")
""",
    "nuclei": """
import json, sys
path = sys.argv[sys.argv.index("-l") + 1]
t = open(path).read().split()[0]
print(json.dumps({"template-id": "git-config", "info": {"name": "Git config exposure", "severity": "medium"},
                  "host": t, "matched-at": t + "/.git/config"}))
""",
}


@pytest.fixture()
def stub_tools(tmp_path, monkeypatch):
    """Put fake subfinder/httpx/etc. first on PATH so no real tool or network is used."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in STUBS.items():
        f = bin_dir / name
        f.write_text(f"#!{sys.executable}\n{body}")
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.delenv("RECON_WEBHOOK_URL", raising=False)
    return bin_dir
