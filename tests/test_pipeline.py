"""End-to-end test using small stub programs in place of the real recon tools."""
import pytest

from deltarecon.cli import main
from deltarecon.config import TEMPLATE
from deltarecon.db import Database


@pytest.fixture()
def env(tmp_path, stub_tools):
    cfg = tmp_path / "config.yaml"
    cfg.write_text(TEMPLATE)
    return cfg


def run(cfg, *extra):
    return main(["-c", str(cfg), "run", "example", "--no-notify", *extra])


def test_full_flow(env, monkeypatch):
    assert main(["-c", str(env), "init", "--force"]) == 0
    monkeypatch.setenv("STUB_SUBS", "www.example.com,api.example.com")

    # Run 1 is the baseline
    assert run(env) == 0
    db = Database(env.parent / "recon.db")
    hosts = {r["host"] for r in db.rows("hosts", "example")}
    assert hosts == {"example.com", "www.example.com", "api.example.com"}   # no admin.*, no evil.org
    urls = {r["url"] for r in db.rows("urls", "example")}
    assert "https://example.com/old?id=1" in urls
    assert not any("evil.org" in u or u.endswith(".png") for u in urls)
    assert len(db.rows("findings", "example")) >= 1
    assert db.get_run(1)["baseline"] == 1

    # Run 2: one new subdomain, only that one should be reported as new
    monkeypatch.setenv("STUB_SUBS", "www.example.com,api.example.com,beta.example.com")
    assert run(env) == 0
    ev = db.events("example", 2)
    new_live = [e["key"] for e in ev if e["kind"] == "new_live_host"]
    assert new_live == ["beta.example.com"]
    assert db.get_run(2)["baseline"] == 0

    # Runs 3 and 4: beta goes dark, reported gone only after two misses
    monkeypatch.setenv("STUB_DEAD", "beta.example.com")
    assert run(env) == 0
    assert not [e for e in db.events("example", 3) if e["kind"] == "host_gone"]
    assert run(env) == 0
    assert [e["key"] for e in db.events("example", 4) if e["kind"] == "host_gone"] == ["beta.example.com"]

    # Status change is detected
    monkeypatch.delenv("STUB_DEAD")
    monkeypatch.setenv("STUB_STATUS", "403")
    assert run(env) == 0
    assert any(e["kind"] == "status_changed" and e["detail"] == "200 -> 403" for e in db.events("example", 5))

    assert list((env.parent / "reports").glob("example-*.md"))


def test_missing_tool_stops_before_any_traffic(env, monkeypatch, tmp_path):
    (tmp_path / "bin" / "nuclei").unlink()
    assert run(env) == 1


def test_stage_subset_and_scope_test(env, monkeypatch, capsys):
    monkeypatch.setenv("STUB_SUBS", "www.example.com")
    assert run(env, "--stages", "enum,probe") == 0
    db = Database(env.parent / "recon.db")
    assert db.rows("urls", "example") == []
    assert main(["-c", str(env), "scope-test", "example", "admin.example.com", "www.example.com"]) == 0
    out = capsys.readouterr().out
    assert "OUT  admin.example.com" in out and "IN   www.example.com" in out
