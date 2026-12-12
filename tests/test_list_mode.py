import io

from deltarecon.cli import _inject_run, main
from deltarecon.config import TEMPLATE, read_domains
from deltarecon.db import Database


def hosts(db, program):
    return {r["host"] for r in db.rows("hosts", program)}


def test_read_domains_cleans_input():
    text = "# targets\nexample.com\n\nhttps://Other.org/path\nnot a domain\n1.2.3.4\n*.third.net  # wildcard\nexample.com\n"
    valid, invalid = read_domains(list_file=None, domains=text.splitlines())
    assert valid == ["example.com", "other.org", "third.net"]
    assert "1.2.3.4" in invalid and "not" in invalid


def test_inject_run_handles_option_order():
    assert _inject_run(["-l", "d.txt"]) == ["run", "-l", "d.txt"]
    assert _inject_run(["-c", "x.yaml", "-l", "d.txt"]) == ["-c", "x.yaml", "run", "-l", "d.txt"]
    assert _inject_run(["run", "-l", "d.txt"]) == ["run", "-l", "d.txt"]
    assert _inject_run(["-l", "list"]) == ["run", "-l", "list"]   # a file named like a command
    assert _inject_run(["list", "hosts", "example.com"]) == ["list", "hosts", "example.com"]


def test_list_file_runs_with_no_config_and_no_subcommand(stub_tools, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "domains.txt").write_text("example.com\nhttps://Other.org/\nbad domain\n")
    monkeypatch.setenv("STUB_SUBS", "www.example.com")
    assert main(["-l", "domains.txt", "--no-notify"]) == 0

    db = Database(tmp_path / "recon.db")
    runs = {r["program"] for r in db.conn.execute("SELECT program FROM runs")}
    assert runs == {"example.com", "other.org"}
    assert "www.example.com" in hosts(db, "example.com")
    # each domain is scoped to itself: example.com results never leak into other.org
    assert "www.example.com" not in hosts(db, "other.org")
    # subdomains of a listed domain are in scope; unrelated domains are dropped
    assert "admin.example.com" in hosts(db, "example.com")
    assert not any("evil.org" in h for h in hosts(db, "example.com"))
    assert (tmp_path / "reports").is_dir()


def test_single_domain_exclude_and_global_option_after(stub_tools, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STUB_SUBS", "www.example.com,api.example.com")
    assert main(["-d", "example.com", "-x", "www.example.com,admin.example.com", "--no-notify",
                 "-c", "missing.yaml"]) == 0
    db = Database(tmp_path / "recon.db")
    assert hosts(db, "example.com") == {"example.com", "api.example.com"}


def test_stdin_list(stub_tools, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO("example.com\n"))
    monkeypatch.setenv("STUB_SUBS", "www.example.com")
    assert main(["-l", "-", "--no-notify"]) == 0
    assert "www.example.com" in hosts(Database(tmp_path / "recon.db"), "example.com")


def test_config_scope_rules_still_apply_to_listed_domains(stub_tools, tmp_path, monkeypatch):
    cfg = tmp_path / "config.yaml"
    cfg.write_text(TEMPLATE.replace('"admin.example.com", "*.internal.example.com"',
                                    '"admin.example.com", "api.example.com"'))
    (tmp_path / "d.txt").write_text("example.com\n")
    monkeypatch.setenv("STUB_SUBS", "www.example.com,api.example.com")
    assert main(["-c", str(cfg), "-l", str(tmp_path / "d.txt"), "--no-notify"]) == 0
    db = Database(tmp_path / "recon.db")
    assert hosts(db, "example") == {"example.com", "www.example.com"}   # stored under the config program


def test_follow_up_commands_work_for_listed_domains(stub_tools, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STUB_SUBS", "www.example.com")
    assert main(["-d", "example.com", "--no-notify"]) == 0
    capsys.readouterr()
    assert main(["list", "hosts", "example.com", "--alive"]) == 0
    assert "www.example.com" in capsys.readouterr().out
    assert main(["diff", "example.com"]) == 0
    assert main(["scope-test", "example.com", "www.example.com", "evil.org"]) == 0
    out = capsys.readouterr().out
    assert "IN   www.example.com" in out and "OUT  evil.org" in out


def test_bad_input_is_rejected(stub_tools, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "empty.txt").write_text("# nothing\n\n")
    assert main(["-l", "empty.txt", "--no-notify"]) == 1
    assert main(["-l", "nope.txt", "--no-notify"]) == 1
    assert main(["run", "example", "-d", "example.com"]) == 1
    assert main(["run", "example"]) == 1          # no config and nothing to run
    assert main(["-d", "example.com", "-x", "example.com"]) == 1   # everything excluded


def test_dropped_hosts_are_listed_with_reasons(stub_tools, tmp_path, monkeypatch, caplog):
    import logging
    caplog.set_level(logging.INFO)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STUB_SUBS", "www.example.com")
    assert main(["-d", "example.com", "--no-notify"]) == 0
    text = (tmp_path / "reports" / "example.com-dropped.txt").read_text()
    assert "evil.org\tdoes not match any in-scope pattern" in text
    assert "dropped evil.org" in caplog.text
