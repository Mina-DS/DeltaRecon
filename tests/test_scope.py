from deltarecon.scope import Scope, normalize_host


def make():
    return Scope(["example.com", "*.example.com"], ["admin.example.com", "*.internal.example.com"])


def test_apex_and_subdomains_allowed():
    s = make()
    assert s.allows("example.com")
    assert s.allows("www.example.com")
    assert s.allows("a.b.example.com")


def test_exclusions_win():
    s = make()
    assert not s.allows("admin.example.com")
    assert not s.allows("db.internal.example.com")


def test_lookalike_domains_rejected():
    s = make()
    assert not s.allows("notexample.com")
    assert not s.allows("example.com.evil.org")
    assert not s.allows("evil.org")


def test_urls_and_ports_are_reduced_to_host():
    s = make()
    assert s.allows("https://www.example.com:8443/login?x=1")
    assert not s.allows("https://admin.example.com/")
    assert normalize_host("HTTP://WWW.Example.com./a") == "www.example.com"


def test_garbage_is_rejected():
    s = make()
    for bad in ["", "   ", "-bad.example.com", "exa mple.com", "*"]:
        assert not s.allows(bad)


def test_partition_counts_dropped():
    kept, dropped = make().partition(["a.example.com", "A.example.com", "evil.org", "admin.example.com"])
    assert kept == ["a.example.com"]
    assert dropped == 2


def test_explain_gives_reasons():
    s = make()
    assert s.explain("www.example.com") == ""
    assert "out-of-scope rule 'admin.example.com'" in s.explain("admin.example.com")
    assert "in-scope pattern" in s.explain("evil.org")
    assert "valid hostname" in s.explain("exa mple.com")


def test_underscore_subdomains_are_in_scope():
    assert make().allows("dev_api.example.com")
