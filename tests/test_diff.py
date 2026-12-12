from deltarecon import diff
from deltarecon.db import Database

P = "prog"


def result(host, status=200, tech=None):
    return {"host": host, "url": f"https://{host}", "status_code": status, "title": "T",
            "server": "nginx", "tech": tech or [], "ip": "1.1.1.1"}


def test_new_host_reported_once():
    db = Database(":memory:")
    new = diff.diff_enumeration(db, P, {"a.example.com"}, "t1")
    assert new == {"a.example.com"}
    ch = diff.diff_probe(db, P, {"a.example.com"}, [result("a.example.com")], "t1", new)
    assert [c.kind for c in ch] == ["new_live_host"]

    new2 = diff.diff_enumeration(db, P, {"a.example.com"}, "t2")
    assert new2 == set()
    assert diff.diff_probe(db, P, {"a.example.com"}, [result("a.example.com")], "t2", new2) == []


def test_status_and_tech_changes():
    db = Database(":memory:")
    new = diff.diff_enumeration(db, P, {"a.example.com"}, "t1")
    diff.diff_probe(db, P, {"a.example.com"}, [result("a.example.com", 403, ["Nginx"])], "t1", new)
    ch = diff.diff_probe(db, P, {"a.example.com"}, [result("a.example.com", 200, ["Nginx", "WordPress"])], "t2", set())
    kinds = {c.kind: c.detail for c in ch}
    assert kinds["status_changed"] == "403 -> 200"
    assert kinds["tech_changed"] == "+WordPress"


def test_host_gone_needs_two_misses():
    db = Database(":memory:")
    new = diff.diff_enumeration(db, P, {"a.example.com"}, "t1")
    diff.diff_probe(db, P, {"a.example.com"}, [result("a.example.com")], "t1", new)
    assert diff.diff_probe(db, P, {"a.example.com"}, [], "t2", set()) == []
    ch = diff.diff_probe(db, P, {"a.example.com"}, [], "t3", set())
    assert [c.kind for c in ch] == ["host_gone"]
    back = diff.diff_probe(db, P, {"a.example.com"}, [result("a.example.com")], "t4", set())
    assert [c.kind for c in back] == ["host_alive"]


def test_unprobed_hosts_are_not_marked_gone():
    db = Database(":memory:")
    new = diff.diff_enumeration(db, P, {"a.example.com"}, "t1")
    diff.diff_probe(db, P, {"a.example.com"}, [result("a.example.com")], "t1", new)
    for t in ("t2", "t3", "t4"):
        assert diff.diff_probe(db, P, set(), [], t, set()) == []


def test_urls_and_findings_deduplicate():
    db = Database(":memory:")
    assert len(diff.diff_urls(db, P, {"https://a.example.com/x": "gau"}, "t1")) == 1
    assert diff.diff_urls(db, P, {"https://a.example.com/x": "gau"}, "t2") == []
    f = {"template_id": "t", "name": "n", "severity": "high", "host": "a.example.com",
         "matched_at": "https://a.example.com/.git/config"}
    assert len(diff.diff_findings(db, P, [f], "t1")) == 1
    assert diff.diff_findings(db, P, [f], "t2") == []
