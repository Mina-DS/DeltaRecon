import pytest

from deltarecon.diff import Change
from deltarecon.notify import Notifier, chunk_text, format_changes


def test_chunking_respects_limit():
    text = "\n".join(f"line {i} " + "x" * 50 for i in range(200))
    chunks = chunk_text(text, limit=500)
    assert all(len(c) <= 500 for c in chunks)
    assert "\n".join(chunks).count("line ") == 200


def test_format_caps_each_group():
    changes = [Change("new_url", f"https://a.example.com/{i}", "gau") for i in range(40)]
    msg = format_changes("p", changes, False, {}, max_per_kind=5)
    assert "and 35 more" in msg


def test_baseline_only_lists_findings():
    changes = [Change("new_live_host", "a.example.com"),
               Change("new_finding", "https://a.example.com/.git/config", "Git config", "medium")]
    msg = format_changes("p", changes, True, {"enumerated": 1, "live": 1, "urls": 0, "findings": 1})
    assert "Baseline run complete" in msg and "Git config" in msg and "a.example.com -" not in msg


def test_webhook_must_be_https():
    with pytest.raises(ValueError):
        Notifier("http://example.org/hook")
    assert not Notifier(None).enabled


def test_rate_limit_is_retried_once(monkeypatch):
    import io
    import urllib.error

    from deltarecon import notify

    calls = []

    def fake_urlopen(req, timeout=0):
        calls.append(1)
        if len(calls) == 1:
            raise urllib.error.HTTPError(req.full_url, 429, "Too Many", {"Retry-After": "1"}, io.BytesIO())
        return io.BytesIO()

    monkeypatch.setattr(notify.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(notify.time, "sleep", lambda s: None)
    assert notify.Notifier("https://example.org/hook").send("hello") is True
    assert len(calls) == 2
