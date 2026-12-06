import sys
from pathlib import Path
from threading import Lock
import time
import http.client
import urllib.error
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import bounded_rss_fetch as rss


class Response:
    def __init__(self, body=b"<rss/>", headers=None):
        self.body = body
        self.headers = headers or {"Content-Type": "application/rss+xml"}
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def read(self, size):
        assert size == rss.MAX_BYTES + 1
        return self.body
    def geturl(self): return "https://example.test/redirected/feed"


def test_fetch_timeout_and_metadata(monkeypatch):
    def fake(req, timeout):
        assert timeout == 12
        assert req.get_header("Accept-encoding") == "identity"
        return Response()
    monkeypatch.setattr(rss, "safe_urlopen", fake)
    r = rss.fetch_one("https://example.test/feed")
    assert r.reason == "OK" and r.body == b"<rss/>"
    assert r.headers == {"content-location": "https://example.test/redirected/feed", "content-type": "application/rss+xml"}


@pytest.mark.parametrize("error,reason", [(TimeoutError(), "NETWORK_TIMEOUT"), (OSError(), "NETWORK_FAILURE"), (urllib.error.HTTPError("https://example.test", 429, "rate", {}, None), "HTTP_429")])
def test_failures(monkeypatch, error, reason):
    def fake(*args, **kwargs): raise error
    monkeypatch.setattr(rss, "safe_urlopen", fake)
    result = rss.fetch_one("https://example.test/feed")
    assert result.reason == reason and result.body == b""


def test_oversized(monkeypatch):
    monkeypatch.setattr(rss, "safe_urlopen", lambda *a, **k: Response(b"x" * (rss.MAX_BYTES + 1)))
    assert rss.fetch_one("https://example.test/feed").reason == "RESPONSE_TOO_LARGE"


def test_compressed(monkeypatch):
    monkeypatch.setattr(rss, "safe_urlopen", lambda *a, **k: Response(headers={"Content-Encoding": "gzip"}))
    assert rss.fetch_one("https://example.test/feed").reason == "UNSUPPORTED_ENCODING"


def test_order_dedup_and_concurrency(monkeypatch):
    active = peak = 0
    lock = Lock()
    calls = []
    def fake(url):
        nonlocal active, peak
        with lock:
            active += 1; peak = max(peak, active); calls.append(url)
        time.sleep(.015)
        with lock: active -= 1
        return rss.FetchResult(url)
    monkeypatch.setattr(rss, "fetch_one", fake)
    urls = [f"https://example.test/{i}" for i in range(17)]
    out = list(rss.iter_fetches(urls + [urls[0]]))
    assert [x.url for x in out] == urls and len(calls) == 17
    assert 1 < peak <= rss.WORKERS


def test_empty():
    assert list(rss.iter_fetches([])) == []


@pytest.mark.parametrize("error,reason", [
    (http.client.IncompleteRead(b"partial", 20), "HTTP_PROTOCOL_FAILURE"),
    (http.client.BadStatusLine("invalid"), "HTTP_PROTOCOL_FAILURE"),
    (urllib.error.URLError(TimeoutError()), "NETWORK_TIMEOUT"),
    (urllib.error.URLError("DNS failure"), "NETWORK_FAILURE"),
])
def test_protocol_failures_are_isolated(monkeypatch, error, reason):
    bad = "https://example.test/bad"
    good = "https://example.test/good"
    def fake(req, timeout):
        if req.full_url == bad:
            raise error
        return Response()
    monkeypatch.setattr(rss, "safe_urlopen", fake)
    results = list(rss.iter_fetches([bad, good]))
    assert [r.reason for r in results] == [reason, "OK"]
    assert results[0].body == b"" and results[1].body == b"<rss/>"


@pytest.mark.parametrize("length,reason", [("6", "OK"), ("7", "INCOMPLETE_RESPONSE"), ("-1", "INVALID_CONTENT_LENGTH"), ("invalid", "INVALID_CONTENT_LENGTH")])
def test_declared_length(monkeypatch, length, reason):
    monkeypatch.setattr(rss, "safe_urlopen", lambda *a, **k: Response(headers={"Content-Length": length}))
    result = rss.fetch_one("https://example.test/feed")
    assert result.reason == reason
    assert result.body == (b"<rss/>" if reason == "OK" else b"")


@pytest.mark.parametrize("body", [b"<rss/>", b"/etc/passwd", b"https://example.test/other", b""])
def test_downloaded_body_is_always_a_stream(body):
    from io import BytesIO
    headers = {"content-location": "https://example.test/feed", "content-type": "application/rss+xml"}
    result = rss.FetchResult("https://example.test/feed", body, headers)
    observed = []
    def parser(stream, *, response_headers):
        assert isinstance(stream, BytesIO)
        assert stream.read() == body
        assert response_headers == headers
        observed.append(stream)
        return "parsed"
    assert rss.parse_downloaded_feed(result, parser) == "parsed"
    assert observed[0].closed


def test_downloaded_stream_real_feedparser():
    feedparser = pytest.importorskip("feedparser")
    body = b'<rss version="2.0"><channel><title>Test</title><item><title>Advisory</title><link>https://example.test/advisory</link></item></channel></rss>'
    result = rss.FetchResult("https://example.test/feed", body, {"content-type": "application/rss+xml"})
    parsed = rss.parse_downloaded_feed(result, feedparser.parse)
    assert len(parsed.entries) == 1
    assert parsed.entries[0].title == "Advisory"
