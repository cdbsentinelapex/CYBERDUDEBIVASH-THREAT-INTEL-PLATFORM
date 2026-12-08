"""Bounded, ordered RSS downloads; workers never mutate ingestion state."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
import http.client
from io import BytesIO
import urllib.error
import urllib.request

try:
    from cdb_safe_http import safe_urlopen
except ImportError:
    from scripts.cdb_safe_http import safe_urlopen

WORKERS = 6
TIMEOUT_SECONDS = 12
MAX_BYTES = 4 * 1024 * 1024


@dataclass(frozen=True)
class FetchResult:
    url: str
    body: bytes = b""
    headers: dict | None = None
    reason: str = "OK"
    # UTC instant (``YYYY-MM-DDTHH:MM:SSZ``) at which the complete response body was received. Empty for failures and for
    # callers that construct a result without observing a fetch: consumers must treat empty as "no retrieval evidence".
    retrieved_at: str = ""


def fetch_one(url):
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "CyberDudeBivash-SentinelAPEX/142.0 (Intel-Ingestor)",
            "Accept-Encoding": "identity",
        })
        with safe_urlopen(req, timeout=TIMEOUT_SECONDS) as resp:
            if resp.headers.get("Content-Encoding", "identity").lower() not in ("", "identity"):
                return FetchResult(url, reason="UNSUPPORTED_ENCODING")
            body = resp.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                return FetchResult(url, reason="RESPONSE_TOO_LARGE")
            declared = resp.headers.get("Content-Length")
            if declared is not None:
                try:
                    expected = int(declared)
                except (TypeError, ValueError):
                    return FetchResult(url, reason="INVALID_CONTENT_LENGTH")
                if expected < 0:
                    return FetchResult(url, reason="INVALID_CONTENT_LENGTH")
                if expected != len(body):
                    return FetchResult(url, reason="INCOMPLETE_RESPONSE")
            headers = {"content-location": resp.geturl()}
            if resp.headers.get("Content-Type"):
                headers["content-type"] = resp.headers["Content-Type"]
            retrieved_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return FetchResult(url, body, headers, retrieved_at=retrieved_at)
    except urllib.error.HTTPError as exc:
        return FetchResult(url, reason=f"HTTP_{exc.code}")
    except urllib.error.URLError as exc:
        reason = "NETWORK_TIMEOUT" if isinstance(exc.reason, TimeoutError) else "NETWORK_FAILURE"
        return FetchResult(url, reason=reason)
    except http.client.HTTPException:
        return FetchResult(url, reason="HTTP_PROTOCOL_FAILURE")
    except TimeoutError:
        return FetchResult(url, reason="NETWORK_TIMEOUT")
    except (OSError, ValueError):
        return FetchResult(url, reason="NETWORK_FAILURE")


def iter_fetches(urls):
    """One fetch per distinct configured URL, bounded batches, original order."""
    unique = list(dict.fromkeys(urls))
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for start in range(0, len(unique), WORKERS):
            yield from pool.map(fetch_one, unique[start:start + WORKERS])


def parse_downloaded_feed(result, parser):
    """Parse a downloaded body as a stream, never as a resource locator."""
    with BytesIO(result.body) as stream:
        return parser(stream, response_headers=result.headers or {})
