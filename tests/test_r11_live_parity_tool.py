"""Tests for ``commercial/r11/tools/live_parity_check.py`` (read-only live parity check of the R11 commercial pages).

The tool is exercised against a local loopback HTTP server only. No external host is contacted.
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "commercial" / "r11" / "tools" / "live_parity_check.py"
STAGED = ROOT / "commercial" / "r11" / "staged"
MANIFEST = STAGED / "MANIFEST.json"

_spec = importlib.util.spec_from_file_location("live_parity_check", TOOL)
vlp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vlp)  # type: ignore[union-attr]


def _manifest_files():
    return json.loads(MANIFEST.read_text(encoding="utf-8"))["files"]


class _Server:
    """Loopback origin serving ``routes`` (path -> (status, body, extra headers))."""

    def __init__(self, routes):
        outer = routes

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802 - http.server API
                entry = outer.get(self.path, (404, b"not found", {}))
                if callable(entry):  # Accept-dependent answer, like the observed edge behaviour
                    entry = entry(self.headers.get("Accept", ""))
                status, body, headers = entry
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):  # silence
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


def _r11_routes():
    routes = {}
    for name in _manifest_files():
        body = (STAGED / name).read_bytes()
        routes[f"/{name}"] = (200, body, {"Cache-Control": "no-store"})
        if name == "public.html":
            routes["/"] = (200, body, {})
            routes["/index.html"] = (200, body, {})
        else:
            routes[f"/{name[:-5]}"] = (200, body, {})
    return routes


def test_blob_id_equals_git_hash_object_and_every_staged_page_matches_the_manifest():
    for name, entry in _manifest_files().items():
        data = (STAGED / name).read_bytes()
        assert vlp.blob_sha1(data) == entry["git_blob_sha1"], name
        git = subprocess.run(["git", "hash-object", "--stdin"], input=data, capture_output=True, check=True)
        assert git.stdout.decode().strip() == vlp.blob_sha1(data), name


def test_all_nine_assets_at_r11_is_ok_and_withheld_contact_strings_are_absent():
    with _Server(_r11_routes()) as s:
        report = vlp.run(s.base, MANIFEST, include_aliases=False, require_aliases=False)
    assert report["ok"] is True
    assert report["counts"]["R11"] == 9 and sum(report["counts"].values()) == 9
    assert [r["path"] for r in report["results"]][:2] == ["/", "/api-docs.html"]
    assert all(sum(r["withheld_contact_strings"].values()) == 0 for r in report["results"])
    assert all(r["kind"] == "asset" for r in report["results"])


def test_a_superseded_r10_page_is_reported_as_r10_and_fails(tmp_path):
    files = _manifest_files()
    routes = _r11_routes()
    old = b"<html>R10 pricing +91 8179881447 wa.me/918179881447 tel:+918179881447</html>"
    routes["/pricing.html"] = (200, old, {})
    patched = json.loads(MANIFEST.read_text(encoding="utf-8"))
    patched["files"]["pricing.html"]["r10_blob_sha1"] = vlp.blob_sha1(old)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(patched), encoding="utf-8")
    with _Server(routes) as s:
        report = vlp.run(s.base, manifest, include_aliases=False, require_aliases=False)
    row = next(r for r in report["results"] if r["path"] == "/pricing.html")
    assert row["verdict"] == "R10" and report["ok"] is False
    assert row["withheld_contact_strings"] == {"8179881447": 3, "wa.me": 1, "tel:": 1}
    assert report["counts"]["R11"] == 8 and report["counts"]["R10"] == 1
    assert files["pricing.html"]["git_blob_sha1"] == row["expected_blob_sha1"]


def test_edge_modified_bytes_are_other_never_normalised_into_a_match():
    routes = _r11_routes()
    body = (STAGED / "upgrade.html").read_bytes().replace(b"</body>", b"<script defer src=x></script></body>", 1)
    assert body != (STAGED / "upgrade.html").read_bytes()
    routes["/upgrade.html"] = (200, body, {})
    with _Server(routes) as s:
        report = vlp.run(s.base, MANIFEST, include_aliases=False, require_aliases=False)
    row = next(r for r in report["results"] if r["path"] == "/upgrade.html")
    assert row["verdict"] == "OTHER" and report["ok"] is False


def test_redirect_error_and_non_200_never_count_as_parity():
    routes = _r11_routes()
    routes["/login.html"] = (302, b"", {"Location": "/somewhere"})
    routes["/api-docs.html"] = (503, b"unavailable", {})
    del routes["/pricing.html"]  # 404
    with _Server(routes) as s:
        report = vlp.run(s.base, MANIFEST, include_aliases=False, require_aliases=False)
    by = {r["path"]: r for r in report["results"]}
    assert by["/login.html"]["verdict"] == "REDIRECT" and by["/login.html"]["location"] == "/somewhere"
    assert by["/api-docs.html"]["verdict"] == "OTHER" and by["/pricing.html"]["verdict"] == "OTHER"
    assert report["ok"] is False
    assert vlp.fetch("http://127.0.0.1:9/x")[3] is not None  # nothing listens on the discard port: transport error, not a match


def test_aliases_are_informational_unless_required():
    routes = _r11_routes()
    routes["/pricing"] = (200, b"a different extensionless variant", {})
    with _Server(routes) as s:
        informational = vlp.run(s.base, MANIFEST, include_aliases=True, require_aliases=False)
        gating = vlp.run(s.base, MANIFEST, include_aliases=True, require_aliases=True)
    alias = next(r for r in informational["results"] if r["path"] == "/pricing")
    assert alias["kind"] == "alias" and alias["verdict"] == "OTHER"
    assert informational["ok"] is True      # assets all R11, the alias does not gate
    assert gating["ok"] is False            # --require-aliases makes it gate
    assert len([r for r in informational["results"] if r["kind"] == "alias"]) == 8  # /index.html + 7 extensionless pages


@pytest.mark.parametrize("base", [
    "http://intel.cyberdudebivash.com", "ftp://example.com", "https://", "https://user:pw@example.com",
    "https://example.com/path", "https://example.com/?q=1", "javascript:alert(1)",
])
def test_unsafe_or_malformed_targets_are_refused_before_any_request(base):
    with pytest.raises(ValueError):
        vlp.validate_base(base)


def test_loopback_http_and_plain_https_origins_are_accepted():
    assert vlp.validate_base("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert vlp.validate_base("https://intel.cyberdudebivash.com/") == "https://intel.cyberdudebivash.com"


def test_cli_exit_codes_and_receipt(tmp_path, capsys):
    out = tmp_path / "parity.json"
    with _Server(_r11_routes()) as s:
        assert vlp.main([s.base, "--out", str(out)]) == 0
    receipt = json.loads(out.read_text(encoding="utf-8"))
    assert receipt["schema"] == vlp.SCHEMA and receipt["ok"] is True
    assert "customer checkout" in receipt["not_established"]
    assert vlp.main(["http://example.com"]) == 2                       # plain http to a non-loopback host
    assert vlp.main(["http://127.0.0.1:1", "--manifest", str(tmp_path / "missing.json")]) == 2
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"files": {"public.html": {"git_blob_sha1": "x"}}}), encoding="utf-8")
    assert vlp.main(["http://127.0.0.1:1", "--manifest", str(bad)]) == 2
    capsys.readouterr()


def test_the_tool_makes_only_get_requests_and_contains_no_secret_handling():
    text = TOOL.read_text(encoding="utf-8")
    assert 'method="GET"' in text
    for forbidden in ("POST", "PUT", "DELETE", "Authorization", "X-API-Key", "Cookie", "os.environ", "subprocess"):
        assert forbidden not in text, forbidden


BEACON = (b'<script type="module" src="https://static.cloudflareinsights.com/beacon.min.js/vabc" '
          b'integrity="sha512-x" data-cf-beacon=\'{"version":"2024.11.0"}\' crossorigin="anonymous"></script>\n')


def _with_edge_beacon(body: bytes):
    """Answer like the observed edge: identity bytes for */*, one injected element for text/html."""
    def answer(accept: str):
        if "text/html" in accept:
            return 200, body.replace(b"</body>", BEACON + b"</body>", 1), {}
        return 200, body, {}
    return answer


def test_edge_injected_beacon_is_reported_as_browser_view_only_and_does_not_break_parity():
    routes = _r11_routes()
    for name in ("pricing.html", "upgrade.html"):
        routes[f"/{name}"] = _with_edge_beacon((STAGED / name).read_bytes())
    with _Server(routes) as s:
        report = vlp.run(s.base, MANIFEST, include_aliases=False, require_aliases=False)
    by = {r["path"]: r for r in report["results"]}
    assert report["ok"] is True                                   # parity is judged on Accept: */*
    for path in ("/pricing.html", "/upgrade.html"):
        view = by[path]["browser_view"]
        assert by[path]["verdict"] == "R11"
        assert view["differs"] is True and view["cloudflare_beacon_only"] is True and view["delta_bytes"] == len(BEACON)
    assert by["/login.html"]["browser_view"] == {"differs": False, "delta_bytes": 0, "cloudflare_beacon_only": False}


def test_a_browser_view_difference_that_is_not_exactly_one_beacon_is_unexplained():
    routes = _r11_routes()
    body = (STAGED / "login.html").read_bytes()

    def answer(accept):
        if "text/html" in accept:
            return 200, body.replace(b"</body>", BEACON + b"<script src=//evil.example/x.js></script></body>", 1), {}
        return 200, body, {}
    routes["/login.html"] = answer
    with _Server(routes) as s:
        report = vlp.run(s.base, MANIFEST, include_aliases=False, require_aliases=False)
    view = next(r for r in report["results"] if r["path"] == "/login.html")["browser_view"]
    assert view["differs"] is True and view["cloudflare_beacon_only"] is False


def test_identity_bytes_that_differ_are_never_excused_by_the_beacon_logic():
    routes = _r11_routes()
    tampered = (STAGED / "api-docs.html").read_bytes() + b"<!-- changed -->"
    routes["/api-docs.html"] = _with_edge_beacon(tampered)
    with _Server(routes) as s:
        report = vlp.run(s.base, MANIFEST, include_aliases=False, require_aliases=False)
    row = next(r for r in report["results"] if r["path"] == "/api-docs.html")
    assert row["verdict"] == "OTHER" and report["ok"] is False


def test_cloudflare_email_obfuscation_markers_are_counted_and_absent_from_the_approved_pages():
    routes = _r11_routes()
    obfuscated = b'<a href="/cdn-cgi/l/email-protection#ab"><span class="__cf_email__" data-cfemail="ab12">[email&#160;protected]</span></a>'
    routes["/pricing"] = (200, obfuscated * 2, {})
    with _Server(routes) as s:
        report = vlp.run(s.base, MANIFEST, include_aliases=True, require_aliases=False)
    by = {r["path"]: r for r in report["results"]}
    assert by["/pricing"]["cf_email_obfuscation_markers"] == 2
    assert all(r["cf_email_obfuscation_markers"] == 0 for r in report["results"] if r["kind"] == "asset")
