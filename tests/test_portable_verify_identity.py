"""Identity-aware fetch-back (``verify-published``): restricted candidate paths are read back only by an approved paid identity, an anonymous 200 on one of them is a
confidentiality FAILURE, and an anonymous 401/403 is the required answer (never an availability failure). Offline: the origin is a fake; no credential value is ever recorded."""
import json
import re
from pathlib import Path

import pytest

from tests.pp_support import REPO
from tests.test_portable_candidate import Site, build, stage, ws, vcfg  # noqa: F401  (ws is a fixture)
from portable_pipeline import exitcodes as X, verify as V

SECRET = "k-test-0123456789-ABCDEF"
RESTRICTED_FILES = ["api/reports/index.json", "reports/r1.html"]


def restricted_candidate(ws, tmp_path):
    st = stage(tmp_path)
    (st / "api" / "reports").mkdir(parents=True)
    (st / "api" / "reports" / "index.json").write_text(json.dumps({"generated_at": "2026-12-07T06:20:00Z", "count": 0, "reports": []}))
    (st / "reports").mkdir()
    (st / "reports" / "r1.html").write_text("<!doctype html><title>report</title><p>body</p>")
    return build(ws, st, tmp_path / "out")


class Gateway:
    """Anonymous callers are refused on restricted paths (the required behaviour); a key opens them; everything else is public."""

    def __init__(self, cand, *, anon_status=401, open_to_anonymous=(), key_status=200, retired=()):
        self.site = Site(cand["path"])
        self.anon_status, self.open_anon, self.key_status, self.retired = anon_status, set(open_to_anonymous), key_status, set(retired)
        self.anon_calls, self.auth_calls = [], []

    def _rel(self, url):
        return url.split("intel.cyberdudebivash.com/", 1)[1]

    def anon(self, url):
        rel = self._rel(url)
        self.anon_calls.append(rel)
        if rel in self.retired:
            return 410, b""
        if V.is_restricted_path(rel) and rel not in self.open_anon:
            return self.anon_status, b""
        return self.site(url)

    def auth(self, url):
        rel = self._rel(url)
        self.auth_calls.append(rel)
        if self.key_status != 200:
            return self.key_status, b""
        return self.site(url)


def run(cand, gw, *, with_auth=False, **kw):
    return V.verify_published(Path(cand["path"]), vcfg(**kw), fetch=gw.anon, fetch_auth=gw.auth if with_auth else None, sleep=lambda s: None)


# ------------------------------------------------------------------------------------------------------------------------------ classification
def test_restricted_classification_mirrors_the_gateway_policy_exactly():
    for rel in ("api/reports/index.json", "api/reports/latest.json", "api/reports/stats.json", "reports/x.html", "reports/2026/a.html", "reports/pdf/a.pdf"):
        assert V.is_restricted_path(rel), rel
    for rel in ("reports/sitemap.xml", "api/feed.json", "api/v1/intel/latest.json", "index.html", "api/reports.json", "reportsx/a.html"):
        assert not V.is_restricted_path(rel), rel


def test_the_python_classification_matches_the_javascript_policy_member_for_member():
    src = (REPO / "workers" / "intel-gateway" / "src" / "restricted-surface-policy.js").read_text()
    block = src[src.index("export const RESTRICTED_EXACT_SURFACES"):]
    block = block[:block.index("});")]
    exact = set(re.findall(r'"(/[^"]+)"\s*:', block))
    file_backed = {p.lstrip("/") for p in exact if p.endswith(".json") and p.startswith("/api/reports/")}
    assert file_backed == set(V.RESTRICTED_EXACT_FILES), "verify.py and restricted-surface-policy.js disagree on the file-backed restricted surfaces"
    assert 'REPORT_PAGE_PREFIX = "/reports/"' in src and 'RETIRED_REPORT_SITEMAP_PATH = "/reports/sitemap.xml"' in src
    assert V.REPORT_PREFIX == "reports/" and V.RETIRED_REPORT_SITEMAP == "reports/sitemap.xml"


def test_paid_feed_files_are_exactly_the_remaining_json_members_of_the_javascript_policy():
    """Policy 1.2.0 (OD-1..OD-4): every .json member of RESTRICTED_EXACT_SURFACES is either a report-catalog file or a paid-only feed file mirrored in verify.py."""
    src = (REPO / "workers" / "intel-gateway" / "src" / "restricted-surface-policy.js").read_text()
    block = src[src.index("export const RESTRICTED_EXACT_SURFACES"):]
    block = block[:block.index("});")]
    json_members = {p.lstrip("/") for p in set(re.findall(r'"(/[^"]+)"\s*:', block)) if p.endswith(".json")}
    assert json_members == set(V.RESTRICTED_EXACT_FILES) | set(V.PAID_FEED_FILES)
    assert not (set(V.RESTRICTED_EXACT_FILES) & set(V.PAID_FEED_FILES))
    assert all(not V.is_restricted_path(p) for p in V.PAID_FEED_FILES), "an anonymous 200 on a paid feed file must keep its pre-1.2.0 byte comparison"


class FeedGateway(Gateway):
    """A gateway at restricted-surface policy 1.2.0: the paid-only feed files answer 401/403 to anonymous callers; everything else is public."""

    def __init__(self, cand, *, feed_status=401, **kw):
        super().__init__(cand, **kw)
        self.feed_status = feed_status

    def anon(self, url):
        rel = self._rel(url)
        if rel in V.PAID_FEED_FILES:
            self.anon_calls.append(rel)
            return self.feed_status, b""
        return super().anon(url)


def feed_candidate(ws, tmp_path):
    return build(ws, stage(tmp_path), tmp_path / "out")


@pytest.mark.parametrize("anon_status", [401, 403])
def test_an_anonymous_refusal_of_a_paid_feed_file_is_identity_required_never_missing_or_blocked(ws, tmp_path, anon_status):
    c = feed_candidate(ws, tmp_path)
    gw = FeedGateway(c, feed_status=anon_status)
    r = run(c, gw)
    rows = {f["path"]: f for f in r["files"]}
    assert r["status"] == "IDENTITY_REQUIRED", r
    for p in ("api/feed.json", "api/v1/intel/latest.json"):
        assert rows[p]["status"] == "IDENTITY_PENDING" and rows[p]["access"] == "restricted" and rows[p]["anonymous_http"] == anon_status, p
    assert rows["index.html"]["status"] == "MATCH" and rows["api/feed_manifest.json"]["status"] == "MATCH"
    assert r["identity"]["identity_pending"] == 2 and r["identity"]["restricted_exposed"] == []
    assert gw.auth_calls == [], "no credential is used when none was supplied"


def test_an_approved_paid_identity_reads_the_paid_feed_files_back_and_the_candidate_verifies(ws, tmp_path):
    c = feed_candidate(ws, tmp_path)
    gw = FeedGateway(c)
    r = run(c, gw, with_auth=True)
    rows = {f["path"]: f for f in r["files"]}
    assert r["status"] == "VERIFIED" and r["matched"] == r["checked"] == 4
    assert rows["api/feed.json"]["status"] == "PROTECTED_MATCH" and rows["api/v1/intel/latest.json"]["status"] == "PROTECTED_MATCH"
    assert sorted(gw.auth_calls) == ["api/feed.json", "api/v1/intel/latest.json"], "only the refused files are re-read with the identity"


def test_a_rejected_identity_on_a_paid_feed_file_is_reported_as_such(ws, tmp_path):
    c = feed_candidate(ws, tmp_path)
    r = run(c, FeedGateway(c, key_status=403), with_auth=True)
    assert {f["path"]: f["status"] for f in r["files"]}["api/feed.json"] == "CREDENTIAL_REJECTED"
    assert r["status"] != "VERIFIED"


def test_a_gateway_that_still_serves_a_paid_feed_file_anonymously_is_compared_byte_for_byte_as_before(ws, tmp_path):
    c = feed_candidate(ws, tmp_path)
    r = V.verify_published(Path(c["path"]), vcfg(), fetch=Site(c["path"]), sleep=lambda s: None)
    rows = {f["path"]: f for f in r["files"]}
    assert r["status"] == "VERIFIED" and rows["api/feed.json"]["status"] == "MATCH" and rows["api/feed.json"]["access"] == "public"


# ------------------------------------------------------------------------------------------------------------------------------ outcomes
def test_anonymous_refusal_of_restricted_files_is_required_and_is_identity_pending_not_an_availability_failure(ws, tmp_path):
    c = restricted_candidate(ws, tmp_path)
    assert all(p in {f["path"] for f in c["manifest"]["files"]} for p in RESTRICTED_FILES), "the fixture must really carry restricted files"
    r = run(c, Gateway(c))
    rows = {x["path"]: x for x in r["files"]}
    assert r["status"] == "IDENTITY_REQUIRED" and r["identity"]["credential_supplied"] is False and r["identity"]["restricted_exposed"] == []
    assert all(rows[p]["status"] == "IDENTITY_PENDING" and rows[p]["anonymous_http"] == 401 for p in RESTRICTED_FILES if p in rows)
    assert all(x["status"] == "MATCH" for x in r["files"] if x["access"] == "public")
    assert r["published"] is False


def test_403_is_the_same_required_refusal_as_401(ws, tmp_path):
    c = restricted_candidate(ws, tmp_path)
    assert run(c, Gateway(c, anon_status=403))["status"] == "IDENTITY_REQUIRED"


def test_an_anonymous_200_on_a_restricted_path_fails_security_and_the_body_is_never_kept(ws, tmp_path):
    c = restricted_candidate(ws, tmp_path)
    r = run(c, Gateway(c, open_to_anonymous={"api/reports/index.json"}))
    assert r["status"] == "FAILED" and r["reason"] == "RESTRICTED_PATH_ANONYMOUSLY_READABLE" and r["identity"]["restricted_exposed"] == ["api/reports/index.json"]
    exposed = next(x for x in r["files"] if x["path"] == "api/reports/index.json")
    assert exposed["status"] == "PROTECTED_EXPOSED" and "observed_sha256" not in exposed and "body" not in exposed
    assert "intel" not in json.dumps(exposed).lower().replace("intel.cyberdudebivash", "")


def test_an_approved_paid_identity_reads_the_restricted_files_back_byte_for_byte(ws, tmp_path):
    c = restricted_candidate(ws, tmp_path)
    gw = Gateway(c)
    r = run(c, gw, with_auth=True)
    assert r["status"] == "VERIFIED" and r["matched"] == r["checked"] and r["identity"]["credential_supplied"] is True
    rows = {x["path"]: x for x in r["files"]}
    assert all(rows[p]["status"] == "PROTECTED_MATCH" and rows[p]["authenticated_http"] == 200 for p in RESTRICTED_FILES)
    assert set(gw.auth_calls) == set(RESTRICTED_FILES)            # the credential is presented ONLY to restricted paths, after the anonymous refusal was observed


def test_a_paid_identity_that_reads_different_bytes_is_different_never_a_match(ws, tmp_path):
    c = restricted_candidate(ws, tmp_path)
    gw = Gateway(c)
    ok_site = gw.site
    gw.auth = lambda url: (200, b'{"tampered": true}') if gw._rel(url) == "api/reports/index.json" else ok_site(url)
    r = run(c, gw, with_auth=True)
    assert r["status"] != "VERIFIED" and next(x for x in r["files"] if x["path"] == "api/reports/index.json")["status"] == "DIFFERENT"


def test_a_credential_the_gateway_rejects_is_reported_as_rejected_not_missing(ws, tmp_path):
    c = restricted_candidate(ws, tmp_path)
    r = run(c, Gateway(c, key_status=401), with_auth=True)
    assert r["status"] == "FAILED" and r["reason"] == "CREDENTIAL_REJECTED_BY_THE_GATEWAY"
    assert {x["status"] for x in r["files"] if x["access"] == "restricted"} == {"CREDENTIAL_REJECTED"}


def test_a_retired_path_must_be_gone_410_and_a_live_one_is_a_failure(ws, tmp_path):
    st = stage(tmp_path)
    (st / "reports").mkdir()
    (st / "reports" / "sitemap.xml").write_text("<urlset/>")
    c = build(ws, st, tmp_path / "out")
    if "reports/sitemap.xml" not in {f["path"] for f in c["manifest"]["files"]}:
        pytest.skip("the TLP boundary withheld the retired sitemap from this fixture")
    gone = run(c, Gateway(c, retired={"reports/sitemap.xml"}))
    assert next(x for x in gone["files"] if x["path"] == "reports/sitemap.xml")["status"] == "RETIRED_GONE"
    live = run(c, Gateway(c))
    assert next(x for x in live["files"] if x["path"] == "reports/sitemap.xml")["status"] == "RETIRED_STILL_SERVED" and live["status"] != "VERIFIED"


def test_the_credential_value_is_never_serialised_anywhere_in_the_result_or_the_config_repr(ws, tmp_path):
    c = restricted_candidate(ws, tmp_path)
    cfg = vcfg(credential=SECRET)
    assert SECRET not in repr(cfg)
    r = V.verify_published(Path(c["path"]), cfg, fetch=Gateway(c).anon, fetch_auth=Gateway(c).auth, sleep=lambda s: None)
    assert SECRET not in json.dumps(r) and r["identity"]["credential_supplied"] is True


# ------------------------------------------------------------------------------------------------------------------------------ CLI
def run_cli(capsys, monkeypatch, cand, gw, *argv, env=None):
    from portable_pipeline import cli
    seen = {}

    def factory(hosts, timeout_s=20.0, max_bytes=16 * 1024 * 1024, headers=None):         # the ONLY network seam: no socket is ever opened by these tests
        seen.setdefault("headers", []).append(dict(headers or {}))
        return gw.auth if headers and headers.get("X-API-Key") == SECRET else gw.anon

    monkeypatch.setattr(V, "default_fetch_factory", factory)
    for k in ("CDB_VERIFY_PAID_KEY",):
        monkeypatch.delenv(k, raising=False)
    for k, v in (env or {}).items():
        monkeypatch.setenv(k, v)
    rc = cli.main(["verify-published", "--candidate", cand["path"], "--attempts", "1", "--wait-s", "0", *argv])
    out = capsys.readouterr()
    return rc, json.loads(out.out), out, seen


def test_cli_without_a_credential_reports_identity_required_exit_13_and_lists_only_real_gaps(ws, tmp_path, capsys, monkeypatch):
    c = restricted_candidate(ws, tmp_path)
    rc, d, raw, seen = run_cli(capsys, monkeypatch, c, Gateway(c))
    assert rc == X.VERIFICATION_FAILED and d["reason"] == "IDENTITY_REQUIRED" and d["summary"]["identity"]["credential_supplied"] is False
    assert {u["status"] for u in d["summary"]["unmatched"]} == {"IDENTITY_PENDING"}          # MATCH / PROTECTED_MATCH / RETIRED_GONE rows are not "unmatched"
    assert seen["headers"] == [{}]                                                            # the anonymous fetcher carries no identity header


def test_cli_reads_the_credential_from_the_NAMED_environment_variable_sends_it_only_as_a_header_and_never_echoes_it(ws, tmp_path, capsys, monkeypatch):
    c = restricted_candidate(ws, tmp_path)
    rc, d, raw, seen = run_cli(capsys, monkeypatch, c, Gateway(c), "--credential-env", "CDB_VERIFY_PAID_KEY", env={"CDB_VERIFY_PAID_KEY": SECRET})
    assert rc == X.OK and d["reason"] == "VERIFIED" and d["summary"]["identity"]["credential_supplied"] is True and d["summary"]["unmatched"] == []
    assert SECRET not in raw.out and SECRET not in raw.err
    assert {"X-API-Key": SECRET} in seen["headers"] and {} in seen["headers"]


def test_cli_anonymous_200_on_a_restricted_path_exits_13_with_the_security_reason(ws, tmp_path, capsys, monkeypatch):
    c = restricted_candidate(ws, tmp_path)
    rc, d, raw, _ = run_cli(capsys, monkeypatch, c, Gateway(c, open_to_anonymous={"reports/r1.html"}))
    assert rc == X.VERIFICATION_FAILED and d["reason"] == "FAILED" and d["summary"]["reason"] == "RESTRICTED_PATH_ANONYMOUSLY_READABLE"
    assert d["summary"]["identity"]["restricted_exposed"] == ["reports/r1.html"]
