"""Only scores published by NVD or FIRST.org may reach the feed, and a failed request must change nothing."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO), str(REPO / "scripts")]
import merge_ingest_generation as M  # noqa: E402
import official_scores as Q  # noqa: E402

NOW = datetime(2026, 12, 26, 8, tzinfo=timezone.utc)
V98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V43 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"


def cve(n):
    return f"CVE-2026-{10000 + n}"


def metric(score, vector, source="cna@example.org", kind="Secondary"):
    return {"source": source, "type": kind, "cvssData": {"baseScore": score, "vectorString": vector}}


def book(n, cvss=None, epss=None):
    at = NOW.isoformat()
    return {"cvss": {cve(n): {"at": at, "row": cvss}}, "epss": {cve(n): {"at": at, "row": epss}}}


def row(n, **extra):
    return {"id": f"intel--{n}", "title": f"{cve(n)} - Example flaw", "source_name": "cvefeed.io", "source_url": f"https://cvefeed.io/vuln/detail/{cve(n)}", "severity": "MEDIUM",
            "risk_score": 5.0, "tlp": "TLP:CLEAR", **extra}


def test_nvd_own_rating_wins_then_the_issuer_and_only_scores_that_match_their_vector():
    issuer, nist = metric(4.3, V43, kind="Primary"), metric(9.8, V98, "nvd@nist.gov")
    assert Q.official_cvss({"cvssMetricV31": [issuer, nist]}) == [9.8, V98, "NVD"]
    assert Q.official_cvss({"cvssMetricV31": [issuer]}) == [4.3, V43, "CVE issuer, via NVD"]
    assert Q.official_cvss({"cvssMetricV31": [metric(7.0, V43)]}) is None                      # contradicts its vector
    assert Q.official_cvss({"cvssMetricV40": [metric(9.3, "CVSS:4.0/AV:N")], "cvssMetricV2": [metric(7.5, "AV:N/AC:L")]}) is None


def test_a_row_gets_the_scores_of_the_one_cve_it_is_about():
    item = row(1)
    assert Q.rate(item, book(1, [9.8, V98, "NVD"], {"epss": 0.0053, "date": "2026-12-25"}))
    assert (item["cve_id"], item["cvss_score"], item["cvss_vector"], item["cvss_source"], item["severity"], item["severity_basis"]) == (cve(1), 9.8, V98, "NVD", "CRITICAL", "cvss_v3_base")
    assert (item["epss_score"], item["epss"], item["epss_source"]) == (0.53, "0.53%", "FIRST.org")
    assert not Q.rate(item, book(1, [9.8, V98, "NVD"], {"epss": 0.0053, "date": "2026-12-25"}))
    for other in (row(1, title="Five flaws including CVE-2026-10001"), row(1, source_url="https://news.example/story"), row(1, cve_ids=[cve(1), cve(2)])):
        Q.rate(other, book(1, [9.8, V98, "NVD"]))
        assert "cvss_score" not in other and other["severity"] == "MEDIUM"


def test_guessed_scores_go_even_when_there_is_no_official_one():
    item = row(1, cvss_score=9.0, cvss_source="keyword_estimate", epss_score=0.97)
    assert Q.rate(item, {}) and "cvss_score" not in item and "cvss_source" not in item and item["epss_score"] is None
    known = row(2, epss_score=0.53, epss="0.53%", epss_pct=0.53, epss_source="FIRST.org", cvss_score=5.0, cvss_source="github_advisory")
    before = dict(known, cve_id=cve(2), cve_ids=[cve(2)])
    Q.rate(known, {})
    assert known == before                                                                     # not asked yet: nothing is removed


def test_answers_are_remembered_and_failures_change_nothing():
    calls = []

    def nvd(cves):
        calls.append(cves)
        return {cve(1): {"row": [9.8, V98, "NVD"], "info": {"status": "Analyzed"}}, cve(2): {"row": None, "info": None}}

    def go(b, now, nvd=nvd, epss=lambda c: {cve(1): {"epss": 0.1, "date": "2026-12-25"}}, n=3, **k):
        return Q.refresh(b, [cve(i) for i in range(1, n + 1)], now, nvd=nvd, epss=epss, pause=0, **k)
    b = {}
    assert go(b, NOW) == {"cvss": 3, "epss": 3, "unreachable": [], "waiting": 0}
    assert go(b, NOW + timedelta(hours=1))["cvss"] == 0 and len(calls) == 1
    assert go(b, NOW + timedelta(hours=7))["cvss"] == 2 and calls[-1] == [cve(2), cve(3)]      # unscored ones are asked again
    saved = json.dumps(b)
    r = go(b, NOW + timedelta(days=9), nvd=lambda c: None, epss=lambda c: None)
    assert r["unreachable"] == ["FIRST", "NVD"] and json.dumps(b) == saved
    go(b, NOW + timedelta(days=9), nvd=lambda c: {})                                           # NVD answers without the CVE: the rating stays
    assert b["cvss"][cve(1)]["row"][0] == 9.8


def test_a_large_backlog_is_spread_over_runs_with_the_first_ones_first():
    asked, b = [], {}
    r = Q.refresh(b, [cve(i) for i in range(500)], NOW, budget=-1, pause=0, nvd=lambda c: asked.extend(c) or {}, epss=lambda c: {})
    assert asked == [cve(i) for i in range(100)] and r["waiting"] == 400


def test_the_publisher_limit_and_the_cvss_rating_agree_and_repeating_changes_nothing():
    from p0_r44_publication_boundary import enforce_public_risk_truth
    item = row(1, source_name="nvd.nist.gov", source_url=f"https://nvd.nist.gov/vuln/detail/{cve(1)}", severity="HIGH", risk_score=5.5)
    b = book(1, [9.8, V98, "NVD"], {"epss": 0.0053, "date": "2026-12-25"})
    assert M.official([item], b) == 1
    assert (item["severity"], item["risk_score"], item["cvss_score"]) == ("CRITICAL", 8.5, 9.8)
    assert enforce_public_risk_truth([item])[0][0] == item and M.official([item], b) == 0


def test_a_small_epss_percentage_is_not_read_as_a_high_probability():
    item = row(1, confidence_label="MEDIUM_CONFIDENCE", confidence_score_v2=20, confidence_rationale="old", severity="HIGH",
               confidence_factors=[{"factor": "epss_very_high", "weight": 12, "signal": "EPSS score 0.530"}, {"factor": "high_trust_source", "weight": 8, "signal": "x"}])
    M.official([item], book(1, [4.3, V43, "NVD"], {"epss": 0.0053, "date": "2026-12-25"}))
    assert (item["confidence_score_v2"], item["confidence_label"], [f["factor"] for f in item["confidence_factors"]]) == (8, "LOW_CONFIDENCE", ["high_trust_source"])


def test_confidence_comes_with_reasons_and_never_claims_exploitation_without_evidence():
    nvd = dict(source_name="nvd.nist.gov", source="nvd.nist.gov", source_url=f"https://nvd.nist.gov/vuln/detail/{cve(1)}")
    rows = [row(1, **nvd), row(2, title="Weekly security news", source="news.example", source_url="https://news.example/a")]
    M.official(rows, book(1, [9.8, V98, "NVD"]))
    assert M.add_confidence(rows) == 2 and M.add_confidence(rows) == 0
    a, b = rows
    assert (a["confidence_label"], a["sla_priority"], a["severity"]) == ("HIGH_CONFIDENCE", "P1", "CRITICAL") and "confirmed" not in a["recommended_sla_action"]
    assert a["confidence_score_v2"] == sum(f["weight"] for f in a["confidence_factors"]) and not M.is_detailed(a)
    assert b["confidence_label"] == "UNVERIFIED" and "cvss_score" not in b
    M.official(rows, book(1, [4.3, V43, "NVD"]))                                                # a new official rating updates label and deadline
    assert (a["confidence_label"], a["sla_priority"], a["severity"]) == ("MEDIUM_CONFIDENCE", "P3", "MEDIUM")
    known = row(3, kev_present=True, severity="HIGH", confidence_label="HIGH_CONFIDENCE")
    assert M.deadline(known)["sla_priority"] == "P0"


def test_cisa_rows_are_left_alone():
    item = row(1, id="kev--cve-2026-10001")
    before = dict(item)
    assert M.official([item], book(1, [9.8, V98, "NVD"])) == 0 and item == before


@pytest.mark.parametrize("body", [b"not json", b"[]", b'{"vulnerabilities": [{}]}'])
def test_a_bad_answer_counts_as_unreachable(monkeypatch, body):
    import io
    monkeypatch.setattr("official_scores.safe_urlopen", lambda *a, **k: io.BytesIO(body))
    assert Q.ask_nvd([cve(1)]) is None


def test_older_critical_rows_do_not_push_out_the_newest_ones(monkeypatch):
    monkeypatch.setattr(M, "CAP", 20)

    def item(n, hours, site, severity):
        at = (NOW - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"id": f"intel--{n}", "source_url": f"https://{site}/{n}", "published_at": at, "severity": severity}
    nvd = [item(n, 1 + n / 10, "nvd.nist.gov", "HIGH") for n in range(20)] + [item(100 + n, 60 + n, "nvd.nist.gov", "CRITICAL") for n in range(20)]
    news = [item(200 + n, 2 + n, f"site{n}.example", "MEDIUM") for n in range(40)]
    out = M.select([], nvd + news, REPO, NOW)
    ids = {i["id"] for i in out}
    assert len(out) == 20 and "intel--0" in ids and not any(i["severity"] == "CRITICAL" for i in out)
    assert {i["id"] for i in M.select(out, [i for i in nvd + news if i["id"] not in ids], REPO, NOW)} == ids       # repeating it changes nothing


def test_official_critical_rows_stay_for_a_week_but_never_fill_the_feed(monkeypatch):
    monkeypatch.setattr(M, "CAP", 20)

    def item(n, hours, severity="MEDIUM", basis="cvss_v3_base", site=None):
        at = (NOW - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"id": f"intel--{n}", "source_url": f"https://{site or f'site{n}.example'}/{n}", "published_at": at, "severity": severity, "severity_basis": basis}

    def ids(rows, feed=()):
        out = M.select(list(feed), [i for i in rows if i["id"] not in {f["id"] for f in feed}], REPO, NOW)
        assert len(out) == 20
        assert feed or ids(rows, out) == {i["id"] for i in out}                                 # repeating it changes nothing
        return {i["id"] for i in out}
    newest = [item(n, 1 + n) for n in range(30)]
    week, old, guess = item(100, 150, "CRITICAL"), item(101, 24 * 8, "CRITICAL"), item(102, 150, "CRITICAL", "source")
    assert ids(newest + [week, old, guess]) == {f"intel--{n}" for n in range(19)} | {"intel--100"}
    many = [item(200 + n, 40 + n, "CRITICAL") for n in range(40)]
    assert ids(newest + many) == {f"intel--{n}" for n in range(10)} | {f"intel--{200 + n}" for n in range(10)}      # at most half
    flood = [item(300 + n, 40 + n, "CRITICAL", site="nvd.nist.gov") for n in range(40)]
    assert 0 < sum(int(i[7:]) >= 300 for i in ids(newest + flood)) <= 9  # and its source's share
