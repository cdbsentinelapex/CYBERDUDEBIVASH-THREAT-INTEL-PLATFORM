"""An advisory may only repeat what the NVD record of its own CVE says, and a link may only be called what it verifiably is."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO), str(REPO / "scripts")]
import merge_ingest_generation as M  # noqa: E402
import nvd_content as N  # noqa: E402
import official_scores as Q  # noqa: E402

CVE = "CVE-2026-10001"


def link(url, source="cna@example.org", tags=None):
    return {"url": url, "source": source, **({"tags": tags} if tags else {})}


def record(**extra):
    return {"id": CVE, "vulnStatus": "Received", "lastModified": "2026-12-25T01:02:03.000", "metrics": {},
            "descriptions": [{"lang": "es", "value": "Hola"}, {"lang": "en", "value": "Acme Box before 1.2 allows\n\n\n cross-site  scripting."}],
            "weaknesses": [{"source": "cna@example.org", "description": [{"lang": "en", "value": "CWE-79"}, {"lang": "en", "value": "NVD-CWE-noinfo"}]}],
            "affected": [{"affectedData": [{"vendor": "Acme", "product": "Box", "versions": [{"version": "0", "lessThan": "1.2", "status": "affected"}]}]}],
            "references": [link("https://blog.example.com/post"), link("https://github.com/acme/box/commit/0a1b2c3d")], **extra}


def row(**extra):
    return {"id": "intel--1", "title": f"{CVE} - Example flaw", "description": "RSS text", "source_name": "cvefeed.io", "source_url": f"https://cvefeed.io/vuln/detail/{CVE}", **extra}


def book(info):
    return {"cvss": {CVE: {"at": "2026-12-26T08:00:00+00:00", "row": None, "info": info}}, "epss": {}}


def test_an_advisory_gets_the_record_of_its_one_cve():
    item = row()
    assert N.describe(item, book(N.read(record()))) and not N.describe(item, book(N.read(record())))
    got = item["nvd_record"]
    assert got["description"] == "Acme Box before 1.2 allows\ncross-site scripting."
    assert got["weaknesses"] == [{"id": "CWE-79", "name": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"}]
    assert got["affected"] == [{"vendor": "Acme", "product": "Box", "versions": ["before 1.2"]}] and item["affected_products"] == ["Acme Box"]
    assert [r["kind"] for r in got["references"]] == ["code_change", "other"] and "not endorsed" in got["notice"]
    assert item["description"] == "RSS text" and not M.is_detailed(item)
    same = row(description=f"{CVE}: Acme Box before 1.2 allows cross-site scripting.")
    N.describe(same, book(N.read(record())))
    assert "description" not in same["nvd_record"]                                           # not repeated when the advisory has it
    for other in (row(title="Five flaws", source_url="https://news.example/a"), row(cve_ids=[CVE, "CVE-2026-10002"]), row(id="kev--cve-2026-10001")):
        assert M.add_nvd_content([other], book(N.read(record()))) == 0 and "nvd_record" not in other


def test_missing_answers_keep_the_content_and_a_rejected_cve_loses_it():
    item, theirs = row(), row(affected_products=["Listed elsewhere"])
    N.describe(item, book(N.read(record())))
    N.describe(theirs, book(N.read(record())))
    assert theirs["affected_products"] == ["Listed elsewhere"] and "nvd_record" in theirs
    before = json.dumps(item)
    assert not N.describe(item, {}) and not N.describe(item, book(None)) and json.dumps(item) == before
    assert N.describe(item, book(N.read(record(vulnStatus="Rejected")))) and "nvd_record" not in item and "affected_products" not in item


@pytest.mark.parametrize("url, source, tags, kind", [
    ("https://acme.example/fix", "cna@other.org", ["Patch"], "patch"),
    ("https://github.com/acme/box/security/advisories/GHSA-aaaa-bbbb-cccc", "cna@other.org", None, "vendor_advisory"),
    ("https://www.acme.co.jp/security/1", "psirt@jp.acme.co.jp", None, "vendor_advisory"),
    ("https://bugzilla.acme.com/1", "psirt@acme.com", None, "issuer_page"),
    ("https://cnasite.com/vuln/1", "cna@cnasite.com", None, "issuer_page"),
    ("https://github.com/acme/box/pull/12", "x", None, "code_change"),
    ("https://git.kernel.org/stable/c/0f985755f5e374ed7a5d0db96012ed6c8e4b4974", "x", None, "code_change"),
    ("https://github.com/acme/box/releases/tag/v1.2", "x", None, "release"),
    ("https://github.com/acme/box/issues/12", "x", None, "other"),
    ("https://acme.example/fix", "psirt@acme.com", None, "other"),
    ("https://acme.com.evil.example/fix", "psirt@acme.com", None, "other")])
def test_kinds_of_links(url, source, tags, kind):
    assert N.links({"references": [link(url, source, tags)]}, {"acme"}) == [{"url": url, "kind": kind}]


@pytest.mark.parametrize("url, tags", [("javascript:alert(1)", None), ("ftp://a.example/x", None), ("https://user:pw@a.example/", None), ("https://a.example/\"><script>", None),
                                       ("https://a.example/" + "x" * 500, None), ("https://a.example/poc", ["Exploit"]), ("https://a.example/gone", ["Broken Link"]), ("https://[bad", None)])
def test_unsafe_dead_and_exploit_links_are_left_out(url, tags):
    assert N.links({"references": [link(url, tags=tags)]}, set()) == []


@pytest.mark.parametrize("version, text", [
    ({"version": "1.0", "lessThan": "1.2"}, "from 1.0 before 1.2"), ({"version": "n/a", "lessThanOrEqual": "3"}, "up to and including 3"), ({"version": "2.1"}, "2.1"),
    ({"version": "2.1", "lessThan": "*"}, "2.1 and later"), ({"version": "0", "lessThan": "*"}, "all versions"), ({"version": "0", "lessThan": "4", "changes": [{"at": "4", "status": "unaffected"}]}, "before 4"),
    ({"version": "0", "lessThan": "4.2", "changes": [{"at": "3.2.6", "status": "unaffected"}]}, None), ({"version": "1da177e4c3f4", "lessThan": "0f98", "versionType": "git"}, None)])
def test_versions_in_words_or_not_at_all(version, text):
    def product(*versions, **extra):
        return N.products({"affected": [{"affectedData": [{"vendor": "Acme", "product": "Box", "versions": list(versions), **extra}]}]})[0]
    full = {**version, "status": "affected"}
    assert product(full).get("versions") == ([text] if text else None)
    if text is None:                                     # a list with a gap could read as "mine is not affected"
        assert "versions" not in product(full, {"version": "9", "status": "affected"})
    assert "versions" not in product(full, defaultStatus="affected")
    assert "versions" not in product(full, {"version": "9", "status": "unknown"}) or text is not None


def test_product_names_are_not_doubled():
    assert [N.label({"vendor": v, "product": p}) for v, p in (("Apache Software Foundation", "Apache Syncope"), ("Linux", "Linux"), ("", "x"), ("IBM", "Verify"))] == ["Apache Syncope", "Linux", "x", "IBM Verify"]


def test_a_known_score_without_the_record_is_asked_again_at_once():
    now = datetime(2026, 12, 26, 9, tzinfo=timezone.utc)
    b = {"cvss": {CVE: {"at": now.isoformat(), "row": [9.8, "v", "NVD"]}}, "epss": {}}
    answers = [{CVE: {"row": None, "info": N.read(record())}}, None]
    ask = lambda c: answers.pop(0)  # noqa: E731
    assert Q.refresh(b, [CVE], now, nvd=ask, epss=lambda c: {}, pause=0)["cvss"] == 1
    assert b["cvss"][CVE]["row"][0] == 9.8 and b["cvss"][CVE]["info"]["cwe"] == ["CWE-79"]
    assert Q.refresh(b, [CVE], now, nvd=ask, epss=lambda c: {}, pause=0)["cvss"] == 0


def test_damaged_records_do_not_stop_the_step(monkeypatch):
    import io
    body = json.dumps({"vulnerabilities": [{"cve": record(references=[None])}]}).encode()
    monkeypatch.setattr("official_scores.safe_urlopen", lambda *a, **k: io.BytesIO(body))
    assert Q.ask_nvd([CVE]) == {CVE: {"row": None, "info": None}}
    assert N.read({"id": CVE})["links"] == []


def test_report_evidence_only_with_a_real_link_and_gone_again_with_it():
    fix, plain = N.read(record()), N.read(record(references=[link("https://blog.example.com/post")]))
    item, unlinked, plainrow = row(published_at="2026-12-25T00:00:00Z", attck_techniques=[{"id": "T1059"}]), row(id="intel--2"), row(id="intel--3")
    M.add_nvd_content([item], book(fix))
    M.add_nvd_content([unlinked], book(plain))
    kev, detailed = row(id="kev--cve-2026-10001"), row(id="intel--4", report_url="https://intel.example/r", nvd_record=item["nvd_record"], evidence_chain={"theirs": 1})
    rows = [item, unlinked, plainrow, kev, detailed]
    assert M.is_detailed(detailed) and M.add_report_evidence(rows) == 1 and M.add_report_evidence(rows) == 0
    chain = item["evidence_chain"]
    assert item["cve"] == [CVE] and item["ttp_count"] == 1 and chain["source_url"] == item["source_url"] and chain["corroboration_count"] == 0
    assert not M.is_detailed(item) and "report_url" not in item                              # still a collected row for the next run
    assert detailed["evidence_chain"] == {"theirs": 1} and not any("evidence_chain" in i for i in (unlinked, plainrow, kev))
    del item["attck_techniques"]
    assert M.add_report_evidence(rows) == 1 and "ttp_count" not in item
    item["nvd_record"]["references"] = []
    assert M.add_report_evidence(rows) == 1 and not {"evidence_chain", "cve", "ttp_count"} & set(item)
