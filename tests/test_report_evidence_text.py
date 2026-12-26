"""Published reports state only what the record holds. Text chosen by severity or weakness class must not come back."""
import copy
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]

import dossier_integrity as di  # noqa: E402
import generate_intel_reports as gen  # noqa: E402
import report_evidence_text as ev  # noqa: E402

UNSUPPORTED = re.compile(
    r"highly likely|weaponi[sz]|imminent|within (?:4|72) hours|within 7 days|14-30 days|leads directly to|frequently used|web shell|"
    r"already (?:be )?compromised|detection pack \(|hunt\.hql|proof-of-concept code may|active exploitation expected", re.I)
CVE = {
    "id": "intel--0123456789abcdef", "title": "CVE-2026-11111: Example Tool before 1.0.6 OS command injection",
    "description": "Example Tool before 1.0.6 contains an OS command injection vulnerability that allows attackers to run commands.",
    "cve_id": "CVE-2026-11111", "cve_ids": ["CVE-2026-11111"], "severity": "CRITICAL", "cvss_score": 9.8,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "epss_score": 0.87, "risk_score": 8.5, "tlp": "TLP:CLEAR",
    "source": "nvd.nist.gov", "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2026-11111", "threat_type": "CVE", "iocs": [], "tags": ["nvd"],
}


def text(item):
    page = gen.render_report(copy.deepcopy(item), "https://intel.cyberdudebivash.com")
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", re.sub(r"<(script|style)\b.*?</\1>", " ", page, flags=re.S)))


def test_no_template_claims_for_any_severity():
    for severity, score in (("CRITICAL", 9.8), ("HIGH", 8.1), ("MEDIUM", 5.4), ("LOW", 3.1)):
        page = text({**CVE, "severity": severity, "cvss_score": score, "cvss_vector": None})
        assert not UNSUPPORTED.search(page), UNSUPPORTED.search(page)
        assert "Example Tool before 1.0.6 contains an OS command injection vulnerability" in page


def test_techniques_need_a_basis_in_the_record():
    ids = [t["id"] for t in ev.techniques(CVE, [])]
    assert ids == ["T1190", "T1059"]                       # and no web shell (T1505.003)
    vague = {**CVE, "title": "CVE-2026-11111: Example Tool", "description": "A flaw was found.", "cvss_vector": None}
    assert ev.techniques(vague, []) == []
    assert "No MITRE ATT&amp;CK technique is mapped" in text(vague)


def test_recorded_techniques_stay_and_are_not_called_observed():
    found = ev.techniques({**CVE, "cvss_vector": None}, ["T1486", "Active Scanning", "T9999"])
    assert [t["name"] for t in found] == ["Command and Scripting Interpreter", "Data Encrypted for Impact", "Active Scanning"]
    assert [t["id"] for t in found] == ["T1059", "T1486", ""]
    assert "not observed attacker activity" in ev.techniques_html(found)


def test_epss_is_a_percentage_and_not_called_a_prediction():
    said = ev.exploitation(False, 0.87)
    assert "0.87% probability" in said and "not a prediction for your systems" in said
    assert ev.exploitation(True, None).startswith("CISA lists this vulnerability")


def test_source_text_is_escaped():
    page = gen.render_report({**CVE, "description": "Bad <img src=x onerror=alert(1)> & <b>text"}, "https://intel.cyberdudebivash.com")
    assert "<img src=x" not in page


def test_a_version_number_does_not_cut_a_quoted_condition():
    assert di.source_stated_conditions(CVE)[0].startswith("Example Tool before 1.0.6 contains")
