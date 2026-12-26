"""An ATT&CK technique may be published only when the advisory's words or its verified CVSS vector support it."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO), str(REPO / "scripts")]
import attack_evidence as A  # noqa: E402
import merge_ingest_generation as M  # noqa: E402

OPEN = {"cvss_score": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
CRASH = {"cvss_score": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}
WRITE = {"cvss_score": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"}


def ids(text, **extra):
    return [t["id"] for t in A.techniques({"title": "CVE-2026-1 - Example", "description": text, **extra})]


@pytest.mark.parametrize("text, extra, want", [
    ("Contains an OS command injection vulnerability.", OPEN, ["T1190", "T1059"]),
    ("A stored cross-site scripting (XSS) flaw.", {}, ["T1059.007"]),
    ("Sending a long header causes a denial of service.", CRASH, ["T1499.004"]),          # an outage alone is not a way in
    ("A path traversal lets attackers read any file.", OPEN, ["T1190", "T1083"]),
    ("A path traversal lets attackers write files.", WRITE, ["T1190"]),                    # nothing is disclosed
    ("A local user could escalate privileges.", {}, ["T1068"]),
    ("The firmware uses hard-coded credentials.", {}, ["T1552.001"]),
    # Words that the platform's older mappers take for a technique
    ("Allocation of resources without limits in the server-side WordPress plugin.", {}, []),
    ("The email client logs a credential in the browser.", {}, []),
    ("The flaw does not allow privilege escalation.", {}, []),
    ("The bond is flagged as authenticated (MITM protected).", {}, []),
    ("A Bluetooth pairing flaw.", OPEN, []),                                               # not reachable from the internet
    ("An unauthenticated attacker can sign in.", {**OPEN, "cvss_score": 5.0}, []),          # the vector does not match its score
])
def test_a_technique_needs_a_clear_basis(text, extra, want):
    assert ids(text, **extra) == want


def test_an_entry_says_what_it_is_and_quotes_its_basis():
    entry, = A.techniques({"title": "CVE-2026-1", "description": "Version 2 contains an OS command injection\nin the ping page."})
    assert (entry["id"], entry["name"], entry["tactic"]) == ("T1059", "Command and Scripting Interpreter", "Execution")
    assert (entry["evidence_state"], entry["behavior_status"]) == ("ANALYST_INFERENCE", "HYPOTHESIS_NOT_OBSERVED")
    assert entry["evidence"] == "Version 2 contains an OS command injection" and entry["attack_release"]


def test_every_rule_names_a_current_technique_and_nothing_is_mapped_without_the_pinned_release(monkeypatch):
    assert all(A.authority().validate_technique(r[0])["status"] == "VALID" for r in A.RULES)
    monkeypatch.setattr(A.authority(), "_attack_state", lambda: None)
    assert ids("OS command injection", **OPEN) == []


def test_the_release_comes_from_the_folder_of_the_mapping_not_from_the_publisher(tmp_path, monkeypatch):
    import dossier_integrity
    monkeypatch.setattr(dossier_integrity, "ATTACK_DATASET_PATH", tmp_path / "missing.json")
    A.authority.cache_clear()
    assert ids("OS command injection") == ["T1059"]
    assert dossier_integrity.ATTACK_DATASET_PATH == tmp_path / "missing.json"


def test_mapping_is_stable_follows_the_scores_and_leaves_other_rows_alone():
    new, full, kev = ({"id": i, "title": "CVE-2026-1", "description": "Missing login check.", **OPEN} for i in ("intel--1", "intel--2", "kev--1"))
    full["report_url"] = "/r.html"
    assert (M.add_techniques([new, full, kev]), M.add_techniques([new, full, kev])) == (1, 0)
    assert new["attck_technique_ids"] == ["T1190"] and "attck_techniques" not in full and "attck_techniques" not in kev
    assert not M.is_detailed(new)                      # a technique alone must not protect a row from newer ones
    new.update(CRASH)
    assert A.map_item(new) and "attck_techniques" not in new and "attck_technique_ids" not in new
    other = {"id": "intel--3", "title": "XSS", "attck_techniques": [{"id": "T1486"}]}
    assert not A.map_item(other) and other["attck_techniques"] == [{"id": "T1486"}]
