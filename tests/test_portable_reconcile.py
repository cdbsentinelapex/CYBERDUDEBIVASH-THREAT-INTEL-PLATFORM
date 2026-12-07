"""Archive / persistence reconciliation contract (offline, deterministic, synthetic fixtures only).

Fixtures are built with the persistence engine's OWN fingerprint functions (loaded by AST, as the contract does), so these tests track the real
implementation. Nothing here derives a result for any real production record.
"""
from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.pp_support import REPO  # noqa: F401  (puts ops/ on sys.path)

from portable_pipeline import exitcodes as X
from portable_pipeline import reconcile as R

CT = R.load_contract(REPO)
NOW = datetime(2026, 12, 7, 6, 0, 0, tzinfo=timezone.utc)
CREATED = datetime(2026, 11, 20, 0, 0, 0, tzinfo=timezone.utc)


def rec(n: int, **over):
    r = {"id": f"intel--{n:04d}", "stix_id": f"intel--{n:04d}", "title": f"Advisory {n}", "source_url": f"https://example.invalid/a/{n}",
         "timestamp": "2026-11-20T00:00:00Z", "severity": "HIGH", "tlp": "TLP:GREEN", "cves": [f"CVE-2026-{1000 + n}"], "iq_score": 50}
    r.update(over)
    return r


def entry_for(r, *, created=CREATED, **over):
    perm = CT.is_permanent(r)
    days = None if perm else CT.retention_table[r["severity"]]
    e = {"intel_id": R.engine_intel_id(r), "dedupe_hash": CT.dedupe_hash(r), "content_hash": CT.content_hash(r), "severity": r["severity"],
         "is_permanent": perm, "is_kev": False, "retention_days": days,
         "retention_until": None if perm else (created + timedelta(days=days)).isoformat(), "created_at": created.isoformat(), "last_seen": "x"}
    e.update(over)
    return e


def registry(*recs, extra=0):
    reg = {}
    for r in recs:
        e = entry_for(r)
        reg[e["dedupe_hash"]] = e
    for i in range(extra):                                     # unrelated entries: the registry is far larger than any feed
        o = rec(9000 + i)
        e = entry_for(o)
        reg[e["dedupe_hash"]] = e
    return {"registry": reg, "stats": {}}


def enrich(r):
    """What enrichment legitimately rewrites (scores, confidence, attribution, corroboration, report URL, SLA, timestamps) - identity untouched."""
    e = copy.deepcopy(r)
    e.update({"iq_score": 91, "apex_score": 7.5, "confidence_score": 88, "actor_tag": "UNC-X", "corroborating_sources": ["a", "b"],
              "report_url": "https://example.invalid/r", "recommended_sla_action": "PATCH_24H", "processed_at": "2026-12-01T00:00:00Z"})
    return e


def digest(doc):
    return hashlib.sha256(json.dumps(doc, sort_keys=True).encode("utf-8")).hexdigest()


def run(canon, raw=(), reg=None, *, bind=True, ct=None, **kw):
    """Reconcile with every input bound to its SHA-256 (complete evidence) unless ``bind=False``."""
    reg = reg if reg is not None else {"registry": {}}
    arch = kw.get("archive_docs", ())
    obs = {"canonical": digest(list(canon)), "raw-manifest": digest(list(raw)), "retention-registry": digest(reg),
           **{f"archive:{n}": digest(d) for n, d in arch}}
    return R.reconcile(list(canon), list(raw), reg, contract=ct or CT, now=kw.pop("now", NOW), expected_sha256=dict(obs) if bind else {},
                       observed_sha256=obs, **kw)


def reasons(rep):
    return {r["id"]: r["reasons"] for r in rep["rejected"]}


# ------------------------------------------------------------------------------------------------------------------------- contract
def test_contract_is_loaded_from_the_engine_source_without_side_effects(tmp_path):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "config").mkdir()
    for f in ("intel_persistence_engine.py", "tlp_policy.py"):
        shutil.copy(REPO / "scripts" / f, tmp_path / "scripts" / f)
    shutil.copy(REPO / "config" / "tlp_publication_policy.json", tmp_path / "config" / "tlp_publication_policy.json")
    before = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))
    ct = R.load_contract(tmp_path)
    assert sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*")) == before   # no data/intelligence_repository, no __pycache__
    assert ct.source_sha256 == CT.source_sha256 and ct.dedupe_hash(rec(1)) == CT.dedupe_hash(rec(1)) and ct.tlp_policy == CT.tlp_policy


@pytest.mark.parametrize("victim,needle", [("intel_persistence_engine.py", "def _dedupe_hash("), ("tlp_policy.py", "def publication_decision(")])
def test_contract_fails_closed_when_an_authoritative_function_is_missing(tmp_path, victim, needle):
    (tmp_path / "scripts").mkdir()
    for f in ("intel_persistence_engine.py", "tlp_policy.py"):
        src = (REPO / "scripts" / f).read_text(encoding="utf-8")
        if f == victim:
            src = src.replace(needle, needle.replace("def ", "def _renamed_"))
        (tmp_path / "scripts" / f).write_text(src, encoding="utf-8")
    with pytest.raises(R.ReconcileError, match="CONTRACT_UNAVAILABLE"):
        R.load_contract(tmp_path)


# ------------------------------------------------------------------------------------------------------- raw / archive payload binding
def test_enriched_record_binds_to_raw_payload_and_enrichment_differences_are_classified_not_rejected():
    rep = run([enrich(rec(1))], [rec(1)])
    assert rep["verdict"] == R.CERTIFIED and rep["certified"] and rep["payload_fully_proven"] and rep["provenance_counts"][R.RAW_BOUND] == 1
    assert {"quality_score", "apex_score", "confidence", "attribution", "corroboration", "report_url", "sla", "enrichment_timestamp"} <= set(rep["enrichment_differences"])
    assert rep["unclassified_differences"] == {} and rep["certification_blockers"] == [] and rep["exit_hint"] == "OK"


@pytest.mark.parametrize("field,value", [("title", "A different headline"), ("source_url", "https://example.invalid/other"), ("timestamp", "2025-01-01T00:00:00Z")])
def test_identity_field_change_is_an_unsafe_transformation(field, value):
    rep = run([rec(1, **{field: value})], [rec(1)])
    assert rep["verdict"] == R.REJECTED and reasons(rep)["intel--0001"] == ["IDENTITY_FIELDS_CHANGED"] and rep["exit_hint"] == "INTEGRITY_FAILURE"


def test_changed_identity_is_not_laundered_through_the_retention_registry():
    c = rec(1, title="Changed headline")
    assert reasons(run([c], [rec(1)], registry(c)))["intel--0001"] == ["IDENTITY_FIELDS_CHANGED"]      # a registry entry matching the CHANGED record must not rescue it


def test_stix_alias_drift_with_equal_internal_id_is_not_identity_change():
    assert run([rec(1)], [rec(1, stix_id="indicator--00000000000000000000000000000001")])["verdict"] == R.CERTIFIED


def test_distinct_internal_ids_never_collapse_on_a_shared_stix_alias():
    a, b = rec(1, stix_id="intel--shared"), rec(2, stix_id="intel--shared")
    rep = run([a, b], [a])
    assert rep["provenance_counts"][R.RAW_BOUND] == 1 and reasons(rep) == {"intel--0002": ["MISSING"]}


def test_conflicting_duplicate_raw_rows_are_ambiguous_but_identical_duplicates_are_one_entry():
    assert reasons(run([rec(1)], [rec(1), rec(1, title="Other")]))["intel--0001"] == ["AMBIGUOUS_PAYLOAD_IDENTITY"]
    assert run([rec(1)], [rec(1), enrich(rec(1))])["verdict"] == R.CERTIFIED


def test_archive_payload_upgrades_a_retention_only_record_to_proven():
    c = rec(1)
    only_retention = run([c], [], registry(c))
    assert only_retention["verdict"] == R.DIAGNOSTIC and only_retention["certification_blockers"] == ["PAYLOAD_UNPROVEN"]
    with_archive = run([c], [], registry(c), archive_docs=[("2026-11-20.json", {"items": [rec(1)]})])
    assert with_archive["verdict"] == R.CERTIFIED and with_archive["provenance_counts"][R.ARCHIVE_BOUND] == 1


# ---------------------------------------------------------------------------------------------- reviewer finding 1: CVE identity
@pytest.mark.parametrize("canon_cves,raw_cves", [(["CVE-2026-9999"], ["CVE-2026-1001"]), (["CVE-2026-1001", "CVE-2026-2222"], ["CVE-2026-1001"]), ([], ["CVE-2026-1001"]), (["CVE-2026-1001"], [])])
def test_changed_cve_identity_is_rejected_in_both_directions(canon_cves, raw_cves):
    rep = run([rec(1, cves=canon_cves)], [rec(1, cves=raw_cves)])
    assert rep["verdict"] == R.REJECTED and reasons(rep)["intel--0001"] == ["CVE_IDENTITY_CHANGED"] and rep["certified"] is False


def test_cve_identity_is_read_from_every_field_the_platform_uses():
    for field, bad in (("cve_ids", ["CVE-2026-4242"]), ("cve_id", "CVE-2026-4242"), ("iocs_by_type", {"cve": ["CVE-2026-4242"]})):
        assert reasons(run([rec(1, **{field: bad})], [rec(1)]))["intel--0001"] == ["CVE_IDENTITY_CHANGED"], field
    assert run([rec(1, cves=["cve-2026-1001"])], [rec(1)])["verdict"] == R.CERTIFIED               # case-insensitive, same CVE


def test_changed_cve_set_also_breaks_the_retention_dedupe_binding():
    c = rec(1, cves=["CVE-2026-7777"])
    assert reasons(run([c], [], registry(rec(1))))["intel--0001"] == ["IDENTITY_DEDUPE_MISMATCH"]


# --------------------------------------------------------------------------------------------- reviewer finding 2: missing identity
@pytest.mark.parametrize("field", ["title", "source_url", "timestamp"])
def test_canonical_record_without_complete_source_identity_is_rejected(field):
    c = rec(1)
    del c[field]
    assert reasons(run([c], [rec(1)]))["intel--0001"] == ["MISSING_SOURCE_IDENTITY"]
    assert reasons(run([c], [], registry(rec(1))))["intel--0001"] == ["MISSING_SOURCE_IDENTITY"]      # never laundered through retention either


@pytest.mark.parametrize("field", ["title", "source_url", "timestamp"])
def test_upstream_row_without_complete_source_identity_is_rejected(field):
    u = rec(1)
    del u[field]
    assert reasons(run([rec(1)], [u]))["intel--0001"] == ["UPSTREAM_MISSING_SOURCE_IDENTITY"]


def test_documented_alternate_field_names_count_as_complete_identity():
    c = rec(1)
    u = {k: v for k, v in rec(1).items() if k not in ("source_url", "timestamp")}
    u.update(link=c["source_url"], published_at=c["timestamp"])
    assert run([c], [u])["verdict"] == R.CERTIFIED


# ----------------------------------------------------------------------- reviewer findings 3 and 4: effective TLP (authoritative module)
def test_duplicate_upstream_rows_with_conflicting_tlp_are_rejected():
    assert reasons(run([rec(1)], [rec(1, tlp="TLP:GREEN"), rec(1, tlp="TLP:AMBER")]))["intel--0001"] == ["CONFLICTING_UPSTREAM_TLP"]
    assert reasons(run([rec(1)], [rec(1, tlp="TLP:GREEN"), rec(1, tlp="TLP:GREEN", tlp_label="TLP:RED")]))["intel--0001"] == ["CONFLICTING_UPSTREAM_TLP"]
    assert run([rec(1)], [rec(1), rec(1)])["verdict"] == R.CERTIFIED
    arch = [("a.json", {"items": [rec(1, tlp="TLP:AMBER")]})]
    assert reasons(run([rec(1)], [rec(1)], archive_docs=arch))["intel--0001"] == ["CONFLICTING_UPSTREAM_TLP"]      # raw vs archive disagree


@pytest.mark.parametrize("bad", [None, "", "TLP:PURPLE", 7])
def test_missing_or_invalid_upstream_tlp_cannot_be_compared_and_is_rejected(bad):
    u = rec(1, tlp=bad)
    assert reasons(run([rec(1)], [u]))["intel--0001"] == ["UPSTREAM_TLP_MISSING_OR_INVALID"]
    del u["tlp"]
    assert reasons(run([rec(1)], [u]))["intel--0001"] == ["UPSTREAM_TLP_MISSING_OR_INVALID"]


def test_tlp_may_not_be_weakened_and_canonical_label_must_be_valid():
    rep = run([rec(1, tlp="TLP:CLEAR")], [rec(1, tlp="TLP:AMBER")])
    assert reasons(rep)["intel--0001"] == ["TLP_WEAKENED"] and rep["exit_hint"] == "POLICY_VIOLATION"
    assert run([rec(1, tlp="TLP:RED")], [rec(1, tlp="TLP:AMBER")])["verdict"] == R.CERTIFIED          # tightening is allowed
    for bad in ("TLP:PURPLE", "", None):
        assert reasons(run([rec(1, tlp=bad)], [rec(1)]))["intel--0001"] == ["TLP_LABEL_MISSING_OR_INVALID"]
    c = rec(2, tlp="nonsense")
    assert reasons(run([c], [], registry(c)))["intel--0002"] == ["TLP_LABEL_MISSING_OR_INVALID"]


def test_secondary_labels_and_evidence_components_count_toward_the_effective_tlp():
    upstream = rec(1, tlp="TLP:CLEAR", tlp_label="TLP:AMBER")
    assert reasons(run([rec(1, tlp="TLP:CLEAR")], [upstream]))["intel--0001"] == ["TLP_WEAKENED"]      # dropping the secondary label is a weakening
    upstream = rec(1, tlp="TLP:CLEAR", evidence_chain=[{"tlp": "TLP:RED"}])
    assert reasons(run([rec(1, tlp="TLP:CLEAR")], [upstream]))["intel--0001"] == ["TLP_WEAKENED"]
    assert run([rec(1, tlp="TLP:CLEAR", evidence_chain=[{"tlp": "TLP:RED"}])], [upstream])["verdict"] == R.CERTIFIED      # keeping it is fine
    assert run([rec(1, tlp="TLP:CLEAR", corroborating_sources=[{"tlp_label": "TLP:AMBER"}])], [rec(1, tlp="TLP:CLEAR")])["verdict"] == R.CERTIFIED   # adding restriction is fine
    bad = rec(1, tlp="TLP:CLEAR", corroborating_sources=[{"tlp": "TLP:PURPLE"}])                       # an invalid component label is never assignable
    assert reasons(run([bad], [rec(1)]))["intel--0001"] == ["TLP_LABEL_MISSING_OR_INVALID"]


def test_legacy_white_follows_the_operators_migration_policy():
    white = rec(1, tlp="TLP:WHITE")
    assert reasons(run([rec(1, tlp="TLP:CLEAR")], [white]))["intel--0001"] == ["UPSTREAM_TLP_MISSING_OR_INVALID"]     # unmigrated v1 label: quarantined by policy
    migrated = dataclasses.replace(CT, tlp_policy={**CT.tlp_policy, "legacy_white_treated_as_clear": True})
    assert run([rec(1, tlp="TLP:CLEAR")], [white], ct=migrated)["verdict"] == R.CERTIFIED
    assert reasons(run([rec(1, tlp="TLP:WHITE")], [rec(1, tlp="TLP:AMBER")], ct=migrated))["intel--0001"] == ["TLP_WEAKENED"]


# ---------------------------------------------------------------------------------------- reviewer finding 5: unclassified modifications
def test_unclassified_content_modification_blocks_certification_until_a_field_is_explicitly_allowed():
    c = enrich(rec(1))
    c["mystery_field"] = "x"
    rep = run([c], [rec(1)])
    assert rep["verdict"] == R.DIAGNOSTIC and rep["certified"] is False and rep["certification_blockers"] == ["UNCLASSIFIED_CONTENT_MODIFICATION"]
    assert rep["unclassified_differences"] == {"mystery_field": 1} and rep["exit_hint"] == "NOT_CERTIFIED"
    allowed = run([c], [rec(1)], allow_fields=["mystery_field"])
    assert allowed["verdict"] == R.CERTIFIED and allowed["operator_allowed_fields"] == ["mystery_field"]
    c2 = rec(1, description="rewritten body")                                   # content rewrites are not enrichment either
    assert run([c2], [rec(1, description="original")])["certification_blockers"] == ["UNCLASSIFIED_CONTENT_MODIFICATION"]


# --------------------------------------------------------------------------------------------------- reviewer finding 7: digests
@pytest.mark.parametrize("bad", ["abc", "g" * 64, "a" * 63, "a" * 65, " " + "a" * 63, "", None, 12, ["a" * 64]])
def test_malformed_sha256_expectations_are_input_errors_never_comparisons(bad):
    with pytest.raises(R.ReconcileError, match="MALFORMED_SHA256"):
        R.reconcile([rec(1)], [rec(1)], {"registry": {}}, contract=CT, now=NOW, expected_sha256={"canonical": bad}, observed_sha256={"canonical": "a" * 64})
    with pytest.raises(R.ReconcileError, match="MALFORMED_SHA256"):
        R.reconcile([rec(1)], [rec(1)], {"registry": {}}, contract=CT, now=NOW, expected_sha256={"canonical": "a" * 64}, observed_sha256={"canonical": bad})


def test_unbound_inputs_are_diagnostic_and_a_mismatch_is_a_rejection():
    unbound = run([rec(1)], [rec(1)], bind=False)
    assert unbound["verdict"] == R.DIAGNOSTIC and unbound["certification_blockers"] == ["INPUT_HASHES_UNBOUND"] and unbound["certified"] is False
    obs = {"canonical": "a" * 64, "raw-manifest": "b" * 64, "retention-registry": "c" * 64}
    rep = R.reconcile([rec(1)], [rec(1)], {"registry": {}}, contract=CT, now=NOW, expected_sha256={**obs, "canonical": "d" * 64}, observed_sha256=obs)
    assert rep["verdict"] == R.REJECTED and rep["input_rejects"] == ["INPUT_HASH_MISMATCH"] and rep["exit_hint"] == "INTEGRITY_FAILURE"
    upper = {k: v.upper() for k, v in obs.items()}
    assert R.reconcile([rec(1)], [rec(1)], {"registry": {}}, contract=CT, now=NOW, expected_sha256=upper, observed_sha256=obs)["certified"] is True    # case-insensitive


# ------------------------------------------------------------------------------------------------------------- retention-only binding
def test_retention_same_entry_binding_is_accepted_but_payload_is_never_claimed_proven_or_certified():
    c = enrich(rec(1))                                          # enrichment does not change the fingerprint inputs
    rep = run([c], [], registry(c, extra=50))
    assert rep["verdict"] == R.DIAGNOSTIC and rep["certified"] is False and rep["payload_fully_proven"] is False
    assert rep["certification_blockers"] == ["PAYLOAD_UNPROVEN"] and rep["exit_hint"] == "NOT_CERTIFIED"
    assert rep["retention_bound_only"]["payload_integrity"] == "UNPROVEN" and rep["retention_bound_only"]["count"] == 1
    assert rep["provenance_counts"][R.RETENTION_BOUND] == 1


def test_missing_record_is_rejected_and_nothing_is_invented_for_it():
    rep = run([rec(1), rec(2)], [rec(1)], registry(rec(1)))
    assert rep["verdict"] == R.REJECTED and reasons(rep) == {"intel--0002": ["MISSING"]} and rep["reject_reason_counts"] == {"MISSING": 1}


def test_retention_id_under_a_different_fingerprint_is_a_mismatch_not_a_match():
    c = rec(1)
    reg = registry(c)
    (k, e), = reg["registry"].items()
    reg["registry"] = {"f" * 20: dict(e, dedupe_hash="f" * 20)}                 # same intel_id, different fingerprint
    assert reasons(run([c], [], reg))["intel--0001"] == ["IDENTITY_DEDUPE_MISMATCH"]


def test_retention_fingerprint_under_a_different_id_is_a_mismatch():
    c = rec(1)
    reg = registry(c)
    (k, e), = reg["registry"].items()
    reg["registry"][k] = dict(e, intel_id="intel--other")
    assert reasons(run([c], [], reg))["intel--0001"] == ["IDENTITY_DEDUPE_MISMATCH"]


def test_entry_whose_content_fingerprint_disagrees_is_rejected():
    c = rec(1)
    reg = registry(c)
    (k, e), = reg["registry"].items()
    reg["registry"][k] = dict(e, content_hash="0" * 16)
    assert reasons(run([c], [], reg))["intel--0001"] == ["IDENTITY_DEDUPE_MISMATCH"]


def test_two_registry_entries_for_one_intel_id_are_ambiguous():
    c = rec(1)
    reg = registry(c)
    (k, e), = reg["registry"].items()
    reg["registry"]["a" * 20] = dict(e, dedupe_hash="a" * 20)
    assert reasons(run([c], [], reg))["intel--0001"] == ["AMBIGUOUS_RETENTION_IDENTITY"]


def test_a_self_declared_dedupe_hash_on_the_record_is_never_trusted():
    c = rec(1, _dedupe_hash="f" * 20)
    assert run([c], [], registry(rec(1)))["verdict"] == R.DIAGNOSTIC                  # the fingerprint is recomputed from the record's own fields
    assert reasons(run([c], [], registry(rec(1, title="Other"))))["intel--0001"] == ["IDENTITY_DEDUPE_MISMATCH"]


def test_duplicate_canonical_ids_and_identityless_records_are_rejected():
    rep = run([rec(1), rec(1), {"title": "no id"}], [rec(1)])
    assert sorted(x for r in rep["rejected"] for x in r["reasons"]) == ["DUPLICATE_CANONICAL_ID", "MISSING_SOURCE_IDENTITY"]


# ---------------------------------------------------------------------------------------------------------------- retention policy
@pytest.mark.parametrize("mutate,expected", [
    (lambda e: dict(e, retention_until=(NOW - timedelta(days=1)).isoformat()), "RETENTION_POLICY_INCONSISTENT"),    # until no longer equals created+days
    (lambda e: dict(e, retention_days=1), "RETENTION_POLICY_INCONSISTENT"),
    (lambda e: dict(e, severity="LOW"), "RETENTION_POLICY_INCONSISTENT"),                                          # days no longer match the stated severity
    (lambda e: {k: v for k, v in e.items() if k != "created_at"}, "RETENTION_ENTRY_MALFORMED"),
    (lambda e: dict(e, is_permanent="yes"), "RETENTION_ENTRY_MALFORMED"),
])
def test_retention_entry_must_be_self_consistent_with_the_engines_policy(mutate, expected):
    c = rec(1)
    reg = registry(c)
    (k, e), = reg["registry"].items()
    reg["registry"][k] = mutate(e)
    assert expected in reasons(run([c], [], reg))["intel--0001"]


def test_expired_retention_is_rejected_for_a_record_still_being_served():
    c = rec(1)
    rep = run([c], [], registry(c), now=CREATED + timedelta(days=546))                       # HIGH: 545 days
    assert reasons(rep)["intel--0001"] == ["RETENTION_EXPIRED"] and rep["exit_hint"] == "POLICY_VIOLATION"


def test_permanent_class_record_may_not_carry_an_expiry():
    c = rec(1, title="Ransomware group abuses a zero-day")                                  # the engine's own keyword rule marks it permanent
    assert CT.is_permanent(c)
    reg = registry(c)
    (k, e), = reg["registry"].items()
    reg["registry"][k] = dict(e, is_permanent=False, retention_days=545, retention_until=(CREATED + timedelta(days=545)).isoformat())
    assert reasons(run([c], [], reg))["intel--0001"] == ["RETENTION_PERMANENCE_DOWNGRADE"]
    reg["registry"][k] = dict(e, retention_until=(CREATED + timedelta(days=5)).isoformat())      # permanent entry with an expiry date
    assert reasons(run([c], [], reg))["intel--0001"] == ["RETENTION_POLICY_INCONSISTENT"]
    assert run([c], [], registry(c))["verdict"] == R.DIAGNOSTIC                              # the consistent permanent entry is accepted (still payload-unproven)


# ------------------------------------------------------------------------------------------------- production-shaped synthetic scenario
def scenario(n=118, in_raw=104, drop_registry=0):
    canon = [enrich(rec(i)) for i in range(n)]
    raw = [rec(i) for i in range(in_raw)] + [rec(5000 + i) for i in range(400)]                  # raw is a much larger accumulation
    retained = canon[in_raw:]
    reg = registry(*retained, extra=300)
    for r in retained[:drop_registry]:
        del reg["registry"][CT.dedupe_hash(r)]
    return canon, raw, reg


def test_104_in_raw_14_retention_bound_is_diagnostic_with_unproven_payload_for_exactly_those_14():
    canon, raw, reg = scenario()
    rep = run(canon, raw, reg)
    assert rep["verdict"] == R.DIAGNOSTIC and rep["certified"] is False and rep["rejected_count"] == 0
    assert rep["provenance_counts"] == {R.RAW_BOUND: 104, R.ARCHIVE_BOUND: 0, R.RETENTION_BOUND: 14}
    assert rep["retention_bound_only"]["count"] == 14 and len(rep["retention_bound_only"]["ids"]) == 14 and rep["certification_blockers"] == ["PAYLOAD_UNPROVEN"]


def test_the_same_scenario_without_retention_entries_rejects_the_missing_records_it_does_not_invent_them():
    canon, raw, reg = scenario(drop_registry=14)
    rep = run(canon, raw, reg)
    assert rep["verdict"] == R.REJECTED and rep["reject_reason_counts"] == {"MISSING": 14} and rep["provenance_counts"][R.RAW_BOUND] == 104


def test_report_is_deterministic_and_carries_no_record_content():
    canon, raw, reg = scenario()
    a = json.dumps(run(canon, raw, reg), sort_keys=True)
    assert a == json.dumps(run(copy.deepcopy(canon), copy.deepcopy(raw), copy.deepcopy(reg)), sort_keys=True)
    assert "Advisory 1" not in a and "example.invalid" not in a and "CVE-2026" not in a


@pytest.mark.parametrize("bad", [None, 7, "x", {"nope": []}, [1, 2]])
def test_malformed_inputs_fail_closed(bad):
    with pytest.raises(R.ReconcileError):
        R.reconcile(bad, [], {"registry": {}}, contract=CT, now=NOW)
    with pytest.raises(R.ReconcileError):
        R.reconcile([rec(1)], bad, {"registry": {}}, contract=CT, now=NOW)


def test_empty_canonical_and_bad_registry_fail_closed():
    with pytest.raises(R.ReconcileError, match="EMPTY_CANONICAL"):
        run([], [rec(1)])
    for bad in (None, [], {"registry": []}, {"registry": {"k": 1}}):
        with pytest.raises(R.ReconcileError):
            R.reconcile([rec(1)], [], bad, contract=CT, now=NOW)


# -------------------------------------------------------------------------------------------------------------------------------- CLI
def cli(args, cwd=REPO):
    p = subprocess.run([sys.executable, str(REPO / "ops/portable_pipeline/launch.py"), *args], capture_output=True, text=True, cwd=str(cwd), timeout=120)
    return p.returncode, (json.loads(p.stdout) if p.stdout.strip() else None), p.stderr


def write(tmp, name, doc):
    p = tmp / name
    p.write_text(json.dumps(doc), encoding="utf-8")
    return str(p)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def cli_args(tmp, canon, raw, reg, *, bound=True):
    cp, rp, gp = write(tmp, "canon.json", canon), write(tmp, "raw.json", raw), write(tmp, "reg.json", reg)
    args = ["reconcile-archive", "--repo", str(REPO), "--canonical", cp, "--raw-manifest", rp, "--retention-registry", gp, "--now", "2026-12-07T06:00:00Z"]
    if bound:
        args += ["--expect-sha256", f"canonical={sha(cp)}", "--expect-sha256", f"raw-manifest={sha(rp)}", "--expect-sha256", f"retention-registry={sha(gp)}"]
    return args, (cp, rp, gp)


def test_cli_certifies_only_fully_proven_bound_evidence(tmp_path):
    canon = [enrich(rec(i)) for i in range(5)]
    args, _ = cli_args(tmp_path, canon, [rec(i) for i in range(5)], {"registry": {}})
    code, out, _ = cli(args)
    assert code == X.OK and out["reason"] == R.CERTIFIED and out["status"] == "OK" and out["published"] is False
    code, out, _ = cli(cli_args(tmp_path, canon, [rec(i) for i in range(5)], {"registry": {}}, bound=False)[0])
    assert code == X.PREPARED_NOT_PUBLISHED and out["reason"] == R.DIAGNOSTIC and out["summary"]["certification_blockers"] == ["INPUT_HASHES_UNBOUND"]
    assert cli(cli_args(tmp_path, canon, [rec(i) for i in range(5)], {"registry": {}}, bound=False)[0] + ["--require-certification"])[0] == X.INTEGRITY_FAILURE


def test_cli_retention_only_records_are_never_certified_and_malformed_digests_are_usage_errors(tmp_path):
    canon, raw, reg = scenario()
    args, (cp, _, _) = cli_args(tmp_path, canon, raw, reg)
    code, out, _ = cli(args)
    assert code == X.PREPARED_NOT_PUBLISHED and out["summary"]["retention_bound_only"]["count"] == 14 and out["summary"]["certification_blockers"] == ["PAYLOAD_UNPROVEN"]
    assert "retention metadata is not proof" in out["note"]
    assert cli(args + ["--require-certification"])[0] == X.INTEGRITY_FAILURE
    code, out, _ = cli(args + ["--expect-sha256", "archive:x.json=not-a-digest"])
    assert code == X.USAGE and "MALFORMED_SHA256" in out["detail"]
    bad = [a if not a.startswith("canonical=") else "canonical=" + "0" * 64 for a in args]
    code, out, _ = cli(bad)
    assert code == X.INTEGRITY_FAILURE and out["summary"]["input_rejects"] == ["INPUT_HASH_MISMATCH"]
    out_file = tmp_path / "report.json"
    assert cli(args + ["--out", str(out_file)])[0] == X.PREPARED_NOT_PUBLISHED and json.loads(out_file.read_text())["schema"] == R.SCHEMA


def test_cli_rejections_map_to_hold_codes_and_bad_input_is_usage(tmp_path):
    canon, raw, reg = scenario(drop_registry=14)
    code, out, _ = cli(cli_args(tmp_path, canon, raw, reg)[0])
    assert code == X.INTEGRITY_FAILURE and out["summary"]["reject_reason_counts"] == {"MISSING": 14}
    args, _ = cli_args(tmp_path, [rec(1, tlp="TLP:CLEAR")], [rec(1, tlp="TLP:AMBER")], {"registry": {}})
    assert cli(args)[0] == X.POLICY_VIOLATION
    code, out, _ = cli(["reconcile-archive", "--repo", str(REPO), "--canonical", str(tmp_path / "missing.json"), "--raw-manifest", str(tmp_path / "raw.json"),
                        "--retention-registry", str(tmp_path / "reg.json")])
    assert code == X.USAGE and out["reason"] == "RECONCILE_INPUT_INVALID"


def test_cli_allow_field_is_an_explicit_recorded_operator_decision(tmp_path):
    c = enrich(rec(1))
    c["mystery_field"] = "x"
    args, _ = cli_args(tmp_path, [c], [rec(1)], {"registry": {}})
    code, out, _ = cli(args)
    assert code == X.PREPARED_NOT_PUBLISHED and out["summary"]["unclassified_differences"] == {"mystery_field": 1}
    assert cli(args + ["--allow-field", "mystery_field"])[0] == X.OK


def test_cli_never_writes_into_the_repository(tmp_path):
    canon, raw, reg = scenario()
    before = subprocess.run(["git", "status", "--porcelain", "--ignored"], capture_output=True, text=True, cwd=str(REPO)).stdout
    cli(cli_args(tmp_path, canon, raw, reg)[0])
    assert subprocess.run(["git", "status", "--porcelain", "--ignored"], capture_output=True, text=True, cwd=str(REPO)).stdout == before
    assert not (REPO / "data" / "intelligence_repository").exists()
