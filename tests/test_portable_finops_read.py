"""Bounded read-only Cloudflare FinOps admission (offline; never touches the network or a credential)."""
from __future__ import annotations

import copy
import json
import socket
from pathlib import Path

import pytest

from tests.pp_support import REPO  # noqa: F401  (puts ops/ on sys.path)

from portable_pipeline import cli
from portable_pipeline import exitcodes as X
from portable_pipeline import finops_read as F
from portable_pipeline.util import parse_iso

NOW = parse_iso("2026-12-07T03:00:00Z")
EXAMPLE = REPO / "config" / "finops" / "current_generation_read_plan.example.json"
_, POLICY = F.load_policy(REPO)


def make_plan(**over):
    plan = {
        "schema": F.PLAN_SCHEMA, "bucket": "sentinel-apex-data", "keys": [f"current/object-{i}.json" for i in range(8)],
        "max_r2_gets": 16, "max_response_bytes": 294 * 1024 * 1024, "credential_verification_reads": 1,
        "credential_verification_op": "HeadObject", "public_gets": 6, "retries": 0, "production_writes": 0,
        "additional_expenditure_usd": "0", "generation_utc": "2026-12-07T02:19:14Z", "expires_at_utc": "2026-12-07T08:19:14Z",
        "per_public_get_worst_case": {"r2_class_a": 0, "r2_class_b": 1, "workers_cpu_ms": 50, "kv_reads": 3, "kv_writes": 1, "kv_lists": 0,
                                      "kv_deletes": 0, "d1_rows_read": 0, "d1_rows_written": 0, "durable_object_requests": 0, "logs_events": 1},
    }
    plan.update(over)
    return plan


def fill(plan):
    """What an account owner would produce from the dashboard: generous allowances, nothing near the 80 % envelope."""
    rec = copy.deepcopy(F.build_request(plan, POLICY)["evidence_template"])
    rec.update(as_of_utc="2026-12-07T02:55:00Z", owner_verified=True, current_account_plan_verified=True,
               all_billing_products_accounted_for=True, all_platforms_accounted_for=True,
               usage_based_overage_usd="0", projected_usage_overage_usd="0")
    rec["platform_ids"] = [f"platform-{i}" for i in range(10)]
    for m in rec["metrics"].values():
        m.update(window_start_utc="2026-12-01T00:00:00Z", window_end_utc="2027-01-01T00:00:00Z",
                 usage_measured_through_utc="2026-12-07T02:50:00Z", included="1000000", used_account_wide="1000",
                 forecast_all_platforms_until_reset="1000", unit="operations")
    br = rec["bounded_read"]
    br.update(account_plan="Workers Paid", billing_period_start_utc="2026-12-01T00:00:00Z", billing_period_end_utc="2027-01-01T00:00:00Z")
    br["key_storage_classes"] = {k: F.STANDARD for k in plan["keys"]}
    br["credential"] = {"name": "CDB-READ-ONLY-EXAMPLE", "kind": "r2_api_token", "permission_groups": ["Object Read only"],
                        "bucket_scope": [plan["bucket"]], "account_scope_only": True, "write_capable": False,
                        "expires_at_utc": "2027-01-01T00:00:00Z", "ip_filtered": True,
                        "shared_with_publisher_or_verifier_token": False, "observed_via": "dashboard", "observed_at_utc": "2026-12-07T02:56:00Z"}
    return rec


def run(plan, rec, **kw):
    kw.setdefault("now", NOW)
    return F.evaluate(plan, rec, repo_root=REPO, **kw)


def test_shipped_example_is_intentionally_invalid():
    problems = F.validate_plan(json.loads(EXAMPLE.read_text(encoding="utf-8")))
    assert any("keys" in p for p in problems)
    assert any("per_public_get_worst_case" in p for p in problems)


def test_increments_are_worst_case_and_classified():
    plan = make_plan()
    req = F.build_request(plan, POLICY)
    inc = req["worst_case_increments"]
    assert inc["r2_class_b"] == str(16 + 1 + 6)           # 16 GETs + 1 HeadObject verification + 6 public GETs that may each read R2
    assert inc["r2_class_a"] == "0"
    assert inc["workers_requests"] == "6" and inc["workers_cpu_ms"] == "300"
    assert inc["kv_reads"] == "18" and inc["kv_writes"] == "6" and inc["workers_logs_events_written"] == "6"
    assert set(req["evidence_template"]["metrics"]) == set(POLICY["minimum_required_metrics"])
    assert req["increments_if_any_key_is_infrequent_access"]["r2_infrequent_retrieval_gb"] != "0"
    assert F.build_request(make_plan(credential_verification_op="ListObjectsV2"), POLICY)["worst_case_increments"]["r2_class_a"] == "1"


@pytest.mark.parametrize("over", [{"retries": 1}, {"production_writes": 1}, {"additional_expenditure_usd": "0.01"},
                                  {"credential_verification_op": "DeleteObject"}, {"keys": ["a", "a"]}, {"keys": ["../x"] + [f"k{i}" for i in range(7)]},
                                  {"keys": ["*"] * 8}, {"max_r2_gets": 7}, {"bucket": "A/B"}])
def test_invalid_plans_are_refused(over):
    out = run(make_plan(**over), {})
    assert out["decision"] == F.INVALID_PLAN and out["admitted"] is False


def test_blank_template_is_insufficient_not_a_pass():
    plan = make_plan()
    out = run(plan, F.build_request(plan, POLICY)["evidence_template"])
    assert out["decision"] == F.INSUFFICIENT
    assert "as_of_utc" in out["missing_fields"] and out["missing_count"] > 50


def test_complete_evidence_is_only_a_conditional_allow_and_never_a_receipt():
    plan = make_plan()
    out = run(plan, fill(plan))
    assert out["decision"] == F.ALLOW, out["reasons"]
    assert out["admitted"] is False and out["requires_reviewer_receipt"] is True
    rcpt = out["receipt_skeleton"]
    assert rcpt["reviewer_receipt"] == {"status": "NOT_ISSUED", "issued_by": None, "signature": None}
    assert all(len(rcpt["binds"][k]) == 64 for k in ("plan_sha256", "evidence_sha256", "decision_sha256"))
    assert parse_iso(rcpt["binds"]["effective_expires_at_utc"]) <= parse_iso(plan["expires_at_utc"])
    assert out["account_headroom"]["r2_class_b"]["proposal"] == "23"


def test_evaluation_is_offline(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access attempted")
    plan = make_plan()
    rec = fill(plan)
    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    assert run(plan, rec)["decision"] == F.ALLOW


def test_infrequent_access_key_is_refused():
    plan = make_plan()
    rec = fill(plan)
    rec["bounded_read"]["key_storage_classes"][plan["keys"][0]] = F.INFREQUENT
    out = run(plan, rec)
    assert out["decision"] == F.DENY and out["infrequent_keys"] == [plan["keys"][0]]


def test_storage_class_must_cover_exactly_the_approved_keys():
    plan = make_plan()
    rec = fill(plan)
    rec["bounded_read"]["key_storage_classes"].pop(plan["keys"][0])
    assert run(plan, rec)["decision"] == F.INSUFFICIENT


def test_exhausted_class_b_allowance_is_refused_by_the_reused_gate():
    plan = make_plan()
    rec = fill(plan)
    rec["metrics"]["r2_class_b"]["used_account_wide"] = "799990"         # 80 % envelope of 1,000,000 is 800,000
    out = run(plan, rec)
    assert out["decision"] == F.DENY and any("r2_class_b" in r for r in out["reasons"])


def test_prior_overage_blocks_even_a_tiny_read():
    plan = make_plan()
    rec = fill(plan)
    rec["usage_based_overage_usd"] = "0.01"
    assert run(plan, rec)["decision"] == F.DENY


def test_under_declared_increment_is_refused():
    plan = make_plan()
    rec = fill(plan)
    rec["metrics"]["r2_class_b"]["proposed_increment_until_reset"] = "1"
    out = run(plan, rec)
    assert out["decision"] == F.DENY and any("r2_class_b" in r for r in out["reasons"])


@pytest.mark.parametrize("mutate", [
    lambda c: c.update(write_capable=True),
    lambda c: c.update(write_capable=None),
    lambda c: c.update(bucket_scope=["another-bucket"]),
    lambda c: c.update(bucket_scope=["sentinel-apex-data", "another-bucket"]),
    lambda c: c.update(permission_groups=["Admin Read & Write"]),
    lambda c: c.update(permission_groups=["Workers R2 Storage Write"]),
    lambda c: c.update(account_scope_only=False),
    lambda c: c.update(shared_with_publisher_or_verifier_token=True),
    lambda c: c.update(expires_at_utc="2026-12-07T05:00:00Z"),
    lambda c: c.update(name="x" * 48),
    lambda c: c.update(observed_via="Bearer abcdef0123456789"),
])
def test_credential_must_be_a_dedicated_bucket_scoped_read_only_token(mutate):
    plan = make_plan()
    rec = fill(plan)
    mutate(rec["bounded_read"]["credential"])
    assert run(plan, rec)["decision"] in (F.DENY, F.INSUFFICIENT)


def test_a_secret_shaped_value_is_never_echoed_back():
    plan = make_plan()
    rec = fill(plan)
    rec["bounded_read"]["credential"]["name"] = "Z" * 48
    text = json.dumps(run(plan, rec))
    assert "Z" * 48 not in text


def test_superseded_generation_expired_plan_and_overlong_expiry_are_refused():
    plan = make_plan()
    rec = fill(plan)
    out = run(plan, rec, current_generation_utc="2026-12-07T06:19:14Z")
    assert out["decision"] == F.DENY and any("superseded" in r for r in out["reasons"])
    assert run(plan, rec, now=parse_iso("2026-12-07T09:00:00Z"))["decision"] == F.DENY
    assert run(make_plan(expires_at_utc="2026-12-07T09:19:14Z"), rec)["decision"] == F.DENY
    assert run(plan, rec, current_generation_utc="2026-12-07T02:19:14Z")["decision"] == F.ALLOW


def test_stale_snapshot_is_refused():
    plan = make_plan()
    rec = fill(plan)
    rec["as_of_utc"] = "2026-12-06T20:00:00Z"
    assert run(plan, rec)["decision"] == F.DENY


def test_evidence_file_digests_are_recorded_and_compared():
    plan = make_plan()
    rec = fill(plan)
    rec["bounded_read"]["evidence_files"] = [{"name": "usage.csv", "sha256": "a" * 64}]
    ok = run(plan, rec, artifact_digests={"usage.csv": "a" * 64})
    assert ok["decision"] == F.ALLOW and ok["evidence_file_sha256"] == {"usage.csv": "a" * 64}
    bad = run(plan, rec, artifact_digests={"usage.csv": "b" * 64})
    assert bad["decision"] == F.DENY
    extra = run(plan, rec, artifact_digests={"usage.csv": "a" * 64, "other.csv": "c" * 64})
    assert extra["decision"] == F.ALLOW and extra["evidence_files_not_declared"] == ["other.csv"]


def test_decision_digest_changes_with_the_decision():
    plan = make_plan()
    a = run(plan, fill(plan))
    rec = fill(plan)
    rec["metrics"]["r2_class_b"]["used_account_wide"] = "799990"
    b = run(plan, rec)
    assert a["receipt_skeleton"]["binds"]["decision_sha256"] != b["receipt_skeleton"]["binds"]["decision_sha256"]
    assert a["receipt_skeleton"]["binds"]["plan_sha256"] == b["receipt_skeleton"]["binds"]["plan_sha256"]


def _cli(tmp_path: Path, capsys, argv):
    code = cli.main(argv)
    return code, json.loads(capsys.readouterr().out)


def test_cli_contract_and_exit_codes(tmp_path, capsys):
    plan = make_plan()
    pf = tmp_path / "plan.json"
    pf.write_text(json.dumps(plan), encoding="utf-8")
    code, req = _cli(tmp_path, capsys, ["finops-request", "--plan", str(pf)])
    assert code == X.OK and req["schema"] == F.REQUEST_SCHEMA

    blank = tmp_path / "blank.json"
    blank.write_text(json.dumps(req["evidence_template"]), encoding="utf-8")
    code, out = _cli(tmp_path, capsys, ["finops-evaluate", "--plan", str(pf), "--evidence", str(blank), "--now", "2026-12-07T03:00:00Z"])
    assert code == X.PREFLIGHT_BLOCKED and out["decision"] == F.INSUFFICIENT

    good = tmp_path / "good.json"
    good.write_text(json.dumps(fill(plan)), encoding="utf-8")
    code, out = _cli(tmp_path, capsys, ["finops-evaluate", "--plan", str(pf), "--evidence", str(good), "--now", "2026-12-07T03:00:00Z"])
    assert code == X.OK and out["decision"] == F.ALLOW and out["admitted"] is False

    bad = fill(plan)
    bad["bounded_read"]["key_storage_classes"][plan["keys"][0]] = F.INFREQUENT
    badf = tmp_path / "bad.json"
    badf.write_text(json.dumps(bad), encoding="utf-8")
    code, out = _cli(tmp_path, capsys, ["finops-evaluate", "--plan", str(pf), "--evidence", str(badf), "--now", "2026-12-07T03:00:00Z"])
    assert code == X.ADMISSION_DENIED and code in X.HOLD_CODES

    code, out = _cli(tmp_path, capsys, ["finops-request", "--plan", str(EXAMPLE)])
    assert code == X.USAGE and out["reason"] == "INVALID_PLAN"
