from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "commercial-customer-ops-certification.yml"
TRACKER = ROOT / "ai-threat-tracker.html"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_customer_certification_is_manual_only_with_a_recorded_host_migration():
    """Replaces test_customer_certification_runs_automatically_on_release_surfaces.

    Owner decision 2026-12-02 (Actions strict profile v2, see
    docs/ops/ACTIONS_STRICT_PROFILE_V2.md and tests/test_actions_lean_profile.py):
    the push and daily-schedule triggers of this workflow were retired, so the
    old assertion (push on main, cron 17 2, path filters) contradicts the
    owner's policy and a passing test. What must still hold is that the
    certification is not silently dropped: the workflow stays runnable on
    demand, no automatic trigger is re-added, and its migration target (the
    owner host, blocked on ADMIN_SECRET custody) is recorded in the registry.
    """
    import json

    import yaml

    text = _read(WORKFLOW)
    doc = yaml.safe_load(text)
    triggers = doc.get("on", doc.get(True))  # PyYAML (YAML 1.1) reads the key `on` as True
    assert set(triggers) == {"workflow_dispatch"}, f"automatic trigger re-added: {sorted(triggers)}"
    assert "Do not re-add schedule/push triggers here" in text

    registry = json.loads(_read(ROOT / "config" / "workflow_execution_registry.json"))
    entry = registry["workflows"]["commercial-customer-ops-certification.yml"]
    assert entry["class"] == "release_certification"
    assert entry["runs_on"] == "owner_host"
    assert entry["status"] in {"BLOCKED_ON_OWNER", "MIGRATED", "READY"}
    assert entry["ledger"] == "commercial-customer-ops-certification"
    assert "commercial-customer-ops-certification" in _read(ROOT / "docs" / "ops" / "ACTIONS_MIGRATION_LEDGER.md")


def test_watchdog_delivery_proof_is_mandatory_and_has_first_party_fallback():
    text = _read(WORKFLOW)
    assert "watchdog_sink_present:" in text  # external sink remains supported
    assert "WATCHDOG_SINK_PRESENT" in text
    assert "/api/admin/certification/webhook-sink" in text
    assert "ephemeral first-party sink" in text
    assert 'record "ENTERPRISE signed webhook canary" "FAIL (no usable proof sink)" fail' in text
    assert '[ "$FAIL" -ne 0 ]' in text
    assert "every mandatory canary completed successfully" in text


def test_ai_tracker_has_no_hardcoded_trust_metrics_or_unlimited_quota():
    text = _read(TRACKER)
    compact = "".join(text.split())
    assert "99.99% UPTIME" not in text
    assert "18 anomalies, 22 campaigns, 12 sector forecasts" not in text
    assert "Enterprise unlimited" not in text
    assert "overall||89" not in compact
    assert "pipeline_version||'148.0.0'" not in compact
    assert "feed_freshness_hours||'<1'" not in compact


def test_ai_tracker_publishes_canonical_runtime_quota_copy():
    text = _read(TRACKER)
    assert (
        "FREE 30 req/min (50/day) · PRO 120 req/min (5,000/day) · "
        "ENTERPRISE 600 req/min (50,000/day) · MSSP 1,200 req/min (50,000/day)"
    ) in text
    assert 'id="es-system"' in text
    assert "HEALTH UNVERIFIED" in text
