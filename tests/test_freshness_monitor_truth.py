"""Scheduled monitoring must not mark an unavailable or stale feed healthy."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from intel_freshness_guard import monitor_verdict


@pytest.mark.parametrize("reason", ["publisher_active", "cooldown"])
@pytest.mark.parametrize("state", ["stale", "missing_timestamp", "future_timestamp", "invalid_timestamp"])
def test_pending_recovery_cannot_hide_unverified_freshness(reason, state):
    original = {"action": "none", "reason": reason, "exit": 0}
    result = monitor_verdict(original, {"intelligence": {"status": state, "age_seconds": 22000}}, 200)
    assert result["exit"] == 1 and result["action"] == "alert"
    assert result["reason"] == "customer_freshness_not_verified_monitor_only"
    assert original["exit"] == 0


@pytest.mark.parametrize("age", [None, True, "100", float("nan"), float("inf"), -float("inf")])
def test_invalid_age_cannot_pass(age):
    result = monitor_verdict({"action": "none", "reason": "publisher_active", "exit": 0},
                             {"intelligence": {"status": "fresh", "age_seconds": age}}, 200)
    assert result["reason"] == "customer_freshness_age_invalid_monitor_only"
    assert result["exit"] == 1


def test_healthy_feed_still_passes():
    original = {"action": "none", "reason": "fresh", "exit": 0}
    assert monitor_verdict(original, {"intelligence": {"status": "fresh", "age_seconds": 100}}, 200) == original


def test_dispatch_needed_retains_original_alert():
    result = monitor_verdict({"action": "dispatch", "reason": "approaching_stale", "exit": 0}, {}, 200)
    assert result == {"action": "alert", "reason": "recovery_required_monitor_only", "exit": 1}


def test_existing_failure_preserved():
    original = {"action": "alert", "reason": "github_run_state_unavailable", "exit": 1}
    assert monitor_verdict(original, None, 503) == original


def test_non_200_cannot_pass():
    result = monitor_verdict({"action": "none", "reason": "publisher_active", "exit": 0},
                             {"intelligence": {"status": "fresh", "age_seconds": 100}}, 503)
    assert result["exit"] == 1
    assert result["health_http_status"] == 503
