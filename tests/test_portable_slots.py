"""Offline tests: the 4-hour IST grid, slot identity and the freshness budget arithmetic."""
from datetime import datetime, timedelta, timezone

import pytest

from tests.pp_support import REPO  # noqa: F401  (puts ops/ on sys.path)
from portable_pipeline import slots

UTC = timezone.utc


def utc(*a):
    return datetime(*a, tzinfo=UTC)


@pytest.mark.parametrize("now,slot_id", [
    (utc(2026, 12, 7, 18, 30), "20261208T0000IST"),       # 00:00 IST is 18:30 UTC the previous day
    (utc(2026, 12, 7, 18, 29), "20261207T2000IST"),
    (utc(2026, 12, 7, 6, 30), "20261207T1200IST"),         # 12:00 IST exactly
    (utc(2026, 12, 7, 6, 29), "20261207T0800IST"),
    (utc(2026, 12, 7, 22, 30), "20261208T0400IST"),
])
def test_slot_floor_maps_utc_to_ist_checkpoints(now, slot_id):
    assert slots.slot_floor(now).id == slot_id


def test_checkpoint_set_is_exactly_the_six_ist_hours():
    s, seen = slots.slot_floor(utc(2026, 12, 7, 0, 0)), []
    for _ in range(12):
        seen.append(s.start.hour)
        s = s.next
    assert seen[:6] == sorted(set(seen))[:6] or sorted(set(seen)) == [0, 4, 8, 12, 16, 20]
    assert s.start - slots.slot_floor(utc(2026, 12, 7, 0, 0)).start == timedelta(hours=48)


def test_target_slot_phases():
    early = slots.target_slot(utc(2026, 12, 7, 6, 0))                      # 11:30 IST -> opens the 12:00 slot 30 min early
    assert (early.slot.id, early.phase) == ("20261207T1200IST", "EARLY_START") and round(early.minutes_from_checkpoint) == -30
    assert slots.target_slot(utc(2026, 12, 7, 6, 40)).phase == "ON_TIME"   # 12:10 IST
    assert slots.target_slot(utc(2026, 12, 7, 7, 30)).phase == "CATCHUP"   # 13:00 IST
    late = slots.target_slot(utc(2026, 12, 7, 9, 0))                       # 14:30 IST: next lead window opens 15:15
    assert (late.slot.id, late.phase) == ("20261207T1200IST", "LATE")


def test_lead_window_boundary_is_exact():
    assert slots.target_slot(utc(2026, 12, 7, 5, 45)).slot.id == "20261207T1200IST"     # exactly 45 min before 12:00 IST
    assert slots.target_slot(utc(2026, 12, 7, 5, 44, 59)).slot.id == "20261207T0800IST"


def test_slot_ids_round_trip_and_reject_non_checkpoints():
    s = slots.parse_slot_id("20261207T1600IST")
    assert s.id == "20261207T1600IST" and s.start_utc == utc(2026, 12, 7, 10, 30)
    for bad in ("20261207T1500IST", "20261207T1630IST", "garbage", "2026-12-07T16:00"):
        with pytest.raises(ValueError):
            slots.parse_slot_id(bad)


def test_default_freshness_budget_is_inside_the_contract_with_margin():
    b = slots.freshness_budget()
    assert b["ok"] and b["worst_case_age_minutes"] == 240 + 30 + 45 and b["worst_case_age_minutes"] < 360 - 30
    assert b["typical_age_minutes"] < b["worst_case_age_minutes"]


@pytest.mark.parametrize("cfg", [{"lead_minutes": 120}, {"publish_deadline_minutes": 90}, {"build_deadline_minutes": 90},
                                 {"candidate_max_age_minutes": 10}])
def test_unsafe_budgets_are_reported(cfg):
    assert slots.freshness_budget(cfg)["ok"] is False


def test_budget_matches_the_public_freshness_contract_file():
    import json
    c = json.loads((REPO / "config" / "public_freshness_contract.json").read_text())
    assert slots.DEFAULTS["contract_hard_limit_minutes"] == int(c["max_public_manifest_age_hours"] * 60)
