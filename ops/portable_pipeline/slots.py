"""The four-hour operating grid (00/04/08/12/16/20 IST), slot identity and the freshness budget.

A *slot* is one production checkpoint. Its id is the checkpoint instant and is the idempotency key for the whole
pipeline: one candidate per slot, one publication per slot, replays of an old slot are refused by admission.

Why runs start BEFORE the checkpoint (``lead_minutes``): the public feed's age is measured from the candidate's
``generated_at``. With a 4 h cycle and non-zero latency, a feed generated at the checkpoint is already
``interval + publish_latency`` old when its successor lands. Starting ``lead`` minutes early moves generation (and
publication) to just before/at the checkpoint, so the age customers see peaks near 4 h plus a small tail instead of
4 h plus the whole pipeline duration. ``freshness_budget`` makes that arithmetic explicit and checkable.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Tuple

IST = timezone(timedelta(hours=5, minutes=30), "IST")
CHECKPOINT_HOURS_IST: Tuple[int, ...] = (0, 4, 8, 12, 16, 20)

DEFAULTS: Dict[str, Any] = {
    "lead_minutes": 45,                         # run may start this long before the checkpoint
    "build_deadline_minutes": 40,               # preparation must finish this long after it starts (hard stop)
    "publish_deadline_minutes": 30,             # protected publication should complete this long after the checkpoint
    "candidate_max_age_minutes": 60,            # admission refuses candidates older than this (stale candidate)
    "on_time_grace_minutes": 15,                # a start within this long after the checkpoint is still ON_TIME
    "max_catchup_lateness_minutes": 120,        # a run later than this after the checkpoint is flagged LATE
    "contract_hard_limit_minutes": 360,         # public_freshness_contract.json max_public_manifest_age_hours * 60
    "min_budget_margin_minutes": 30,            # worst case must stay this far inside the hard limit
}


@dataclass(frozen=True)
class Slot:
    start: datetime          # the checkpoint instant, tz-aware (IST)

    @property
    def id(self) -> str:
        return self.start.astimezone(IST).strftime("%Y%m%dT%H%M") + "IST"

    @property
    def start_utc(self) -> datetime:
        return self.start.astimezone(timezone.utc)

    @property
    def next(self) -> "Slot":
        return slot_after(self.start)


def slot_floor(now: datetime) -> Slot:
    """Latest checkpoint at or before ``now``."""
    local = now.astimezone(IST)
    for h in reversed(CHECKPOINT_HOURS_IST):
        cand = local.replace(hour=h, minute=0, second=0, microsecond=0)
        if cand <= local:
            return Slot(cand)
    prev = (local - timedelta(days=1)).replace(hour=CHECKPOINT_HOURS_IST[-1], minute=0, second=0, microsecond=0)
    return Slot(prev)


def slot_after(instant: datetime) -> Slot:
    """First checkpoint strictly after ``instant``."""
    local = instant.astimezone(IST)
    for h in CHECKPOINT_HOURS_IST:
        cand = local.replace(hour=h, minute=0, second=0, microsecond=0)
        if cand > local:
            return Slot(cand)
    return Slot((local + timedelta(days=1)).replace(hour=CHECKPOINT_HOURS_IST[0], minute=0, second=0, microsecond=0))


def parse_slot_id(value: str) -> Slot:
    try:
        dt = datetime.strptime(value, "%Y%m%dT%H%MIST").replace(tzinfo=IST)
    except ValueError as exc:
        raise ValueError(f"invalid slot id {value!r} (expected YYYYMMDDTHHMMIST)") from exc
    if dt.hour not in CHECKPOINT_HOURS_IST or dt.minute != 0:
        raise ValueError(f"{value} is not a production checkpoint (00/04/08/12/16/20 IST)")
    return Slot(dt)


@dataclass(frozen=True)
class Target:
    slot: Slot
    phase: str               # EARLY_START | ON_TIME | CATCHUP | LATE
    minutes_from_checkpoint: float   # negative = before the checkpoint
    reason: str


def target_slot(now: datetime, cfg: Dict[str, Any] | None = None) -> Target:
    """Which slot a run starting at ``now`` belongs to. Never invents a slot that is not a checkpoint."""
    c = {**DEFAULTS, **(cfg or {})}
    nxt = slot_after(now)
    to_next = (nxt.start - now.astimezone(IST)).total_seconds() / 60.0
    if to_next <= c["lead_minutes"]:
        return Target(nxt, "EARLY_START", -to_next, f"inside the {c['lead_minutes']} min lead window of {nxt.id}")
    cur = slot_floor(now)
    late = (now.astimezone(IST) - cur.start).total_seconds() / 60.0
    phase = "ON_TIME" if late <= c["on_time_grace_minutes"] else ("CATCHUP" if late <= c["max_catchup_lateness_minutes"] else "LATE")
    return Target(cur, phase, late, f"catch-up for {cur.id}, {late:.0f} min after the checkpoint")


def freshness_budget(cfg: Dict[str, Any] | None = None, interval_minutes: int = 240) -> Dict[str, Any]:
    """Customer-visible feed age implied by the schedule, stated as arithmetic rather than a promise.

    generated_at is stamped when the candidate is built, which happens between ``start`` (>= checkpoint - lead) and
    ``start + build_deadline``. The successor replaces it at most ``publish_deadline`` after ITS checkpoint. Therefore
    the worst case is ``interval + publish_deadline + lead`` (stamp at the very start, replacement at the very end)
    and the typical case stamps near the checkpoint.
    """
    c = {**DEFAULTS, **(cfg or {})}
    worst = interval_minutes + c["publish_deadline_minutes"] + c["lead_minutes"]
    typical = interval_minutes + c["publish_deadline_minutes"] // 2 + max(0, c["lead_minutes"] - c["build_deadline_minutes"])
    limit = c["contract_hard_limit_minutes"]
    margin = limit - worst
    problems: List[str] = []
    if margin < c["min_budget_margin_minutes"]:
        problems.append(f"worst-case age {worst} min leaves {margin} min before the {limit} min contract limit "
                        f"(< required {c['min_budget_margin_minutes']})")
    if c["build_deadline_minutes"] > c["lead_minutes"] + 10:
        problems.append("build deadline outruns the checkpoint by more than 10 min: generated_at would trail the slot")
    if c["candidate_max_age_minutes"] < c["build_deadline_minutes"]:
        problems.append("candidate_max_age is shorter than the build deadline: admission could reject a punctual candidate")
    return {"interval_minutes": interval_minutes, "typical_age_minutes": typical, "worst_case_age_minutes": worst,
            "contract_limit_minutes": limit, "margin_minutes": margin, "ok": not problems, "problems": problems,
            "note": ("A strict 'never older than 4 h' is unattainable with a 4 h cycle and non-zero latency; the "
                     "attainable objective is the typical/worst-case figures above, inside the 6 h fail-closed limit.")}
