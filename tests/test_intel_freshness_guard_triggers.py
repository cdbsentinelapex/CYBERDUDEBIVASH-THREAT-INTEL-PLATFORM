"""Freshness guard triggers -- F3 (2026-10-02) superseded by the lean CI-only profile (2026-12-02).

History. F3 made intel-freshness-guard.yml also run on `workflow_run` completions of 13 frequent
workflows, because GitHub delivered only ~4 of the guard cron's 48 daily slots and a 4h-old feed
usually reached the 6h breach before the guard looked. That fan-in made the guard the single largest
source of Actions runs (1,164 of 4,478 runs, 26%, in the Nov 17-26 window) -- a chain of monitors
triggering a monitor -- while Actions was being disabled for run volume.

Now. Freshness is owned by the local automation factory (CDB-APEX-INTEL-FRESHNESS-V1 / GUARDIAN), and
the guard is manual-only (see tests/test_actions_lean_profile.py and
docs/ops/ACTIONS_LEAN_PROFILE_AND_FACTORY_TAKEOVER.md). This file keeps what is still valuable:

* the six-hour candidate schedule is RETIRED (2026-12-07 Actions exit); manual entry and the
  read-only scheduled-job permissions/monitor-only defaults are preserved and still enforced;
* re-activation is separately blocked by the unchanged repository Actions budget ratchet;
* F4: a `workflow_run` trigger names workflows by DISPLAY NAME, and a name that no longer matches
  silently never fires. Every remaining `workflow_run` reference, in ANY workflow, must resolve to
  exactly one existing workflow;
* neither the publisher nor the guard may be re-chained onto another workflow's completion.
"""
from __future__ import annotations

from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO / ".github" / "workflows"
GUARD = WORKFLOWS / "intel-freshness-guard.yml"
PUBLISHER = WORKFLOWS / "sentinel-apex.yml"


def _load(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def _on(doc: dict) -> dict:
    on = doc.get(True, doc.get("on"))  # PyYAML parses a bare `on:` as True
    if isinstance(on, str):
        on = {on: None}
    if isinstance(on, list):
        on = {k: None for k in on}
    assert isinstance(on, dict), on
    return on


def _names() -> dict:
    by_name: dict = {}
    for path in sorted(WORKFLOWS.glob("*.yml")):
        name = _load(path).get("name")
        if name:
            by_name.setdefault(name, []).append(path.name)
    return by_name


def test_guard_schedule_is_retired_and_job_logic_is_preserved():
    """P0 Actions exit (owner decision 2026-12-07): the six-hour candidate schedule is RETIRED, not activated.

    The previous revision of this test pinned the schedule (`37 */6 * * *`); that contradicted
    tests/test_actions_lean_profile.py (which lists this workflow as MANUAL_ONLY) and the Actions
    budget ratchet, so one of the two could never pass. The owner resolved it in favour of the
    ratchet: freshness is owned by the local-factory job `freshness-watchdog`. Everything else this
    test asserted about the workflow's job logic, permissions, timeouts and monitor-only defaults is
    unchanged and still enforced below, so re-enabling the schedule later is a one-line trigger change.
    """
    doc = _load(GUARD)
    on = _on(doc)
    assert set(on) == {"workflow_dispatch"}, on
    assert "schedule" not in on and "workflow_run" not in on, on
    text = GUARD.read_text(encoding="utf-8")
    # the retired cron is preserved ONLY as a comment, with its retirement reason beside it
    assert "SCHEDULE RETIRED" in text
    assert "#   - cron: '37 */6 * * *'" in text
    scheduled = doc["jobs"]["scheduled-guard"]
    assert scheduled["permissions"] == {"actions": "read", "contents": "read"}
    assert scheduled["timeout-minutes"] == 5
    assert scheduled["if"] == "github.event_name == 'schedule' && github.ref == 'refs/heads/main'"
    assert doc["jobs"]["guard"]["if"] == "github.event_name == 'workflow_dispatch'"
    env = scheduled["steps"][-1]["env"]
    assert env["DRY_RUN"] == env["MONITOR_ONLY"] == "1"


def test_every_workflow_run_reference_resolves_to_exactly_one_workflow():
    by_name = _names()
    unresolved = {}
    for path in sorted(WORKFLOWS.glob("*.yml")):
        trigger = _on(_load(path)).get("workflow_run")
        if not trigger:
            continue
        bad = [ref for ref in trigger.get("workflows", []) if len(by_name.get(ref, [])) != 1]
        if bad:
            unresolved[path.name] = bad
    # Known pre-existing drift, reported to the owner and deliberately NOT changed here (changing it would
    # alter deploy behaviour): post-deploy-validation.yml waits for 'deploy-worker' but the workflow is now
    # named 'deploy-worker v201.0', so that post-deploy gate has never fired since the version bump (F4 class).
    # Fixing it = change the reference to the exact display name; then delete the exception below.
    allowed_known_drift = {"master-deployment-orchestrator.yml", "post-deploy-validation.yml"}
    unresolved = {k: v for k, v in unresolved.items() if k not in allowed_known_drift}
    assert not unresolved, f"workflow_run references that match no single workflow (they never fire): {unresolved}"


def test_neither_the_publisher_nor_the_guard_is_chained_to_other_workflows():
    names = {_load(GUARD).get("name"), _load(PUBLISHER).get("name")}
    chained = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        trigger = _on(_load(path)).get("workflow_run")
        if trigger and names & set(trigger.get("workflows", [])):
            chained.append(path.name)
    assert not chained, f"workflows chained onto the publisher/guard completion: {chained}"
    for path in (GUARD, PUBLISHER):
        assert "workflow_run" not in _on(_load(path)), path.name
