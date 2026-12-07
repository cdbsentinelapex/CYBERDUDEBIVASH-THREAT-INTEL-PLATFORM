"""Workflow execution registry: every workflow classified, replacement claims backed by real files, deterministic matrix (offline)."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from tests.pp_support import REPO  # noqa: F401  (puts ops/ on sys.path)

from portable_pipeline import cli
from portable_pipeline import exitcodes as X
from portable_pipeline import registry as R

CURATED = R.load_curated(REPO)
WF_YAML = "name: {n}\non:\n  workflow_dispatch:\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: python3 scripts/x.py\n"


def entry(**over):
    e = {"class": "scheduled_maintenance", "priority": "-", "cadence": "none", "confidence": "reviewed", "status": "DEFERRED",
         "runs_on": "none", "paths": [], "verification": "v", "note": "n"}
    e.update(over)
    return e


def make_repo(root: Path, entries: dict, *, jobs=None, ledger="", extra_files=()):
    (root / ".github/workflows").mkdir(parents=True)
    for name in entries:
        (root / ".github/workflows" / name).write_text(WF_YAML.format(n=name), encoding="utf-8")
    (root / "config/factory").mkdir(parents=True)
    (root / "config/factory/jobs.json").write_text(json.dumps({"jobs": jobs or []}), encoding="utf-8")
    (root / "docs/ops").mkdir(parents=True)
    (root / "docs/ops/ACTIONS_MIGRATION_LEDGER.md").write_text(ledger, encoding="utf-8")
    for rel in extra_files:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text("x", encoding="utf-8")
    return {"schema": R.CURATED_SCHEMA, "vocabulary": CURATED["vocabulary"], "workflows": entries}


def problems(root: Path, curated):
    facts, errors = R.extract_facts(root)
    return R.validate(curated, facts, errors, root)


def test_real_repository_is_fully_classified_and_every_claim_is_backed():
    doc = R.build(REPO)
    assert doc["problems"] == []
    on_disk = sorted(p.name for p in (REPO / ".github/workflows").glob("*.yml"))
    assert doc["workflow_files"] == len(on_disk) == len(CURATED["workflows"])
    assert doc["coverage"]["unclassified"] == [] and doc["coverage"]["orphan_entries"] == [] and doc["coverage"]["unparsable"] == {}
    assert sorted(doc["workflows"]) == on_disk


def test_registry_never_carries_a_secret_value():
    doc = R.build(REPO)
    for name, row in doc["workflows"].items():
        for cred in row["derived"]["credential_names"]:
            assert re.fullmatch(r"[A-Z][A-Z0-9_]*", cred), (name, cred)
    text = json.dumps(doc)
    assert not re.search(r"(?i)bearer\s+\S{12,}|-----BEGIN|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}", text)


def test_build_is_deterministic_and_matrix_matches_it():
    a, b = R.build(REPO), R.build(REPO)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    assert R.render_matrix(a) == R.render_matrix(b)
    assert R.render_matrix(a).count("\n| `") == a["workflow_files"]


def test_publisher_and_customer_critical_entries_are_honest():
    entries = CURATED["workflows"]
    apex = entries["sentinel-apex.yml"]
    assert apex["class"] == "customer_critical_periodic" and apex["priority"] == "P0"
    assert apex["status"] != "IMPLEMENTED" and apex["gaps"], "the publisher must not claim full replacement while stages 5-7 are unported"
    for name, e in entries.items():
        if e["class"] == "customer_critical_periodic":
            assert e["status"] not in ("DEFERRED", "NOT_REQUIRED"), name
    assert R.build(REPO)["customer_critical"]["all_replaced_and_tested"] is False


def test_ledger_names_are_parsed_from_the_first_column():
    text = "| Entry | Workflow |\n|---|---|\n| a-one | `a.yml` |\n| b-two, c-three | x |\n| d-four (bot commit) | y |\nplain line\n"
    assert {"a-one", "b-two", "c-three", "d-four"} <= R.ledger_entries(text)


def test_unclassified_and_orphan_entries_fail(tmp_path):
    curated = make_repo(tmp_path, {"a.yml": entry()})
    (tmp_path / ".github/workflows/b.yml").write_text(WF_YAML.format(n="b"), encoding="utf-8")
    curated["workflows"]["ghost.yml"] = entry()
    out = problems(tmp_path, curated)
    assert any("b.yml" in p and "NO registry entry" in p for p in out)
    assert any("ghost.yml" in p and "no workflow file" in p for p in out)


@pytest.mark.parametrize("over,needle", [
    ({"class": "mystery"}, "class='mystery'"),
    ({"status": "DONE"}, "status='DONE'"),
    ({"cadence": "hourly-ish"}, "cadence="),
    ({"runs_on": "somewhere"}, "runs_on="),
    ({"priority": "P9"}, "priority"),
    ({"verification": "  "}, "verification"),
    ({"status": "NOT_REQUIRED"}, "only valid for redundant_superseded"),
    ({"class": "redundant_superseded"}, "must be NOT_REQUIRED"),
    ({"class": "customer_critical_periodic", "status": "DEFERRED", "runs_on": "portable_pipeline", "stages": [5]}, "customer-critical"),
    ({"status": "BLOCKED_ON_OWNER"}, "blocked_by"),
    ({"status": "BLOCKED_ON_OWNER", "blocked_by": [""]}, "blocked_by"),
    ({"status": "IMPLEMENTED"}, "names no path or job"),
    ({"status": "IMPLEMENTED", "paths": ["nope/missing.py"]}, "path does not exist"),
    ({"status": "PARTIAL", "paths": ["keep.py"]}, "must list its gaps"),
    ({"status": "IMPLEMENTED", "paths": ["keep.py"], "gaps": ["x"]}, "cannot carry gaps"),
    ({"paths": ["../escape.py"]}, "relative repository paths"),
    ({"paths": ["/etc/passwd"]}, "relative repository paths"),
    ({"runs_on": "portable_pipeline"}, "pipeline stages"),
    ({"runs_on": "portable_pipeline", "stages": [13]}, "pipeline stages"),
    ({"ledger": "not-in-ledger"}, "ledger entry"),
    ({"job": "no-such-job"}, "neither"),
])
def test_validation_rules_fail_closed(tmp_path, over, needle):
    curated = make_repo(tmp_path, {"a.yml": entry(**over)}, extra_files=("keep.py",))
    out = problems(tmp_path, curated)
    assert any(needle in p for p in out), out


def test_existing_local_job_requires_an_enabled_registered_job(tmp_path):
    jobs = [{"id": "live", "enabled": True}, {"id": "off", "enabled": False}]
    ok = make_repo(tmp_path / "ok", {"a.yml": entry(status="EXISTING_LOCAL_JOB", runs_on="local_factory", job="live")}, jobs=jobs)
    assert problems(tmp_path / "ok", ok) == []
    off = make_repo(tmp_path / "off", {"a.yml": entry(status="EXISTING_LOCAL_JOB", runs_on="local_factory", job="off")}, jobs=jobs)
    assert any("must be enabled" in p or "requires job" in p for p in problems(tmp_path / "off", off))


def test_all_customer_critical_ready_only_when_replaced_and_tested(tmp_path):
    jobs = [{"id": "live", "enabled": True}]
    done = make_repo(tmp_path / "done", {"a.yml": entry(**{"class": "customer_critical_periodic", "status": "EXISTING_LOCAL_JOB",
                                                           "runs_on": "local_factory", "job": "live"})}, jobs=jobs)
    assert R.build(tmp_path / "done", done)["customer_critical"]["all_replaced_and_tested"] is True
    part = make_repo(tmp_path / "part", {"a.yml": entry(**{"class": "customer_critical_periodic", "status": "PARTIAL", "runs_on": "portable_pipeline",
                                                           "stages": [3], "paths": ["keep.py"], "gaps": ["g"]})}, extra_files=("keep.py",))
    assert R.build(tmp_path / "part", part)["customer_critical"]["all_replaced_and_tested"] is False


def test_unparsable_workflow_is_reported_not_hidden(tmp_path):
    curated = make_repo(tmp_path, {"a.yml": entry()})
    (tmp_path / ".github/workflows/bad.yml").write_text("name: [unclosed\n", encoding="utf-8")
    curated["workflows"]["bad.yml"] = entry()
    assert any("bad.yml" in p and "does not parse" in p for p in problems(tmp_path, curated))


def test_cli_registry_exit_codes_and_matrix_drift(tmp_path, capsys):
    code = cli.main(["registry", "--matrix-out", str(tmp_path / "m.md"), "--out", str(tmp_path / "r.json")])
    out = json.loads(capsys.readouterr().out)
    assert code == X.OK and out["ok"] is True and out["problems"] == [] and out["published"] is False
    assert json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["schema"] == R.BUILT_SCHEMA
    assert cli.main(["registry", "--check-matrix", str(tmp_path / "m.md")]) == X.OK
    capsys.readouterr()
    (tmp_path / "m.md").write_text("edited by hand\n", encoding="utf-8")
    code = cli.main(["registry", "--check-matrix", str(tmp_path / "m.md")])
    out = json.loads(capsys.readouterr().out)
    assert code == X.PREFLIGHT_BLOCKED and any("differs" in p for p in out["problems"])
