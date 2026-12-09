"""Task 32 (WSL ext4 stage placement): where the sealed workspace and the stage-run directory LIVE is a deployment choice, never part of the evidence.

The adapter's opt-in `-StageRoot` moves the publisher workspace and the stage-run directory from the Windows drive to the WSL native filesystem. These tests pin
the property that makes that safe to do without touching any Python: the seal, the stage evidence and the sealed candidate are identical whatever the directories
they were produced in are called, how deep they are or which filesystem tree they sit in, and the only absolute paths an evidence document records are the two the
adapter maps back (`evidence_path`, `staging.path`). They cannot prove drvfs / 9p / UNC behaviour: that is a host measurement (see the runbook). Offline, POSIX only."""
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

from tests.pp_support import REPO
from tests.test_portable_stages import Env, SLOT, feed_tree
from portable_pipeline import candidate as C, stages as ST, workspace as W
from portable_pipeline.config import load as load_config
from portable_pipeline.util import iso

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX host required: workflow steps are bash")

PLACEMENT_FREE = ("commit", "tree", "listing_sha256", "synthetic")


def strip_paths(doc, drop):
    return {k: v for k, v in doc.items() if k not in drop}


def stable_view(ev):
    """Everything in a stage evidence document that must not depend on placement (timestamps and the two documented path fields are the only exceptions)."""
    return {"workspace": ev["workspace"], "plan_sha256": ev["plan"]["plan_sha256"], "state": {k: ev["state"].get(k) for k in ("generation", "source")},
            "status": ev["status"], "counts": ev["counts"], "statuses": [(s["index"], s["name"], s["disposition"], s["status"], s["outcome_class"]) for s in ev["steps"]],
            "accounting": ev["accounting"]["classes"], "staging_files": ev["staging"]["files"], "problems": ev["problems"],
            "findings": ev["observations"].get("findings")}


@pytest.fixture
def two_layouts(tmp_path):
    """One synthetic publisher commit, sealed twice: next to the state directory, and in a deeper unrelated tree with a different root (the ext4 vs Windows-drive stand-in)."""
    env = Env(tmp_path / "drive")
    deep = tmp_path / "ext4-home" / "user" / "cdb-stage" / "workspaces" / "publisher"
    deep.mkdir(parents=True)
    ws2 = deep / "ws-copy"
    W.prepare(env.repo, "HEAD", ws2, paths=("scripts", "data"))
    return env, ws2, tmp_path / "ext4-home" / "user" / "cdb-stage" / "stage-runs" / "r2"


def test_seal_and_stage_evidence_do_not_depend_on_where_the_workspace_and_run_directory_live(two_layouts):
    env, ws2, out2 = two_layouts
    a = env.run("run-a")
    b = ST.run_stages(env.plan, ws2, out2, state_dir=env.sd, slot=SLOT)
    assert a["status"] == b["status"] == "COMPLETE", (a["problems"], b["problems"])
    assert W.verify(env.ws)["listing_sha256"] == W.verify(ws2)["listing_sha256"]
    assert stable_view(a) == stable_view(b)
    assert a["staging"]["path"] != b["staging"]["path"] and a["evidence_path"] != b["evidence_path"]
    assert sorted(p.relative_to(Path(a["staging"]["path"])).as_posix() for p in Path(a["staging"]["path"]).rglob("*") if p.is_file()) == \
           sorted(p.relative_to(Path(b["staging"]["path"])).as_posix() for p in Path(b["staging"]["path"]).rglob("*") if p.is_file())


def test_the_only_absolute_paths_in_stage_evidence_are_the_two_the_adapter_maps_back(two_layouts):
    """The adapter converts `evidence_path` and `staging.path` with `wslpath -w`; a third path field would reach the Windows side as an unmapped stage-host path."""
    env, ws2, out2 = two_layouts
    ev = ST.run_stages(env.plan, ws2, out2, state_dir=env.sd, slot=SLOT)
    doc = json.loads(Path(ev["evidence_path"]).read_text(encoding="utf-8"))
    doc["staging"] = strip_paths(doc["staging"], {"path"})
    text = json.dumps(strip_paths(doc, {"evidence_path"}), sort_keys=True)
    for needle in (str(ws2), str(out2), str(ws2.parent), str(env.ws), str(env.tmp)):
        assert needle not in text, f"stage evidence leaks {needle}"


def test_a_candidate_sealed_from_either_layout_is_byte_identical(tmp_path):
    """build-candidate runs under Windows Python and reads the ext4 workspace through a UNC path: the manifest it seals (and so what the protected authority verifies) cannot differ."""
    a = tmp_path / "windows-drive" / "ws"
    b = tmp_path / "ext4" / "home" / "user" / "cdb-stage" / "workspaces" / "publisher" / "ws"
    for ws in (a, b):
        ws.parent.mkdir(parents=True)
        W.prepare(REPO, "HEAD", ws, paths=("scripts", "config"))
    now = datetime.now(timezone.utc)
    staging = feed_tree(tmp_path / "st", iso(now))
    built = []
    for ws, out_root in ((a, tmp_path / "cands-a"), (b, tmp_path / "state" / "candidates")):
        built.append(C.build(ws, staging, out_root, slot=SLOT, fence_token=7, commit=W.verify(ws)["commit"], ingest_status="COMMITTED", ingest_evidence_sha256="a" * 64,
                             newest_source_item_at=None, synthetic=False, cfg=load_config(None).candidate, max_age_minutes=60, clock=lambda: now))
    assert built[0]["manifest_sha256"] == built[1]["manifest_sha256"]
    assert built[0]["manifest"]["workspace_listing_sha256"] == W.verify(a)["listing_sha256"] == W.verify(b)["listing_sha256"]
    assert C.verify(Path(built[0]["path"]))["ok"] and C.verify(Path(built[1]["path"]))["ok"]
    manifest_text = Path(built[1]["path"], C.MANIFEST_NAME).read_text(encoding="utf-8")
    for needle in (str(a), str(b), str(tmp_path)):
        assert needle not in manifest_text, "a sealed candidate must not record where its workspace lived"
