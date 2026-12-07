"""State generations: atomic pointer, immutability, rollback, pruning, deterministic seeding."""
import json
from pathlib import Path

import pytest

from tests.pp_support import REPO  # noqa: F401
from portable_pipeline.state import KEEP_GENERATIONS, StateStore, TRACKED
from portable_pipeline.util import sha256_file


def fill(ws: Path, tag: str, files=TRACKED):
    for rel in files:
        f = ws / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps({"tag": tag, "rel": rel}))


def test_first_commit_then_seed_round_trips_every_tracked_file(tmp_path):
    store, ws = StateStore(tmp_path / "st"), tmp_path / "ws"
    fill(ws, "one")
    c = store.commit(ws, 1, "20261207T1200IST")
    assert store.pointer["generation"] == c["generation"] == "g00000001-20261207T1200IST" and store.pointer["previous"] is None
    fresh = tmp_path / "ws2"
    rep = store.seed_workspace(fresh)
    assert not rep["cold"] and all(v["origin"] == "state_store" for v in rep["files"].values())
    assert all(sha256_file(fresh / r) == sha256_file(ws / r) for r in TRACKED)


def test_empty_store_is_cold_and_only_adopts_files_from_an_explicit_seed_dir(tmp_path):
    store, ws, seed = StateStore(tmp_path / "st"), tmp_path / "ws", tmp_path / "seed"
    rep = store.seed_workspace(ws)
    assert rep["cold"] and rep["generation"] is None and not any(v["present"] for v in rep["files"].values())
    fill(seed, "seeded", files=("data/stix/feed_manifest.json",))
    rep = store.seed_workspace(ws, seed)
    assert not rep["cold"] and rep["files"]["data/stix/feed_manifest.json"]["origin"] == "repository_checkout"
    assert not rep["files"]["data/processed_intel.json"]["present"]


def test_seed_never_leaks_files_left_in_the_workspace_by_an_earlier_run(tmp_path):
    store, ws = StateStore(tmp_path / "st"), tmp_path / "ws"
    fill(ws, "one", files=("data/stix/feed_manifest.json",))
    store.commit(ws, 1, "20261207T1200IST")
    fill(ws, "stale-dry-run", files=("data/cache/nvd_admitted.json", "data/processed_intel.json"))
    store.seed_workspace(ws)
    assert not (ws / "data/cache/nvd_admitted.json").exists() and not (ws / "data/processed_intel.json").exists()
    assert json.loads((ws / "data/stix/feed_manifest.json").read_text())["tag"] == "one"


def test_generations_are_immutable_and_rollback_is_one_atomic_repoint(tmp_path):
    store, ws = StateStore(tmp_path / "st"), tmp_path / "ws"
    fill(ws, "one")
    g1 = store.commit(ws, 1, "20261207T1200IST")["generation"]
    h1 = {r: sha256_file(store.generation_dir(g1) / r) for r in TRACKED}
    fill(ws, "two")
    g2 = store.commit(ws, 2, "20261207T1600IST")["generation"]
    assert store.pointer["previous"] == g1 and {r: sha256_file(store.generation_dir(g1) / r) for r in TRACKED} == h1
    assert store.rollback() == g1 and store.pointer["generation"] == g1 and store.pointer["rolled_back_from"] == g2
    assert store.rollback() is None                                      # one level of history is not silently invented
    fresh = tmp_path / "ws3"
    store.seed_workspace(fresh)
    assert json.loads((fresh / "data/stix/feed_manifest.json").read_text())["tag"] == "one"


def test_only_the_newest_generations_are_kept_and_never_the_current_one(tmp_path):
    store, ws = StateStore(tmp_path / "st"), tmp_path / "ws"
    for i in range(1, 8):
        fill(ws, str(i))
        store.commit(ws, i, f"20261207T{i:02d}00IST")
    gens = sorted(p.name for p in (tmp_path / "st" / "generations").iterdir())
    assert len(gens) == KEEP_GENERATIONS and gens[-1] == store.pointer["generation"]


def test_commit_of_a_missing_manifest_is_recorded_not_invented(tmp_path):
    store, ws = StateStore(tmp_path / "st"), tmp_path / "ws"
    fill(ws, "x", files=("data/processed_intel.json",))
    c = store.commit(ws, 1, "20261207T1200IST")
    assert list(c["files"]) == ["data/processed_intel.json"]
    assert store.seed_workspace(tmp_path / "w2")["cold"]                 # no manifest -> still cold; the guard in ingest refuses it


def test_a_corrupt_or_foreign_pointer_is_ignored_not_trusted(tmp_path):
    st = tmp_path / "st"
    st.mkdir()
    (st / "current.json").write_text('{"schema": "something-else", "generation": "g1"}')
    assert StateStore(st).pointer == {}
    (st / "current.json").write_text("not json")
    assert StateStore(st).pointer == {}
