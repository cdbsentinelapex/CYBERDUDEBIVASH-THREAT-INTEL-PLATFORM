"""Protected R10 commercial baseline guard (offline; no network, no Cloudflare, no deployment).

The approved hashes cannot be reproduced from synthetic bytes, so the matching logic is exercised with a synthetic approved table, while the REAL table is
pinned literally (a tripwire: changing the approved commercial inventory must be a deliberate, reviewed edit of both the module and this test).
"""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.pp_support import REPO  # noqa: F401  (puts ops/ on sys.path)

from portable_pipeline import admission as A, candidate as C, commercial_baseline as CB, exitcodes as X, workspace as W
from portable_pipeline.util import iso

NOW = datetime(2026, 12, 7, 6, 30, 0, tzinfo=timezone.utc)
SLOT = "20261207T1200IST"

HANDOVER = {   # copied verbatim from the owner's R10 handover (section 5); do not "fix" a mismatch here without a reviewed approval
    "public.html": "40ab253e8d637201d639665bddfd0dd9272363b9", "pricing.html": "94a81add407b2bcd9cd214fdf179661395ef6c53",
    "get-api-key.html": "a81a993498bba656766187f5ab004da48b1049bc", "contact-enterprise.html": "1f438bf1693ea065482482f1ff5f6ae78f917e38",
    "upgrade.html": "cacaf6ec5e6d86ac2fd6c3175a4e7990db5007c3", "login.html": "5cae8d2e7e94e83ec537a94db8aeb27ef5c2f3c8",
    "api-key-manager.html": "883395e01b3612cd85e09b6f29b68f7ac10bb6c9", "api-docs.html": "6d2e76f2ea9ef2b30908999b04643b14ee937857",
}


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True).stdout.strip()


def synthetic_table(root: Path, names=("public.html", "pricing.html", "login.html")):
    table = {}
    for n in names:
        data = f"<html><body>approved {n}\nsecond line\n</body></html>\n".encode()
        (root / n).write_bytes(data)
        table[n] = CB.blob_sha1(data)
    return table


# ----------------------------------------------------------------------------------------------------------------------- the table
R11_PROMOTED = {   # the owner-approved R11 promotion (decisions C and B): eight pages, values are the staged blobs in commercial/r11/staged/MANIFEST.json
    "api-docs.html": "46ebbcb395d5ad7a25081926e35bc9623e2fb858",    # documented calls corrected to the real ones; the R11 blob is in CB.R11_REPLACED
    "api-key-manager.html": "9fc78f0ee0d32069b45b714c5e1c8b0c05cf4d12",
    "contact-enterprise.html": "b1a7ce6b77fc2a9231aa210a7233afd1c2c74f9e",
    "get-api-key.html": "ac96a29b974d15da078ad5d55887f87a4a1584af",    # contracted support time; the R11 blob is in CB.R11_REPLACED
    "login.html": "08a3758211d245b6ae4b74a91975d97a0ad830a3",
    "pricing.html": "502e11b443921fe003e77769bf07ae675a939fa5",    # limits, then the MSSP plan description corrected after R12; the R11 blob is in CB.R11_REPLACED
    "public.html": "73cd7ad019cb33220f608bdc310899753376cd2a",    # R12 homepage with the fix-by timeline; the R11 blob is CB.PREVIOUS_HOMEPAGE
    "upgrade.html": "5c99aaf3f84251a48e83bb0f86fc285f57b923ac",
}


def test_the_approved_inventory_is_exactly_the_owner_approved_r11_table_and_r10_is_preserved():
    assert CB.APPROVED == R11_PROMOTED and len(CB.APPROVED) == 8
    assert all(len(v) == 40 and set(v) <= set("0123456789abcdef") for v in CB.APPROVED.values())
    assert (CB.RELEASE, CB.WORKER) == ("R11", "cdb-apex-public-showcase")
    assert (CB.HOMEPAGE_RELEASE, CB.PREVIOUS_HOMEPAGE) == ("R12", "92f5551624729f79fa45a2ab6fb85f39958b276a")
    assert CB.PREVIOUS_LIVE == {"pricing.html": "7e99e94070ca66a3eeb42f28b4314b10abc821a0"}
    assert CB.R11_REPLACED == {"pricing.html": "141bcd7b479b01d7cb89476e571778aa55f3b13d", "get-api-key.html": "a4283d67778fb4837149082e9bca0f41e322fb17",
                               "api-docs.html": "be8c8c41cc45d983e9e2acdd2832cc3bdaee675b"}
    assert CB.PREVIOUS_RELEASE["release"] == "R10" and CB.PREVIOUS_RELEASE["approved"] == HANDOVER   # rollback target, verbatim from the owner's R10 handover
    assert [k for k in CB.APPROVED if CB.APPROVED[k] == HANDOVER[k]] == []                          # every one of the eight pages changed in R11
    # the deployment identity is still R10's and says so: the R11 identity is recorded only after the protected authority has merged and deployed
    assert CB.IDENTITY_RELEASE == "R10" and CB.PREVIOUS_RELEASE["merged_commit"] == CB.MERGED_COMMIT
    assert CB.MERGED_COMMIT == "91d4c53bc5fe53196277e133c18d8be02a8c0867" and CB.GIT_TREE == "cd91919e4ef68c2e70fee6d839216d19a411f373"
    assert CB.check_tree(Path("/nonexistent-cdb-probe"))["identity_release"] == "R10"


def test_blob_sha1_is_the_git_blob_id(tmp_path):
    f = tmp_path / "x.html"
    f.write_bytes(b"<p>hello</p>\r\nline\n")
    assert CB.blob_sha1(f.read_bytes()) == git(tmp_path, "hash-object", "--no-filters", str(f))
    assert CB.blob_sha1(b"") == "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"                       # the well-known empty blob


# ----------------------------------------------------------------------------------------------------------------------- directory
def test_matching_assets_pass_and_crlf_checkouts_are_tolerated(tmp_path):
    table = synthetic_table(tmp_path)
    rep = CB.check_tree(tmp_path, approved=table, require_all=True)
    assert rep["ok"] and rep["violations"] == [] and rep["checked"] == 3 and rep["published"] is False
    (tmp_path / "pricing.html").write_bytes((tmp_path / "pricing.html").read_bytes().replace(b"\n", b"\r\n"))          # Windows autocrlf working copy
    assert CB.check_tree(tmp_path, approved=table, require_all=True)["ok"]


def test_a_changed_asset_is_a_regression_and_names_only_that_asset(tmp_path):
    table = synthetic_table(tmp_path)
    (tmp_path / "login.html").write_text("<html>legacy dashboard login</html>")
    rep = CB.check_tree(tmp_path, approved=table)
    assert not rep["ok"] and rep["violations"] == ["PROTECTED_ASSET_REGRESSED"] and rep["regressed"] == ["login.html"]
    assert {a["path"]: a["status"] for a in rep["assets"]} == {"login.html": "REGRESSED", "pricing.html": "MATCH", "public.html": "MATCH"}


def test_absence_is_fine_for_a_candidate_and_fatal_for_a_deployment_source(tmp_path):
    table = synthetic_table(tmp_path)
    (tmp_path / "public.html").unlink()
    assert CB.check_tree(tmp_path, approved=table)["ok"]
    rep = CB.check_tree(tmp_path, approved=table, require_all=True)
    assert not rep["ok"] and rep["violations"] == ["PROTECTED_ASSET_MISSING"] and rep["absent"] == ["public.html"]


def test_symlinks_directories_and_unreadable_entries_are_regressions_never_followed(tmp_path):
    table = synthetic_table(tmp_path)
    (tmp_path / "pricing.html").unlink()
    (tmp_path / "pricing.html").symlink_to(tmp_path / "public.html")            # points at approved bytes, still refused
    (tmp_path / "login.html").unlink()
    (tmp_path / "login.html").mkdir()
    rep = CB.check_tree(tmp_path, approved=table)
    assert {a["path"]: a["status"] for a in rep["assets"]}["pricing.html"] == "UNREADABLE" and {a["path"]: a["status"] for a in rep["assets"]}["login.html"] == "UNREADABLE"
    assert not rep["ok"] and rep["regressed"] == ["login.html", "pricing.html"]


def test_default_table_flags_any_unapproved_content(tmp_path):
    for n in CB.APPROVED:
        (tmp_path / n).write_text("<html>whatever</html>")
    rep = CB.check_tree(tmp_path)
    assert not rep["ok"] and sorted(rep["regressed"]) == sorted(CB.APPROVED) and rep["checked"] == 8


# ----------------------------------------------------------------------------------------------------------------------- git commit
def test_commit_check_reads_git_only_and_requires_every_asset(tmp_path):
    git(tmp_path, "init", "-q", ".")
    table = synthetic_table(tmp_path)
    git(tmp_path, "add", "-A")
    git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "good")
    good = git(tmp_path, "rev-parse", "HEAD")
    (tmp_path / "pricing.html").write_text("legacy")
    (tmp_path / "public.html").unlink()
    git(tmp_path, "add", "-A")
    git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "regress")
    assert CB.check_commit(tmp_path, good, approved=table)["ok"]
    rep = CB.check_commit(tmp_path, "HEAD", approved=table)
    assert not rep["ok"] and set(rep["violations"]) == {"PROTECTED_ASSET_REGRESSED", "PROTECTED_ASSET_MISSING"}
    assert rep["regressed"] == ["pricing.html"] and rep["absent"] == ["public.html"] and rep["source"]["kind"] == "commit"
    with pytest.raises(ValueError):
        CB.check_commit(tmp_path, "no-such-ref", approved=table)
    with pytest.raises(ValueError):
        CB.check_commit(tmp_path, "--output=/tmp/x", approved=table)                         # an option is never a ref


def test_this_checkouts_own_state_is_reported_truthfully_not_asserted():
    """Whatever this checkout is (pre- or post-R10), the report must be internally consistent and read-only."""
    rep = CB.check_commit(REPO, "HEAD")
    assert rep["ok"] == (not rep["violations"]) and rep["checked"] + len(rep["absent"]) == 8 and rep["published"] is False


# ----------------------------------------------------------------------------------------------------------------------- candidate gate
@pytest.fixture(scope="module")
def ws(tmp_path_factory):
    d = tmp_path_factory.mktemp("cb") / "ws"
    W.prepare(REPO, "HEAD", d, paths=("scripts", "config"))
    return d


def stage(tmp, extra=None):
    root = Path(tmp) / "stage"
    (root / "api").mkdir(parents=True)
    ts = iso(NOW - timedelta(minutes=5))
    doc = json.dumps({"generated_at": ts, "count": 1, "items": [{"id": "intel--aaaaaaaa", "title": "clear", "tlp": "TLP:CLEAR", "severity": "HIGH"}]})
    (root / "api" / "feed.json").write_text(doc)
    (root / "api" / "feed_manifest.json").write_text(doc)
    (root / "index.html").write_text("<!doctype html><title>x</title>")
    for n, body in (extra or {}).items():
        (root / n).write_text(body)
    return root


def build(ws, staging, out):
    return C.build(ws, staging, out, slot=SLOT, fence_token=7, commit="a" * 40, ingest_status="COMMITTED", ingest_evidence_sha256="e" * 64,
                   newest_source_item_at=iso(NOW - timedelta(hours=1)), synthetic=False, cfg=C.CandidateConfig(), max_age_minutes=60, clock=lambda: NOW)


def test_a_candidate_without_protected_assets_is_unaffected(ws, tmp_path):
    m = build(ws, stage(tmp_path), tmp_path / "o")["manifest"]
    assert m["publishable"] and m["commercial_baseline"] == {"release": "R11", "checked": 0, "regressed": []}


def test_a_candidate_carrying_a_regressed_commercial_page_is_not_publishable_and_admission_denies_it(ws, tmp_path):
    c = build(ws, stage(tmp_path, {"pricing.html": "<html>legacy public intelligence dashboard</html>", "public.html": "<html>old</html>"}), tmp_path / "o")
    m = c["manifest"]
    assert m["publishable"] is False and "COMMERCIAL_BASELINE_REGRESSION" in m["publishable_reasons_blocked"]
    assert m["commercial_baseline"]["regressed"] == ["pricing.html", "public.html"] and m["commercial_baseline"]["checked"] == 2
    assert C.verify(Path(c["path"]))["ok"]                                                    # still a well-formed, sealed (but unpublishable) candidate
    d = A.admit(Path(c["path"]), tmp_path / "st", now=NOW, workspace=ws)
    assert d["decision"] == "DENY" and any(r.startswith("NOT_PUBLISHABLE") and "COMMERCIAL_BASELINE_REGRESSION" in r for r in d["reasons"])


# ----------------------------------------------------------------------------------------------------------------------- CLI
def cli(args):
    p = subprocess.run([sys.executable, str(REPO / "ops/portable_pipeline/launch.py"), *args], capture_output=True, text=True, cwd=str(REPO), timeout=120)
    return p.returncode, (json.loads(p.stdout) if p.stdout.strip() else None)


def test_cli_exit_codes_and_usage(tmp_path):
    (tmp_path / "pricing.html").write_text("<html>legacy</html>")
    code, out = cli(["commercial-baseline", "--tree", str(tmp_path)])
    assert code == X.POLICY_VIOLATION and out["reason"] == "COMMERCIAL_BASELINE_REGRESSION" and out["summary"]["regressed"] == ["pricing.html"] and out["published"] is False
    empty = tmp_path / "empty"
    empty.mkdir()
    assert cli(["commercial-baseline", "--tree", str(empty)])[0] == X.OK                                    # nothing protected present: fine for a candidate tree
    code, out = cli(["commercial-baseline", "--tree", str(empty), "--require-all"])
    assert code == X.POLICY_VIOLATION and out["summary"]["violations"] == ["PROTECTED_ASSET_MISSING"]
    assert cli(["commercial-baseline"])[0] == X.USAGE and cli(["commercial-baseline", "--tree", str(empty), "--commit", "HEAD"])[0] == X.USAGE
    code, out = cli(["commercial-baseline", "--commit", "definitely-not-a-ref"])
    assert code == X.USAGE and out["reason"] == "BASELINE_INPUT_INVALID"
    rep = tmp_path / "r.json"
    assert cli(["commercial-baseline", "--tree", str(tmp_path), "--out", str(rep)])[0] == X.POLICY_VIOLATION and json.loads(rep.read_text())["schema"] == CB.SCHEMA
