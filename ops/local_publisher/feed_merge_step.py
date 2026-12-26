#!/usr/bin/env python3
"""The feed merge as one step of the local publisher (p0_autopilot.ps1), and its trial run.

  step   called by the publisher between the CISA sync and the manifest build. Always exits 0 and prints one JSON line: a problem
         here must never stop publishing. Guard: if the feed it wrote is not published within MAX_ATTEMPTS runs, it puts the
         earlier feed back and pauses for PAUSE_HOURS.
  trial  runs the step and the publisher's real manifest build on a copy, then the publisher's own gates. Nothing outside --work changes.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HOME = Path(__file__).resolve().parents[2]                       # the installed folder: scripts/, agent/, data/quality/
sys.path.insert(0, str(HOME / "scripts"))
import merge_ingest_generation as merge_tool  # noqa: E402

MAX_ATTEMPTS, PAUSE_HOURS, KEEP_DAYS, MAX_AGE_HOURS = 3, 6, 7, 24
PREMIUM = ("internal_report_url", "pdf_url", "report_url", "apex_ai", "kill_chain_phases", "stix_bundle", "stix_bundle_url")


def read(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def write(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(doc), encoding="utf-8")
    os.replace(tmp, path)


def tool(*args) -> dict:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        merge_tool.main([str(a) for a in args])
    return json.loads(out.getvalue())


def before_install(ops: Path) -> list[Path]:
    """The feeds saved by the installer. Rows with analysis that the first version of the merge pushed out come back from here."""
    return sorted((ops / "backups" / "feed-merge").glob("install-*/feed.json"))


def refresh_scores(repo: Path, state_dir: Path, path: Path, now: datetime, earlier: list[Path]) -> dict:
    """Ask NVD and FIRST about the CVEs in the feed, then about recently collected ones. Any problem here leaves the remembered scores as they are."""
    try:
        sys.path.insert(0, str(repo / "scripts"))
        import official_scores
        rows = merge_tool.load_list((repo / "api" / "feed.json").read_bytes(), "api/feed.json")
        for p in earlier:
            rows += merge_tool.load_list(p.read_bytes(), p.name)
        since = (now - timedelta(days=14)).isoformat()
        fresh = [i for i in merge_tool.generation(state_dir)[1] if merge_tool.published(i) >= since]
        fresh.sort(key=merge_tool.published, reverse=True)
        book = read(path)
        asked = official_scores.refresh(book, [c for i in rows + fresh if not merge_tool.is_kev(i) for c in official_scores.cves_of(i)], now)
        write(path, book)
        return asked
    except Exception as err:                                     # noqa: BLE001 - scores are an addition; the merge runs without new ones
        return {"error": f"{type(err).__name__}: {err}"[:200]}


def step(repo: Path, state_dir: Path, ops: Path, now: datetime | None = None, earlier: list[Path] | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    record, backups = ops / "state" / "feed_merge.json", ops / "backups" / "feed-merge"
    feed, last = repo / "api" / "feed.json", read(record)
    result: dict = {}
    applied, green = merge_tool.when(last.get("applied_at")), merge_tool.when(read(ops / "state" / "last_green.json").get("uploaded_at_utc"))
    unpublished = bool(applied and (green is None or green < applied))
    paused = merge_tool.when(last.get("paused_at"))
    if paused and now - paused < timedelta(hours=PAUSE_HOURS):
        result["paused"] = True
    elif unpublished and last.get("attempts", 0) >= MAX_ATTEMPTS:
        shutil.copyfile(last["backup"], str(feed) + ".restore.tmp")
        os.replace(str(feed) + ".restore.tmp", feed)
        write(record, {"paused_at": now.isoformat(timespec="seconds"), "backup": last["backup"]})
        result.update(paused=True, restored=last["backup"])
    else:
        if unpublished:
            last["attempts"] += 1
            write(record, last)
        earlier = before_install(ops) if earlier is None else earlier
        scores = ops / "state" / "official_scores.json"
        result["scores"] = refresh_scores(repo, state_dir, scores, now, earlier)
        r = tool("apply", "--repo", repo, "--state-dir", state_dir, "--evidence-root", HOME, "--backup-dir", backups,
                 "--scores", scores, "--earlier", *earlier)
        result.update({k: r[k] for k in ("generation", "added", "returned", "replaced", "indicators_corrected", "scores_updated", "confidence_added", "techniques_updated", "with_techniques", "nvd_content_updated", "with_nvd_content", "report_evidence_updated", "with_report_evidence", "with_cvss", "with_epss", "held", "feed_after", "refused") if k in r})
        if r["written"]:
            write(record, {"applied_at": now.isoformat(timespec="seconds"), "attempts": last["attempts"] if unpublished else 1,
                           "backup": last["backup"] if unpublished else r["backup"]})
    age = tool("age", "--repo", repo, "--max-age-hours", MAX_AGE_HOURS).get("age_hours")
    result.update(age_hours=age, stale=age is None or age > MAX_AGE_HOURS)
    keep = read(record).get("backup")
    for old in backups.glob("feed-*.json"):
        if str(old) != keep and old.stat().st_mtime < (now - timedelta(days=KEEP_DAYS)).timestamp():
            old.unlink()
    return result


MAX_VALUES = 90_000   # the gateway refuses to serve a feed with more than 100,000 values


def values(x) -> int:
    return 1 + sum(map(values, x if isinstance(x, list) else x.values() if isinstance(x, dict) else ()))


def trial(repo: Path, state_dir: Path, ops: Path, work: Path) -> dict:
    copy, fake = work / "repo", work / "ops"
    skip = shutil.ignore_patterns("__pycache__", ".git", "node_modules")
    for name in ("scripts", "config", "agent", "core", "ops/portable_pipeline", "data/quality", "data/cache"):
        if (repo / name).is_dir():
            shutil.copytree(repo / name, copy / name, ignore=skip)
    for name in ("VERSION", "feed.json", "api/feed.json", "data/stix/feed_manifest.json"):
        if (repo / name).is_file():
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(repo / name, copy / name)
    before = merge_tool.load_list((copy / "api" / "feed.json").read_bytes(), "api/feed.json")
    remembered = read(ops / "state" / "official_scores.json")        # start from what the host already knows, as the real run will
    if remembered:
        write(fake / "state" / "official_scores.json", remembered)
    result = step(copy, state_dir, fake, earlier=before_install(ops))
    env = {**{k: v for k, v in os.environ.items() if not k.startswith("CLOUDFLARE_")}, "PYTHONPATH": str(copy), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1"}
    build = subprocess.run([sys.executable, "-m", "scripts.generate_api_manifests"], cwd=copy, env=env, capture_output=True, timeout=600)
    failed = [] if build.returncode == 0 else [f"manifest build exit {build.returncode}: {build.stderr.decode('utf-8', 'replace')[-600:]}"]
    if "added" not in result or result.get("refused"):
        failed.append("the merge did not run")
    if result["stale"]:
        failed.append("the newest advisory is still too old")
    if not failed:
        latest, pro, manifest = (read(copy / "api" / "v1" / "intel" / f"{n}.json") for n in ("latest", "latest_pro", "manifest"))
        floor = max(100, int((read(ops / "state" / "last_green.json").get("latest_count") or 100) * 0.9))
        ids = {i["id"] for i in pro["items"]}
        result.update(published=latest["count"], floor=floor, with_report=sum(bool(i.get("report_url")) for i in pro["items"]), cisa_lost=sum(merge_tool.is_kev(i) and i["id"] not in ids for i in before))
        again = tool("preview", "--repo", copy, "--state-dir", state_dir, "--evidence-root", HOME, "--scores", fake / "state" / "official_scores.json", "--earlier", *before_install(ops))
        result["next_run_swaps"] = again.get("added")
        result["false_indicators"] = sum(merge_tool.true_indicators(i) is not i for i in pro["items"])
        result["next_run_techniques"] = again.get("techniques_updated")
        result["next_run_content"] = again.get("nvd_content_updated")
        result["next_run_evidence"] = again.get("report_evidence_updated")
        result["feed_values"] = max(values(pro), values(read(copy / "api" / "v1" / "intel" / "apex.json")))
        result["wrong_evidence"] = sum(
            i["evidence_chain"]["source_url"] != i.get("source_url") or i.get("cve") != [i["nvd_record"]["cve_id"]] or i.get("ttp_count", 0) != len(i.get("attck_techniques") or [])
            or not any(r["kind"] in merge_tool.REPORT_LINKS for r in i["nvd_record"].get("references", []))
            for i in pro["items"] if i.get("evidence_chain") and not merge_tool.is_detailed(i) and not merge_tool.is_kev(i))
        import attack_evidence
        import nvd_content
        import official_scores
        kept = read(fake / "state" / "official_scores.json").get("cvss", {})
        told = [(i, (kept.get(official_scores.own_cve(i)) or {}).get("info")) for i in pro["items"] if i.get("nvd_record")]
        result["with_link"] = sum(any(r["kind"] != "other" for r in i["nvd_record"].get("references", [])) for i, _ in told)
        result["wrong_content"] = sum(not info or i["nvd_record"] != nvd_content.record_for(i, official_scores.own_cve(i), info) for i, info in told)
        ours = [i for i in pro["items"] if attack_evidence.ours(i)]
        result["wrong_techniques"] = sum(i["attck_techniques"] != attack_evidence.techniques(i) for i in ours)
        from severity_epss_truth import cvss_rating, verified_cvss
        rated = [(i, verified_cvss(i)) for i in pro["items"] if i.get("cvss_vector")]
        result["wrong_ratings"] = sum(score is None or i.get("severity") not in (cvss_rating(score), "CRITICAL" if merge_tool.is_kev(i) or i.get("severity_basis") == "cisa_kev" else None) for i, score in rated)
        result["false_alarms"] = sum("exploitation confirmed" in str(i.get("recommended_sla_action")) and merge_tool.deadline(i)["recommended_sla_action"] != i["recommended_sla_action"] for i in pro["items"])
        checks = {"the feed is too large for the gateway": result["feed_values"] <= MAX_VALUES,
                  "no entry got report evidence": result.get("with_report_evidence", 0) > 0,
                  "report evidence does not match its entry": result["wrong_evidence"] == 0,
                  "the next run would change report evidence again": result["next_run_evidence"] == 0,
                  "no entry got content from NVD": len(told) > 0,
                  "an entry differs from its NVD record": result["wrong_content"] == 0,
                  "NVD content is in the free file": not any("nvd_record" in i or "affected_products" in i for i in latest["items"]),
                  "the next run would change NVD content again": result["next_run_content"] == 0,
                  "new entries got no ATT&CK techniques": len(ours) > 0,
                  "a technique has no basis in the published entry": result["wrong_techniques"] == 0,
                  "the next run would change techniques again": result["next_run_techniques"] == 0,
                  "a patch deadline claims exploitation without evidence": result["false_alarms"] == 0,
                  "the official scores could not be read": not result["scores"].get("error") and (bool(remembered) or not result["scores"].get("unreachable")),
                  "a severity contradicts its CVSS score": result["wrong_ratings"] == 0,
                  "the next run would swap entries again": result["next_run_swaps"] == 0,
                  "an entry still lists a false indicator": result["false_indicators"] == 0,
                  "too few advisories": min(latest["count"], pro["count"]) >= floor,
                  "the two public files disagree on time": pro["generated_at"] == manifest["generated_at"],
                  "a paid field is in the free file": not any(k in i for i in latest["items"] for k in PREMIUM),
                  "an advisory has no TLP label": all(i.get("tlp") for i in pro["items"]),
                  "new advisories did not reach the public file": len(ids - {i.get("id") for i in before}) >= (result["added"] + result["returned"]) * 0.9,
                  "entries with a report were lost": result["with_report"] >= sum(bool(i.get("report_url")) for i in before)}
        failed += [name for name, ok in checks.items() if not ok]
    return {**result, "failed": failed, "trial": "FAILED" if failed else "PASSED"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("step", "trial"))
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--state-dir", type=Path, required=True)
    ap.add_argument("--ops", type=Path, required=True)
    ap.add_argument("--work", type=Path)
    a = ap.parse_args(argv)
    if a.cmd == "trial":
        result = trial(a.repo, a.state_dir, a.ops, a.work)
        print(json.dumps(result, separators=(",", ":")))
        return 0 if result["trial"] == "PASSED" else 1
    try:
        result = step(a.repo, a.state_dir, a.ops)
    except Exception as err:                                     # noqa: BLE001 - publishing continues with the feed as it is
        result = {"error": f"{type(err).__name__}: {err}", "stale": True}
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
