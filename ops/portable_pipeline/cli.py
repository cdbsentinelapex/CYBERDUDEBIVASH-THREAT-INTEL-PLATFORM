"""Command-line entrypoint: ``python -m portable_pipeline <command>``.

Contract (see docs/ops/PORTABLE_PIPELINE_CODEX_HANDOFF.md):
* stdout: exactly ONE JSON document (``cdb_cli_result/1`` or the command's own schema). Nothing else is ever written to stdout.
* stderr: human-readable logs.  Exit code: ``exitcodes.py``.
* No command publishes. No command needs credentials; the optional NVD API key is read from the environment by NAME.
"""
from __future__ import annotations

import argparse
import contextlib
import dataclasses
import json
import logging
import os
import re
import shutil
import sys
import tempfile
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from . import exitcodes as X
from . import slots as S
from . import workspace as W
from .config import Config, load as load_config
from .fence import Fence, LockedError, SlotLedger
from .limits import Watchdog, apply_rlimits
from .state import StateStore
from .util import iso, parse_iso, read_json_or, sha256_file, strict_load, utcnow


def _emit(doc: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(doc, indent=2, sort_keys=True, default=str) + "\n")
    sys.stdout.flush()


def _fail(code: int, reason: str, detail: str) -> int:
    _emit({"schema": "cdb_cli_result/1", "exit_code": code, "exit_name": X.NAMES.get(code, "UNKNOWN"), "reason": reason, "status": "BLOCKED",
           "detail": detail, "published": False})
    return code


def _ts(value: Optional[str], flag: str) -> Optional[datetime]:
    if value is None:
        return None
    dt = parse_iso(value)
    if dt is None:
        raise ValueError(f"{flag}: not an ISO-8601 timestamp: {value!r}")
    return dt


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="portable_pipeline", description="CYBERDUDEBIVASH portable intelligence pipeline (no publication authority)")
    p.add_argument("--version", action="version", version=f"portable_pipeline {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp, workspace=True):
        sp.add_argument("--state-dir", required=True, help="host-owned state directory (single writer)")
        sp.add_argument("--config", help="JSON config (default: built-in defaults); unknown keys are errors")
        if workspace:
            sp.add_argument("--workspace", required=True, help="disposable exact-commit export containing scripts/true_intel_ingestor.py")
        sp.add_argument("--seed-from", help="directory with prior state files to adopt when the state store holds none (host action)")
        sp.add_argument("--evidence-out", help="evidence file path (default: <state-dir>/evidence/...)")
        sp.add_argument("--adopt-since", help="ISO-8601 UTC: where NVD recovery starts when no checkpoint or feed cursor exists")
        sp.add_argument("--no-rlimits", action="store_true", help="skip rlimits (the host applies a Job Object instead)")

    s = sub.add_parser("ingest", help="stages 1-4: collect, normalize, dedup, enrich; commit one state generation for the slot")
    common(s)
    s.add_argument("--slot", help="explicit checkpoint id YYYYMMDDTHHMMIST (default: derived from the clock)")
    s.add_argument("--allow-cold-start", action="store_true", help="permit a run with no prior state (first adoption only)")
    s.add_argument("--dry-run", action="store_true", help="run against a private copy of state; nothing durable changes")
    s.add_argument("--idempotent-ok", action="store_true", help="exit 0 (status DUPLICATE) when the slot is already committed")

    n = sub.add_parser("nvd-recover", help="advance the NVD checkpoint only (bounded, resumable); safe to repeat between slots")
    common(n)

    t = sub.add_parser("status", help="read-only: state generation, fence token, slot ledger, NVD checkpoint/backlog")
    t.add_argument("--state-dir", required=True)

    r = sub.add_parser("rollback-state", help="operator action: re-point at the previous state generation")
    r.add_argument("--state-dir", required=True)

    sl = sub.add_parser("slot", help="show the target slot, phase and the freshness budget")
    sl.add_argument("--config")
    sl.add_argument("--now", help="ISO-8601 instant (default: now)")

    st = sub.add_parser("selftest", help="offline synthetic end-to-end check; never touches host state or the network")
    st.add_argument("--workspace", help="exact-commit export to test (default: this checkout)")

    pw = sub.add_parser("prepare-workspace", help="export an exact commit (sparse) into a sealed, disposable workspace")
    pw.add_argument("--repo", required=True, help="git repository (the certified checkout or mirror)")
    pw.add_argument("--commit", default="HEAD", help="revision to export (resolved to a full SHA and recorded)")
    dg = pw.add_mutually_exclusive_group(required=True)
    dg.add_argument("--dest", help="new directory; must not exist or be empty")
    dg.add_argument("--root", help="workspace root: creates ws-<sha12>-<stamp>, updates <root>/current.json, prunes old ones")
    pw.add_argument("--keep", type=int, default=3, help="with --root: workspaces to retain (minimum 2)")
    pw.add_argument("--path", action="append", help="repository path to export (repeatable; default: %s)" % ", ".join(W.DEFAULT_PATHS))
    pw.add_argument("--max-mb", type=int, default=512)
    pw.add_argument("--whole-tree", action="store_true",
                    help="export the whole commit (publisher full-checkout layout) instead of the sparse default paths; seals the entire tree")
    pw.add_argument("--exclude", action="append", default=[],
                    help="with --whole-tree: repository path to leave out of the export and the seal (repeatable; e.g. reports)")

    vw = sub.add_parser("verify-workspace", help="re-hash a sealed workspace; exit 7 if it differs from its seal")
    vw.add_argument("--workspace", required=True)

    bc = sub.add_parser("build-candidate", help="stage 9: seal a publication candidate from a staged public tree (exit 10 = prepared, NOT published)")
    bc.add_argument("--workspace", required=True)
    bc.add_argument("--state-dir", required=True)
    bc.add_argument("--staging", required=True, help="generation output tree: public files at their public relative paths")
    bc.add_argument("--slot", required=True, help="checkpoint id; must equal the slot of the ingest evidence")
    bc.add_argument("--ingest-evidence", required=True, help="evidence file written by `ingest` for that slot")
    bc.add_argument("--ingest-evidence-sha256", help="sha256 from the ingest result; verified when given")
    bc.add_argument("--config")
    bc.add_argument("--out-root", help="default: <state-dir>/candidates")

    bc.add_argument("--stage-evidence", help="stage-evidence.json written by `stages-run` for that slot (binds the payload to stages 5-8; observation mode is carried through)")
    bc.add_argument("--stage-evidence-sha256", help="sha256 from the stages-run result; verified when given")

    sp = sub.add_parser("stages-plan", help="offline: classify every step of the publisher job into stages 5-8 / handoff / post-publication (fail-closed on unknown steps)")
    sp.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]), help="git repository holding the workflow")
    sp.add_argument("--commit", default="HEAD", help="commit whose workflow is classified (resolved to a full SHA)")
    sp.add_argument("--rules", help="classification rules (default: config/portable_pipeline_stages.json)")
    sp.add_argument("--out", help="write the plan JSON here")
    sp.add_argument("--steps", action="store_true", help="include the per-step table in stdout (default: counts only)")

    rc_ = sub.add_parser("runtime-check", help="offline, read-only: are the third-party Python modules the stage-5-8 RUN steps import installed in THIS interpreter? (run it in WSL before stages-run)")
    rc_.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]), help="git repository holding the workflow and scripts")
    rc_.add_argument("--commit", default="HEAD", help="commit whose workflow is classified")
    rc_.add_argument("--rules", help="classification rules (default: config/portable_pipeline_stages.json)")
    rc_.add_argument("--stage-venv", help="isolated venv (see `stage-venv`) whose bin goes first on the step PATH; probed exactly as stages-run will run it")

    sv = sub.add_parser("stage-venv", help="build, repair or verify the isolated pinned venv the stage steps run in (idempotent; unprivileged; pins from requirements.txt)")
    sv.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]), help="git repository holding the workflow, scripts and requirements.txt")
    sv.add_argument("--commit", default="HEAD", help="commit whose workflow is classified (the plan decides which modules the venv needs)")
    sv.add_argument("--rules", help="classification rules (default: config/portable_pipeline_stages.json)")
    sv.add_argument("--venv", required=True, help="venv directory on the stage host (`~` is expanded); keep it on the WSL filesystem, not under /mnt/c")
    sv.add_argument("--check-only", action="store_true", help="verify only: exit 4 when the venv is absent, stale or failing the step-environment probe (no network, no change)")

    sr = sub.add_parser("stages-run", help="stages 5-8: run the classified steps in a sealed copy of the workspace, write stage evidence and the staging tree")
    sr.add_argument("--workspace", required=True, help="sealed exact-commit workspace (the commit the plan is built from)")
    sr.add_argument("--state-dir", required=True)
    sr.add_argument("--slot", required=True, help="checkpoint id YYYYMMDDTHHMMIST")
    sr.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]), help="git repository holding the workflow objects for the workspace commit")
    sr.add_argument("--stage-venv", help="isolated venv (see `stage-venv`) whose bin goes first on the step PATH; without it steps run on the host python3 as is")
    sr.add_argument("--rules")
    sr.add_argument("--out", help="run directory (default: <state-dir>/stage-runs/<slot>-<utc stamp>)")
    sr.add_argument("--mode", choices=["fresh_baseline", "stale_baseline_observation"], default="fresh_baseline")
    sr.add_argument("--authorization-ref", help="observation mode only: the owner's separate written authorization (reference text)")
    sr.add_argument("--authorization-file", help="observation mode only: file whose SHA-256 is recorded with the authorization")
    sr.add_argument("--timeout-scale", type=float, default=1.0, help="multiply every step timeout (1.0-3.0)")
    sr.add_argument("--budget-minutes", type=float, help="overall budget (default: budget_minutes of the rules)")

    vc = sub.add_parser("verify-candidate", help="re-hash a candidate directory; exit 7 if it differs from its manifest")
    vc.add_argument("--candidate", required=True)

    ad = sub.add_parser("admit", help="stage 10 (read side): default-deny admission checks for a candidate; never publishes")
    ad.add_argument("--candidate", required=True)
    ad.add_argument("--state-dir", required=True)
    ad.add_argument("--workspace", help="sealed workspace providing config/public_freshness_contract.json (required for ALLOW)")
    ad.add_argument("--expect-slot")
    ad.add_argument("--reserve", action="store_true", help="record a reservation so no second publisher can proceed for the slot")
    ad.add_argument("--node", help="Node.js executable that runs the gateway Worker's own serving predicates (default: admission.node_executable, then 'node'); admission DENIES if it cannot run")
    ad.add_argument("--evidence-out", help="write the sealed admission evidence (on ALLOW only) to this file; `verify-admission` needs it. Evidence is not publication authority")
    ad.add_argument("--config")

    vsf = sub.add_parser("verify-surfaces", help="offline, read-only: do a candidate's served surfaces, report index and generation pointers describe ONE consistent generation? "
                                                 "(admission runs the same checks; this is the standalone report)")
    vsf.add_argument("--candidate", required=True)
    vsf.add_argument("--now", help="ISO-8601 UTC override (tests)")
    vsf.add_argument("--surface-skew-seconds", type=int, default=900)
    vsf.add_argument("--index-skew-seconds", type=int, default=21600)

    gp = sub.add_parser("gateway-probe", help="READ-ONLY, authorized host: anonymous GET of the five canonical-dependent public routes; writes a sanitised observation file (status, the Worker's own reason code, "
                                              "generation stamp; never a response body). A 503 is an observation, not a failure of this command")
    gp.add_argument("--out", required=True, help="observation JSON to write (UTF-8, no BOM)")
    gp.add_argument("--base-url", default=None, help="production origin; only the allow-listed https host is accepted")
    gp.add_argument("--timeout-seconds", type=float, default=20.0)

    gf = sub.add_parser("gateway-fetch-object", help="READ-ONLY, authorized host: head-object + get-object of the ONE R2 object the Worker reads (bucket/key derived from the Worker's own source). "
                                                     "Credentials come from the environment BY NAME (CF_ACCOUNT_ID, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY); values are never read into output")
    gf.add_argument("--object-out", required=True, help="local copy of the object (private working file; delete after diagnosis)")
    gf.add_argument("--meta-out", required=True, help="object metadata JSON (size, last-modified, state; no ETag value)")
    gf.add_argument("--repo", default=None, help="checkout holding workers/intel-gateway (default: this package's checkout)")
    gf.add_argument("--timeout-seconds", type=float, default=90.0)

    gd = sub.add_parser("gateway-diagnose", help="OFFLINE: build the compact sanitised receipt for a live HTTP 503 from an observation file, the object copy and its metadata. Root cause is CONFIRMED "
                                                 "only when every basis condition passes; NOT_CONFIRMED is the default. Never publishes, never authorizes publication")
    gd.add_argument("--observation", help="file written by `gateway-probe`")
    gd.add_argument("--object-file", help="local copy written by `gateway-fetch-object`")
    gd.add_argument("--object-meta", help="metadata written by `gateway-fetch-object`")
    gd.add_argument("--deployed-commit", help="commit the production Worker was built from (from the deployment record); without it parity is UNKNOWN and the cause cannot be confirmed")
    gd.add_argument("--parity-repo", help="checkout that contains --deployed-commit (default: this package's checkout)")
    gd.add_argument("--state-dir", help="portable pipeline state directory (adds upstream publication facts)")
    gd.add_argument("--node", default="node")
    gd.add_argument("--out", help="receipt JSON to write (UTF-8, no BOM); stdout also carries it")
    gd.add_argument("--now", help="ISO-8601 UTC override (tests/replays). A receipt built with --now or --synthetic-inputs can NEVER confirm a live cause")
    gd.add_argument("--synthetic-inputs", action="store_true", help="mark the inputs as repository/test files")

    vad = sub.add_parser("verify-admission", help="stage 10 (publication gate): re-check a reservation and its evidence at THIS moment, including Worker predicates and deployed-Worker parity; "
                                                   "never publishes and never authorizes publication")
    vad.add_argument("--candidate", required=True)
    vad.add_argument("--state-dir", required=True)
    vad.add_argument("--evidence", required=True, help="the evidence file written by `admit --evidence-out`")
    vad.add_argument("--reservation", required=True)
    vad.add_argument("--expect-worker-commit", required=True,
                     help="the commit the DEPLOYED Worker was built from, taken from the production authority's own deployment record (never from this machine); "
                          "the gate's Worker sources must be byte-identical to that commit's")
    vad.add_argument("--parity-repo", help="git clone that holds --expect-worker-commit (default: this checkout; a shallow clone without the commit cannot establish parity)")
    vad.add_argument("--workspace", help="sealed workspace providing config/public_freshness_contract.json (required for VALID)")
    vad.add_argument("--node", help="Node.js executable (default: admission.node_executable, then 'node')")
    vad.add_argument("--no-mark", action="store_true", help="do not record the verification on the reservation (a dry run; a later PUBLISHED confirmation will be reported as unverified)")
    vad.add_argument("--config")

    vrc = sub.add_parser("verify-receipt", help="fail-closed check of an adapter execution receipt against the process outcome (exit 0 = a verified outcome; 7 = not trustworthy). "
                                                 "Use it after any invocation of Invoke-CdbPipeline.ps1: exit 0 with no document is never a production cycle")
    vrc.add_argument("--receipt", required=True, help="the adapter-receipt.json path (the adapter prints it under receipts/<run id>/ in its WorkRoot, or CDB_RECEIPT_PATH)")
    vrc.add_argument("--exit-code", type=int, required=True, help="the exit code the PROCESS returned (what the caller observed, not what it hoped)")
    vrc.add_argument("--stdout-file", help="file holding the stdout the caller captured; it must hash to the receipt's result digest (an empty file is a failure)")
    vrc.add_argument("--accept", type=int, action="append", help="exit code accepted as a production outcome (default: 10); exit 0 is only ever accepted for plan/stop-after outcomes")
    vrc.add_argument("--adapter-sha256", help="pin the SHA-256 of the adapter script that must have run")
    vrc.add_argument("--not-before", help="ISO-8601: the receipt must have started at or after this instant")
    vrc.add_argument("--no-candidate", action="store_true", help="do not require a candidate block (plan/ingest/stage runs)")

    pp = sub.add_parser("publication-plan", help="offline: verify a sealed candidate, build the publication root and print the admitted-object plan (writers, stages, bucket/key/sha256). Writes nothing to production")
    pp.add_argument("--candidate", required=True)
    pp.add_argument("--repo", required=True, help="repository checkout whose scripts/ and config/ the writers run from (the certified commit)")
    pp.add_argument("--work-dir", required=True, help="where the publication root is built (outside the candidate and the repository)")
    pp.add_argument("--plan-out", help="write the full plan (every object) to this file; stdout carries the summary")
    pp.add_argument("--python", help="Python used to evaluate the writers' own destination tables (default: this interpreter)")

    pr = sub.add_parser("publication-run", help="DEFAULT-DENY publication transaction: candidate + plan + protected grant + verify-admission, then the existing writers in run #271 order over the sealed bytes only. "
                                                "Never confirms PUBLISHED, never purges, never verifies customers")
    pr.add_argument("--candidate", help="sealed candidate directory (with --evidence and --reservation); alternatively --prepared-receipt-dir")
    pr.add_argument("--evidence", help="the evidence file written by `admit --evidence-out`")
    pr.add_argument("--reservation")
    pr.add_argument("--prepared-receipt-dir", help="directory of the prepare step's execution receipts: the newest receipt that passes the fail-closed receipt verifier as ADMITTED_NOT_PUBLISHED "
                                                   "supplies candidate, reservation and evidence (never guessed from a directory listing)")
    pr.add_argument("--repo", required=True)
    pr.add_argument("--state-dir", required=True)
    pr.add_argument("--work-dir", required=True)
    pr.add_argument("--grant", help="the protected, transaction-specific publication grant (cdb_publication_grant/1); default <grant-dir>/<candidate_id>.grant.json")
    pr.add_argument("--grant-dir", required=True, help="the protected directory that holds grants; this identity must not be able to write it")
    pr.add_argument("--expect-worker-commit", help="40-hex commit of the DEPLOYED Worker from the production authority's deployment record (default: the value in the protected grant)")
    pr.add_argument("--workspace", help="sealed workspace providing config/public_freshness_contract.json (required for VALID admission)")
    pr.add_argument("--parity-repo")
    pr.add_argument("--node")
    pr.add_argument("--python")
    pr.add_argument("--wait-grant-seconds", type=int, default=0, help="wait up to this long (max 900) for the protected issuer to place <grant-dir>/<candidate_id>.grant.json; admission evidence lives ~15 minutes")
    pr.add_argument("--dry-run", action="store_true", help="verify everything (plan, grant, non-marking admission) and stop: nothing is written or consumed; exit 10")
    pr.add_argument("--config")

    ac = sub.add_parser("admission-confirm", help="the publication authority reports what it did for a reservation")
    ac.add_argument("--state-dir", required=True)
    ac.add_argument("--reservation", required=True)
    ac.add_argument("--outcome", required=True, choices=["PUBLISHED", "FAILED", "PARTIAL"])
    ac.add_argument("--detail", default="")

    ar = sub.add_parser("admission-resolve", help="operator: clear a blocked slot or an unresolved reservation")
    ar.add_argument("--state-dir", required=True)
    ar.add_argument("--slot", help="the slot to clear (not used by reset_clock_floor)")
    ar.add_argument("--action", required=True, choices=["unblock", "release", "reset_clock_floor"],
                    help="reset_clock_floor: after the HOST CLOCK has been corrected, drop the clock floor a wrong clock ratcheted forward (recorded in the ledger)")

    vp = sub.add_parser("verify-published", help="stage 11: fetch the candidate's files from the public origin and compare bytes (needs network)")
    vp.add_argument("--candidate", required=True)
    vp.add_argument("--base-url", default="https://intel.cyberdudebivash.com")
    vp.add_argument("--max-files", type=int, default=200)
    vp.add_argument("--attempts", type=int, default=6)
    vp.add_argument("--wait-s", type=float, default=60.0)
    vp.add_argument("--evidence-out")
    vp.add_argument("--credential-env", metavar="NAME", help="NAME of an environment variable that holds an approved PAID key (from protected custody) for the byte read-back of restricted report paths. "
                                                             "The value is never an argument, never logged and never written to the evidence; without it restricted files are reported IDENTITY_PENDING (exit 13)")

    default_repo = str(Path(__file__).resolve().parents[2])
    fr = sub.add_parser("finops-request", help="offline: per-metric increments and the evidence template for a bounded Cloudflare read plan")
    fr.add_argument("--plan", required=True)
    fr.add_argument("--repo", default=default_repo)

    fe = sub.add_parser("finops-evaluate", help="offline: fail-closed decision on owner-supplied Cloudflare evidence; never issues a receipt")
    fe.add_argument("--plan", required=True)
    fe.add_argument("--evidence", required=True)
    fe.add_argument("--repo", default=default_repo)
    fe.add_argument("--now", help="ISO-8601 UTC override (tests)")
    fe.add_argument("--current-generation", help="the generation the exporter would read now; a different value means the plan is superseded")
    fe.add_argument("--artifact", action="append", default=[], help="raw evidence file (dashboard export); its SHA-256 is recorded and compared")

    rg = sub.add_parser("registry", help="offline: build and validate the workflow execution registry (fail-closed on any gap)")
    rg.add_argument("--repo", default=default_repo)
    rg.add_argument("--out", help="write the merged registry JSON here")
    rg.add_argument("--matrix-out", help="write the coverage matrix (markdown) here")
    rg.add_argument("--check-matrix", help="fail if this committed matrix differs from the one generated now")

    ra = sub.add_parser("reconcile-archive", help="offline: reconcile the canonical feed against the raw manifest, archives and the retention registry (fail-closed; read-only)")
    ra.add_argument("--repo", default=default_repo, help="checkout whose scripts/intel_persistence_engine.py and scripts/tlp_policy.py define identity and TLP")
    ra.add_argument("--canonical", required=True, help="canonical (enriched) feed snapshot, e.g. api/feed.json")
    ra.add_argument("--raw-manifest", required=True, help="raw accumulated ingestion manifest snapshot (data/stix/feed_manifest.json == R2 intel/feed_manifest.json)")
    ra.add_argument("--retention-registry", required=True, help="data/intelligence_repository/intel_retention_registry.json snapshot")
    ra.add_argument("--archive", action="append", default=[], help="alternate archive snapshot carrying full payloads (repeatable)")
    ra.add_argument("--expect-sha256", action="append", default=[], metavar="NAME=HEX", help="canonical|raw-manifest|retention-registry|archive:<file> bytes must hash to this 64-hex digest; "
                    "certification requires every input bound (repeatable)")
    ra.add_argument("--allow-field", action="append", default=[], metavar="NAME", help="a reviewed enrichment field that may differ from upstream (exact name, repeatable); recorded in the report")
    ra.add_argument("--now", help="ISO-8601 UTC override for the retention clock (tests/replays)")
    ra.add_argument("--require-certification", action="store_true", help="a DIAGNOSTIC_NOT_CERTIFIED verdict exits 7 instead of 10")
    ra.add_argument("--out", help="write the full report JSON here")

    cbp = sub.add_parser("commercial-baseline", help="offline: check a directory or a git commit against the protected R10 commercial asset baseline (read-only)")
    cbp.add_argument("--repo", default=default_repo)
    cbp.add_argument("--tree", help="directory to check (a candidate payload, a staging tree or the Wrangler asset directory)")
    cbp.add_argument("--commit", help="git commit-ish to check (the source a deployment or workspace would be cut from)")
    cbp.add_argument("--require-all", action="store_true", help="every protected asset must be present and approved (default for --commit; use for a deployment source)")
    cbp.add_argument("--out", help="write the full report JSON here")

    vs = sub.add_parser("verify-serving", help="offline: verify served-surface snapshots carry the canonical membership, identity, TLP and one generation (post-publication; never fetches)")
    vs.add_argument("--repo", default=default_repo)
    vs.add_argument("--canonical", required=True)
    vs.add_argument("--surface", action="append", default=[], metavar="NAME=FILE", help="latest|pro|apex|top10 snapshot (repeatable); certification needs all four")
    vs.add_argument("--candidate", help="verified candidate directory: expected SHA-256 of every served object is read from its ONE manifest (generation binding)")
    vs.add_argument("--surface-path", action="append", default=[], metavar="NAME=REL", help="override where a served object lives in the candidate (canonical|latest|pro|apex|top10)")
    vs.add_argument("--expect-sha256", action="append", default=[], metavar="NAME=HEX", help="explicit 64-hex binding for a snapshot or 'canonical' (repeatable)")
    vs.add_argument("--max-skew-s", type=float, default=900.0, help="largest allowed spread of the surfaces' generated_at")
    vs.add_argument("--top-n", type=int, default=10)
    vs.add_argument("--now", help="ISO-8601 UTC override")
    vs.add_argument("--node", default="node", help="Node.js executable used to run the gateway Worker's own serving predicates")
    vs.add_argument("--no-gateway-check", action="store_true", help="skip the Worker-predicate evaluation; the verdict then carries the GATEWAY_PREDICATE_UNEVALUATED blocker and cannot be CERTIFIED")
    vs.add_argument("--require-certification", action="store_true", help="a DIAGNOSTIC_NOT_CERTIFIED verdict exits 7 instead of 10")
    vs.add_argument("--out", help="write the full report JSON here")

    fu = sub.add_parser("funnel", help="offline, read-only: the 10-stage publication-eligibility funnel (raw -> provenance -> lifecycle -> classification -> freshness -> guard -> feed -> reports -> "
                        "withheld by exact reason), publication-candidate diversity judged apart from archival diversity, and the exact deficit")
    fu.add_argument("--repo", default=default_repo, help="sealed workspace whose scripts/ define the guard, the TLP policy and the thresholds (single source of truth)")
    fu.add_argument("--manifest", help="inventory to evaluate (default: <repo>/data/stix/feed_manifest.json)")
    fu.add_argument("--feed", help="current public feed, for stage 8 (default: <repo>/api/feed.json when present)")
    fu.add_argument("--catalog", help="report catalogue, for stage 9 (default: <repo>/api/reports/index.json when present)")
    fu.add_argument("--collect-evidence", help="collector evidence JSON (the ingest stage's), for the per-source raw acquisition of this run")
    fu.add_argument("--record-freshness-hours", type=float, default=72.0, help="declared freshness window for stage 6 (default 72 = the collector's deferral expiry); recorded in the report")
    fu.add_argument("--now", help="ISO-8601 UTC override (tests/replays)")
    fu.add_argument("--require-sufficient", action="store_true", help="exit 5 when the eligible set cannot satisfy the diversity policy (otherwise a deficit is reported with exit 0)")
    fu.add_argument("--out", help="write the full report JSON here")

    hm = sub.add_parser("handoff-matrix", help="offline, read-only: the machine-readable candidate -> protected-publisher handoff matrix (artifact, producer, owner, schema, path, availability, "
                        "digest, freshness, dependency, next action). Reads only the paths named here; never scans, publishes or grants")
    hm.add_argument("--workspace", help="sealed workspace to verify")
    hm.add_argument("--state-dir", help="host state directory (state pointer, admission ledger)")
    hm.add_argument("--slot", help="slot id the evidence and candidate must belong to")
    hm.add_argument("--ingest-evidence", help="ingest evidence file")
    hm.add_argument("--stage-evidence", help="stage evidence file (stages-run)")
    hm.add_argument("--candidate", help="candidate directory (build-candidate)")
    hm.add_argument("--admission-evidence", help="admission evidence file (admit --evidence-out)")
    hm.add_argument("--protected-inspection", help="output of windows/Inspect-ProtectedAdmissionContract.ps1 (cdb_protected_contract_inspection/1)")
    hm.add_argument("--now", help="ISO-8601 UTC override (tests/replays)")
    hm.add_argument("--require-ready", action="store_true", help="exit 4 when a portable-owned prerequisite is not satisfied (otherwise the matrix is reported with exit 0)")
    hm.add_argument("--out", help="write the full matrix JSON here")

    hr = sub.add_parser("hold-record", help="write the classified, persistent hold record (cdb_hold/2) for a HOLD exit (6/7/11/12). Never overwrites another hold; never publishes")
    hr.add_argument("--state-dir", required=True, help="host state directory (holds HOLD.json, the hold journal and the archive)")
    hr.add_argument("--run-id", required=True, help="adapter run id")
    hr.add_argument("--step", required=True, help="the exact failed stage/command (e.g. admit, stages-run)")
    hr.add_argument("--exit-code", type=int, required=True, help="the HOLD exit code (6, 7, 11 or 12)")
    hr.add_argument("--slot", default="", help="slot id the run was working on")
    hr.add_argument("--commit", default="", help="full commit SHA the run built (part of the deterministic-failure fingerprint)")
    hr.add_argument("--result-json", help="the failed command's own result document (read for its reason vocabulary; hashed as evidence)")
    hr.add_argument("--stderr-log", help="the failed command's stderr log (hashed as evidence)")
    hr.add_argument("--evidence", action="append", default=[], help="additional evidence file (hashed; repeatable)")

    hst = sub.add_parser("hold-status", help="offline, read-only: the active hold, its class, evidence, transaction state, recovery verdict, approval and journal integrity")
    hst.add_argument("--state-dir", required=True)
    hst.add_argument("--now", help="ISO-8601 UTC override (tests/replays)")

    hrc = sub.add_parser("hold-recover", help="BOUNDED automatic recovery: archives the active hold only for an owner-approved automatic class when every precondition holds; otherwise changes nothing")
    hrc.add_argument("--state-dir", required=True)
    hrc.add_argument("--dry-run", action="store_true", help="evaluate every precondition and change nothing")
    hrc.add_argument("--now", help="ISO-8601 UTC override (tests/replays)")

    hrv = sub.add_parser("hold-resolve", help="OPERATOR / AUTHENTICATED resolution: archives the active hold (never deletes it). Security-critical classes need a bound receipt authenticated by the host verifier")
    hrv.add_argument("--state-dir", required=True)
    hrv.add_argument("--hold-id", required=True)
    hrv.add_argument("--confirm-hold-id", required=True, help="repeat --hold-id exactly (a typed confirmation: no scheduled job carries it)")
    hrv.add_argument("--operator", required=True, help="the person resolving the hold")
    hrv.add_argument("--evidence", required=True, help="file showing the failed predicate was corrected (hashed, not copied)")
    hrv.add_argument("--note", default="", help="free text, redacted and bounded")
    hrv.add_argument("--receipt", help="cdb_hold_resolution_receipt/1 issued by the required authority (security-critical classes)")
    hrv.add_argument("--now", help="ISO-8601 UTC override (tests/replays)")

    hlg = sub.add_parser("hold-ledger", help="read-only release gate: is every journaled hold closed (natively or by a valid reconciliation record)? Reads the journal, not the absence of HOLD.json")
    hlg.add_argument("--state-dir", required=True)
    hlg.add_argument("--now", help="ISO-8601 UTC override (tests/replays)")

    hrl = sub.add_parser("hold-reconcile", help="a hold whose HOLD.json was moved away outside hold-resolve: read-only assessment; with --apply, one create-once closure record. Never recreates the hold or writes the journal")
    hrl.add_argument("--state-dir", required=True)
    hrl.add_argument("--hold-id", required=True)
    hrl.add_argument("--hold-file", required=True, help="the displaced hold record (read only; must hash to the journaled value)")
    hrl.add_argument("--evidence", help="proof the failed predicate was corrected; for a publisher-stage failure the stages-run.result.json of a later COMPLETE fresh-baseline run")
    hrl.add_argument("--stage-evidence", help="where stage-evidence.json is now, when the path in the result is a WSL path this Python cannot open (its hash must still match)")
    hrl.add_argument("--search", metavar="DIR", action="append", default=[], help="assessment only, repeatable: list later stages-run results under DIR and why each does or does not qualify")
    hrl.add_argument("--apply", action="store_true", help="write the closure record (also needs --confirm-hold-id, --operator and --evidence)")
    hrl.add_argument("--confirm-hold-id", default="", help="repeat --hold-id exactly (a typed confirmation: no scheduled job carries it)")
    hrl.add_argument("--operator", default="", help="the person reconciling the hold")
    hrl.add_argument("--note", default="", help="free text, redacted and bounded")
    hrl.add_argument("--receipt", help="cdb_hold_resolution_receipt/1 (security-critical classes only; authenticated by the host verifier)")
    hrl.add_argument("--now", help="ISO-8601 UTC override (tests/replays)")

    sub.add_parser("exit-codes", help="print the exit-code contract")

    # --- v3 host recovery procedure helpers (Invoke-CdbRecovery.ps1). All read-only: none publishes, none takes a persistent lock, none reads a credential. ---
    ws_ = sub.add_parser("writer-status", help="read-only: atomic writer-exclusion evidence (native locks, fence, reservations, blocked/interrupted slots, hold, serving pointer); verdict CLEAR or the blocker")
    ws_.add_argument("--state-dir", required=True)
    ws_.add_argument("--production-generated-at", help="ISO-8601 generation instant read from the exact health route (see --production-evidence)")
    ws_.add_argument("--production-evidence", choices=["AUTHENTICATED", "ANONYMOUS_PROJECTION", "NONE"], default="NONE", help="how --production-generated-at was obtained (recorded; corroboration only)")
    ws_.add_argument("--now", help="ISO-8601 UTC override (tests/replays)")

    as_ = sub.add_parser("admission-status", help="read-only: state of ONE reservation (OUTSTANDING|CONSUMED|PARTIAL_BLOCKED|UNKNOWN) so a confirmation can be idempotent")
    as_.add_argument("--state-dir", required=True)
    as_.add_argument("--reservation", required=True)
    as_.add_argument("--candidate-id")
    as_.add_argument("--now", help="ISO-8601 UTC override (tests/replays)")

    hb = sub.add_parser("handoff-bind", help="read-only: bind a hand-over to the slot, generation, manifest digest and REAL publication window the adapter executed (exit 4 when anything disagrees)")
    hb.add_argument("--adapter-result", required=True, help="the adapter's cdb_windows_adapter_result/1 document (its stdout, saved)")
    hb.add_argument("--state-dir", required=True)
    hb.add_argument("--commit", required=True)
    hb.add_argument("--preflight-slot", help="the slot resolved BEFORE the adapter ran (a rollover is recorded; the executed slot wins)")
    hb.add_argument("--min-window-minutes", type=int, default=10)
    hb.add_argument("--now", help="ISO-8601 UTC override (tests/replays)")
    hb.add_argument("--out")

    dp = sub.add_parser("deployment-parity", help="read-only: do this checkout's gateway Worker sources equal those at the commit the DEPLOYED Worker was built from (the authority's deployment record)?")
    dp.add_argument("--repo", required=True)
    dp.add_argument("--expect-worker-commit", required=True)

    gr = sub.add_parser("git-readiness", help="read-only unless --materialize: tracked+untracked inspection, worktrees, effective TLS (incl. environment overrides), clone shape and the MINIMUM object set of a commit export")
    gr.add_argument("--repo", required=True)
    gr.add_argument("--commit", required=True)
    gr.add_argument("--exclude", action="append", default=["reports"], help="tree prefixes the export leaves out (default: reports)")
    gr.add_argument("--max-objects", type=int, default=60000)
    gr.add_argument("--status-timeout-seconds", type=float, default=None, help="budget for the one worktree-wide command (git status); default 600 s, clamped to 1-1800 s. Diagnostic override only: a timeout still fails closed")
    gr.add_argument("--materialize", action="store_true", help="fetch ONLY the missing objects of the commit's tree, in bounded batches, verification on (a repository mutation: additive object download)")
    gr.add_argument("--batch", type=int, default=400)
    return p


def _setup(args) -> Config:
    cfg = load_config(Path(args.config) if getattr(args, "config", None) else None)
    return cfg


def _guarded(args, cfg: Config, work) -> int:
    """Apply ceilings and run ``work`` with stdout reserved for the JSON result."""
    limits_info = {"skipped": "--no-rlimits"} if args.no_rlimits else apply_rlimits(cfg.limits)

    def on_timeout() -> None:
        _fail(X.TIMEOUT, "WALL_CLOCK_CEILING", f"no state was committed; ceiling {cfg.limits.wall_clock_s}s")
    dog = Watchdog(cfg.limits.wall_clock_s, on_timeout, X.TIMEOUT).start()
    try:
        with contextlib.redirect_stdout(sys.stderr):
            result = work()
        doc = result.as_dict()
        doc["limits"] = limits_info
        _emit(doc)
        return result.exit_code
    finally:
        dog.cancel()


def cmd_ingest(args) -> int:
    from .ingest import run_ingest
    cfg = _setup(args)
    since = _ts(args.adopt_since, "--adopt-since")
    ws = W.resolve(Path(args.workspace))
    return _guarded(args, cfg, lambda: _idempotent(args, run_ingest(
        ws, Path(args.state_dir), cfg, slot_id=args.slot, adopt_since=since,
        seed_from=Path(args.seed_from) if args.seed_from else None, allow_cold_start=args.allow_cold_start, dry_run=args.dry_run,
        evidence_out=Path(args.evidence_out) if args.evidence_out else None)))


def _idempotent(args, result):
    """``--idempotent-ok``: an already-committed slot is a successful no-op (interval schedulers drift onto the same slot twice)."""
    if getattr(args, "idempotent_ok", False) and result.reason == "SLOT_ALREADY_COMMITTED":
        result.exit_code = X.OK
    return result


def cmd_nvd(args) -> int:
    from .ingest import run_nvd_recover
    cfg = _setup(args)
    since = _ts(args.adopt_since, "--adopt-since")
    return _guarded(args, cfg, lambda: run_nvd_recover(
        Path(args.state_dir), cfg, workspace=W.resolve(Path(args.workspace)), adopt_since=since,
        seed_from=Path(args.seed_from) if args.seed_from else None, evidence_out=Path(args.evidence_out) if args.evidence_out else None))


def cmd_status(args) -> int:
    sd = Path(args.state_dir)
    ptr = StateStore(sd / "state").pointer
    ledger = SlotLedger(sd)
    cp = read_json_or(sd / "nvd" / "checkpoint.json", {})
    now = utcnow()
    last = cp.get("checkpoint") if isinstance(cp, dict) else None
    backlog = None
    if last and parse_iso(last):
        backlog = round((now - parse_iso(last)).total_seconds() / 3600.0, 2)
    _emit({"schema": "cdb_status/1", "generated_at": iso(now), "state_dir_exists": sd.is_dir(), "current_generation": ptr.get("generation"),
           "generation_slot": ptr.get("slot"), "generation_committed_at": ptr.get("committed_at"), "previous_generation": ptr.get("previous"),
           "fence_token": Fence(sd).latest_token(), "nvd_checkpoint": last, "nvd_backlog_hours": backlog,
           "recent_slots": {k: {x: v.get(x) for x in ("status", "attempts", "reason", "last_finished_at")} for k, v in sorted(ledger.slots.items())[-8:]},
           "target": {"slot": S.target_slot(now).slot.id, "phase": S.target_slot(now).phase}})
    return X.OK


def cmd_rollback(args) -> int:
    sd = Path(args.state_dir)
    try:
        lease = Fence(sd).acquire(owner="rollback-state")
    except LockedError:
        return _fail(X.LOCKED, "LOCKED", "another pipeline process owns the state directory")
    try:
        store = StateStore(sd / "state")
        before = store.pointer.get("generation")
        prev = store.rollback()
        if not prev:
            return _fail(X.PREFLIGHT_BLOCKED, "NO_PREVIOUS_GENERATION", "nothing to roll back to")
        _emit({"schema": "cdb_cli_result/1", "exit_code": 0, "exit_name": "OK", "reason": "ROLLED_BACK", "status": "OK",
               "summary": {"from": before, "to": prev}, "published": False})
        return X.OK
    finally:
        lease.release()


def cmd_slot(args) -> int:
    cfg = _setup(args)
    now = _ts(args.now, "--now") or utcnow()
    t = S.target_slot(now, cfg.slots)
    _emit({"schema": "cdb_slot/1", "now_utc": iso(now), "slot": t.slot.id, "slot_start_utc": iso(t.slot.start_utc), "phase": t.phase,
           "minutes_from_checkpoint": round(t.minutes_from_checkpoint, 1), "reason": t.reason, "next_slot": t.slot.next.id,
           "next_slot_start_utc": iso(t.slot.next.start_utc), "freshness_budget": S.freshness_budget(cfg.slots)})
    return X.OK


def cmd_selftest(args) -> int:
    from . import selftest
    src = Path(args.workspace) if args.workspace else Path(__file__).resolve().parents[2]
    with contextlib.redirect_stdout(sys.stderr):
        out = selftest.run(src)
    _emit(out)
    return X.OK if out["ok"] else X.INTERNAL


def cmd_prepare_workspace(args) -> int:
    try:
        if args.whole_tree and args.path:
            return _fail(X.USAGE, "WORKSPACE_ARGS_CONFLICT", "--whole-tree exports the entire commit; it cannot be combined with --path")
        if args.exclude and not args.whole_tree:
            return _fail(X.USAGE, "WORKSPACE_ARGS_CONFLICT", "--exclude is only meaningful with --whole-tree")
        kw = dict(paths=tuple(args.path or W.DEFAULT_PATHS), max_bytes=args.max_mb * 1024 * 1024)
        if args.whole_tree:
            kw.update(whole_tree=True, exclude=tuple(args.exclude))
        info = (W.prepare_into_root(Path(args.repo), args.commit, Path(args.root), keep=args.keep, **kw) if args.root
                else W.prepare(Path(args.repo), args.commit, Path(args.dest), **kw))
    except W.UnsafeArchive as exc:
        return _fail(X.INTEGRITY_FAILURE, "UNSAFE_ARCHIVE", str(exc)[:300])
    except W.WorkspaceError as exc:
        return _fail(X.PREFLIGHT_BLOCKED, "WORKSPACE_PREPARE_FAILED", str(exc)[:300])
    _emit({"schema": "cdb_cli_result/1", "exit_code": 0, "exit_name": "OK", "reason": "WORKSPACE_READY", "status": "OK", "summary": info,
           "published": False})
    return X.OK


def cmd_verify_workspace(args) -> int:
    res = W.verify(W.resolve(Path(args.workspace)))
    code = X.OK if res["ok"] else (X.INTEGRITY_FAILURE if res["reason"] == "WORKSPACE_TAMPERED" else X.PREFLIGHT_BLOCKED)
    _emit({"schema": "cdb_cli_result/1", "exit_code": code, "exit_name": X.NAMES[code], "reason": res["reason"], "status": "OK" if res["ok"] else "BLOCKED",
           "summary": {k: res.get(k) for k in ("commit", "tree", "file_count", "listing_sha256", "synthetic", "differences")}, "published": False})
    return code


def _result(code: int, reason: str, status: str, summary: Optional[Dict[str, Any]] = None, **extra: Any) -> int:
    _emit({"schema": "cdb_cli_result/1", "exit_code": code, "exit_name": X.NAMES.get(code, "UNKNOWN"), "reason": reason, "status": status,
           "summary": summary or {}, "published": False, **extra})
    return code


def cmd_build_candidate(args) -> int:
    from . import candidate as C
    from .util import sha256_file, strict_load
    cfg = _setup(args)
    ws = W.resolve(Path(args.workspace))
    ev_path = Path(args.ingest_evidence)
    if args.ingest_evidence_sha256 and sha256_file(ev_path) != args.ingest_evidence_sha256:
        return _fail(X.INTEGRITY_FAILURE, "INGEST_EVIDENCE_HASH_MISMATCH", "ingest evidence differs from the hash reported by the ingest run")
    try:
        S.parse_slot_id(args.slot)
        ev = strict_load(ev_path)
    except (ValueError, OSError) as exc:
        return _fail(X.USAGE, "USAGE", str(exc)[:200])
    if ev.get("schema") != "cdb_ingest_evidence/1" or ev.get("slot") != args.slot or ev.get("status") != "COMMITTED" or ev.get("dry_run"):
        return _fail(X.INTEGRITY_FAILURE, "INGEST_EVIDENCE_REJECTED",
                     f"evidence must be a committed, non-dry-run ingest of slot {args.slot} (got slot={ev.get('slot')} status={ev.get('status')} dry_run={ev.get('dry_run')})")
    sd = Path(args.state_dir)
    if SlotLedger(sd).get(args.slot).get("status") != "COMMITTED":
        return _fail(X.PREFLIGHT_BLOCKED, "SLOT_NOT_COMMITTED", "the slot ledger does not show this slot as committed")
    seal = W.verify(ws)
    if not seal["ok"]:
        return _fail(X.INTEGRITY_FAILURE, seal["reason"], "workspace no longer matches its seal")
    if seal.get("commit") != (ev.get("workspace") or {}).get("commit"):
        return _fail(X.INTEGRITY_FAILURE, "WORKSPACE_COMMIT_MISMATCH", "candidate workspace is not the one that ingested this slot")
    mode, auth, stage_block = "fresh_baseline", None, None
    if args.stage_evidence:
        from . import stages as ST
        sev_path = Path(args.stage_evidence)
        if args.stage_evidence_sha256 and sha256_file(sev_path) != args.stage_evidence_sha256:
            return _fail(X.INTEGRITY_FAILURE, "STAGE_EVIDENCE_HASH_MISMATCH", "stage evidence differs from the hash reported by stages-run")
        sev, why = ST.check_evidence(sev_path, slot=args.slot, workspace_commit=seal["commit"])
        if sev is not None and sev.get("mode") == ST.MODE_FRESH and (sev.get("state") or {}).get("generation") != (ev.get("state_commit") or {}).get("generation"):
            why.append("STAGE_EVIDENCE_STATE_GENERATION")
        if sev is not None and (sev.get("staging") or {}).get("listing_sha256") != ST.staging_listing_sha256(Path(args.staging)):
            why.append("STAGING_DIFFERS_FROM_STAGE_EVIDENCE")
        if why:
            return _fail(X.INTEGRITY_FAILURE, "STAGE_EVIDENCE_REJECTED", ",".join(sorted(set(why))))
        mode, auth = sev["mode"], sev.get("observation_authorization")
        stage_block = {"evidence_sha256": sha256_file(sev_path), "status": sev["status"], "plan_sha256": (sev.get("plan") or {}).get("plan_sha256"),
                       "mode": mode, "state_generation": (sev.get("state") or {}).get("generation"), "staging_listing_sha256": sev["staging"]["listing_sha256"],
                       # P0-F: what the protected authority needs to see without opening the stage evidence - optional steps that failed are listed, never hidden
                       "accounting": {"reconciles": sev["accounting"]["reconciles"], "classes": sev["accounting"]["classes"],
                                      "degraded_steps": [{k: d.get(k) for k in ("index", "name", "stage", "status", "error_annotations")} for d in sev["accounting"]["degraded"]],
                                      "mandatory_steps": len(sev["accounting"]["mandatory_steps"])}}
    try:
        lease = Fence(sd).acquire(owner="build-candidate")
    except LockedError:
        return _fail(X.LOCKED, "LOCKED", "another pipeline process owns the state directory")
    try:
        try:
            with contextlib.redirect_stdout(sys.stderr):
                out = C.build(ws, Path(args.staging), Path(args.out_root) if args.out_root else sd / "candidates", slot=args.slot,
                              fence_token=lease.token, commit=seal["commit"], ingest_status=ev["status"],
                              ingest_evidence_sha256=sha256_file(ev_path), newest_source_item_at=(ev.get("collection") or {}).get("newest_source_item_at"),
                              synthetic=bool(seal.get("synthetic") or (ev.get("workspace") or {}).get("synthetic")), cfg=cfg.candidate,
                              max_age_minutes=int(cfg.slots["candidate_max_age_minutes"]), mode=mode, observation_authorization=auth, stages=stage_block)
        except C.CandidateRejected as exc:
            return _fail(X.POLICY_VIOLATION if exc.hold == 6 else (X.INTEGRITY_FAILURE if exc.hold == 7 else X.PREFLIGHT_BLOCKED), exc.code, exc.detail)
        m = out["manifest"]
        summary = {"candidate_path": out["path"], "candidate_id": m["candidate_id"], "manifest_sha256": out["manifest_sha256"], "slot": m["slot"],
                   "expires_at": m["expires_at"], "publishable": m["publishable"], "blocked_reasons": m["publishable_reasons_blocked"],
                   "file_count": m["file_count"], "bytes": m["bytes"], "payload_freshness": m["payload"].get("freshness_state"), "synthetic": m["synthetic"],
                   "mode": m["mode"], "stage_evidence_sha256": (m.get("stages") or {}).get("evidence_sha256")}
        if not m["publishable"]:
            return _result(X.COLLECTION_BLOCKED, "CANDIDATE_NOT_PUBLISHABLE", "BLOCKED", summary)
        return _result(X.PREPARED_NOT_PUBLISHED, "PREPARED_NOT_PUBLISHED", "PREPARED", summary,
                       note="Candidate prepared and sealed. It is NOT published; publication requires the protected authority's admission.")
    finally:
        lease.release()


def cmd_stages_plan(args) -> int:
    from . import stages as ST
    try:
        rules = ST.load_rules(Path(args.rules) if args.rules else None)
        plan = ST.build_plan(Path(args.repo), args.commit, rules)
    except ST.StageError as exc:
        return _fail(X.PREFLIGHT_BLOCKED, exc.code, exc.detail[:400])
    doc = plan.doc()
    if args.out:
        from .util import atomic_write_json
        atomic_write_json(Path(args.out), doc)
    summary = {k: doc[k] for k in ("workflow", "workflow_commit", "workflow_sha256", "rules_sha256", "plan_sha256", "review_current", "counts", "stages",
                                   "errors", "warnings", "withheld_job_env", "mandatory_steps")}
    if args.steps:
        summary["steps"] = doc["steps"]
    return _result(X.OK if doc["ok"] else X.PREFLIGHT_BLOCKED, "PLAN_OK" if doc["ok"] else "PLAN_BLOCKED", "OK" if doc["ok"] else "BLOCKED", summary)


def _run_steps(plan):
    """The job's step definitions of the steps that WILL run in stages 5-8 (bridges included)."""
    run_idx = {ps.index for ps in plan.steps if ps.disposition == "RUN"}
    return [st for st in plan.job.steps if st.index in run_idx]


def _stage_venv_arg(args) -> Optional[Path]:
    from . import runtime_deps as RD
    return RD.expand_venv(getattr(args, "stage_venv", None))


# The layout every stage really runs in; the Windows adapter prepares the publisher workspace with exactly these values
# (``prepare-workspace --whole-tree --exclude reports --max-mb 1024``; tests/test_portable_windows_adapter.py pins the equality).
PUBLISHER_EXCLUDE = ("reports",)
PUBLISHER_MAX_MB = 1024


@contextlib.contextmanager
def _commit_tree(repo: Path, commit: str):
    """Yield ``(root, info)``: ``commit`` exported in the publisher layout, for dependency analysis.

    The analysed tree is the COMMIT - what the stages run - and never the operator's working tree, which may be a sparse checkout. Host evidence
    (run 20261208T173156Z): ``core.sparseCheckout=true`` leaves ``agent/`` and ``core/`` unwritten, so a scan of that directory classified both repository
    packages as missing third-party distributions and ``runtime-check`` blocked every run. Same exporter as the publisher workspace (reuse, not a copy)."""
    td = tempfile.mkdtemp(prefix="cdb-analysis-")
    try:
        root = Path(td) / "tree"
        meta = W.prepare(Path(repo), commit, root, whole_tree=True, exclude=PUBLISHER_EXCLUDE, max_bytes=PUBLISHER_MAX_MB * 1024 * 1024)
        yield root, {"source": "commit_export", "commit": meta["commit"], "tree": meta["tree"], "files": meta["files"], "bytes": meta["bytes"],
                     "whole_tree": True, "exclude": list(PUBLISHER_EXCLUDE), "listing_sha256": meta["listing_sha256"]}
    finally:
        shutil.rmtree(td, ignore_errors=True)


def cmd_runtime_check(args) -> int:
    from . import runtime_deps as RD
    from . import stages as ST
    try:
        rules = ST.load_rules(Path(args.rules) if args.rules else None)
        plan = ST.build_plan(Path(args.repo), args.commit, rules)
    except ST.StageError as exc:
        return _fail(X.PREFLIGHT_BLOCKED, exc.code, exc.detail[:400])
    try:
        with _commit_tree(Path(args.repo), plan.commit) as (tree, tree_info):
            rep = RD.check_in_step_env(tree, _run_steps(plan), stage_venv=_stage_venv_arg(args), declared_python=plan.job.declared_python)
    except W.UnsafeArchive as exc:
        return _fail(X.INTEGRITY_FAILURE, "UNSAFE_ARCHIVE", str(exc)[:300])
    except W.WorkspaceError as exc:
        return _fail(X.PREFLIGHT_BLOCKED, "WORKSPACE_PREPARE_FAILED", str(exc)[:300])
    rep["analysis_tree"] = tree_info
    rep["install_hint"] = RD.install_hint(rep, repo=str(args.repo))
    reason = RD.failure_reason(rep)
    return _result(X.OK if rep["ok"] else X.PREFLIGHT_BLOCKED, reason or "RUNTIME_READY", "OK" if rep["ok"] else "BLOCKED", rep,
                   **({} if rep["ok"] else {"detail": RD.failure_detail(rep)[:600]}))


def cmd_stage_venv(args) -> int:
    from . import runtime_deps as RD
    from . import stage_venv as SV
    from . import stages as ST
    try:
        rules = ST.load_rules(Path(args.rules) if args.rules else None)
        plan = ST.build_plan(Path(args.repo), args.commit, rules)
    except ST.StageError as exc:
        return _fail(X.PREFLIGHT_BLOCKED, exc.code, exc.detail[:400])
    try:
        with _commit_tree(Path(args.repo), plan.commit) as (tree, tree_info):
            summary = SV.ensure(tree, _run_steps(plan), RD.expand_venv(args.venv), declared_python=plan.job.declared_python, commit=plan.commit,
                                check_only=args.check_only)
        summary["analysis_tree"] = tree_info
    except SV.StageVenvBlocked as exc:
        return _fail(X.PREFLIGHT_BLOCKED, exc.reason, exc.detail[:600])
    except W.UnsafeArchive as exc:
        return _fail(X.INTEGRITY_FAILURE, "UNSAFE_ARCHIVE", str(exc)[:300])
    except W.WorkspaceError as exc:
        return _fail(X.PREFLIGHT_BLOCKED, "WORKSPACE_PREPARE_FAILED", str(exc)[:300])
    return _result(X.OK, "STAGE_VENV_" + summary["status"], "OK", summary,
                   note="Pass --stage-venv to runtime-check and stages-run (the Windows adapter: -StageVenv). Nothing was published.")


def cmd_stages_run(args) -> int:
    from . import stages as ST
    sd = Path(args.state_dir)
    try:
        S.parse_slot_id(args.slot)
        rules = ST.load_rules(Path(args.rules) if args.rules else None)
        ws = W.resolve(Path(args.workspace))
        seal = W.verify(ws)
        if not seal["ok"]:
            return _fail(X.INTEGRITY_FAILURE, seal["reason"], "workspace no longer matches its seal")
        plan = ST.build_plan(Path(args.repo), seal["commit"], rules) if not seal.get("synthetic") else ST.build_plan(Path(args.repo), "HEAD", rules)
    except ST.StageError as exc:
        return _fail(X.PREFLIGHT_BLOCKED, exc.code, exc.detail[:400])
    if plan.errors:
        return _fail(X.PREFLIGHT_BLOCKED, "PLAN_BLOCKED", f"{len(plan.errors)} unclassified/invalid step(s): {[e['code'] for e in plan.errors][:5]}")
    # Runtime readiness BEFORE the long copy/run: an unguarded import that this interpreter cannot satisfy fails deterministically, even in a
    # continue-on-error step, and would otherwise be counted as a passed run that silently lacks that step's output (host evidence: step 46 / defusedxml).
    from . import runtime_deps as RD
    venv = _stage_venv_arg(args)
    runtime_evidence: Optional[Dict[str, Any]] = None
    try:
        rt = RD.check_in_step_env(ws, _run_steps(plan), stage_venv=venv, declared_python=plan.job.declared_python)
        runtime_evidence = RD.evidence_summary(rt)
    except Exception as exc:                       # noqa: BLE001 - the scanner is an extra preflight; its own defect must not masquerade as a pipeline verdict
        rt = None
        runtime_evidence = {"schema": "cdb_runtime_evidence/1", "ok": None, "skipped": f"{type(exc).__name__}: {str(exc)[:160]}"}
        print(f"[runtime-check] skipped: {type(exc).__name__}: {str(exc)[:160]}", file=sys.stderr)
    if rt is not None:
        for d in rt["missing_degraded"]:
            print(f"[runtime-check] degraded: {d['module']} is absent; the importing script has a fallback ({d['step_count']} step(s))", file=sys.stderr)
        if not rt["ok"]:
            return _fail(X.PREFLIGHT_BLOCKED, RD.failure_reason(rt) or "RUNTIME_DEPENDENCY_MISSING", RD.failure_detail(rt)[:600])
    if args.mode == ST.MODE_FRESH and SlotLedger(sd).get(args.slot).get("status") != "COMMITTED":
        return _fail(X.PREFLIGHT_BLOCKED, "SLOT_NOT_COMMITTED", "fresh_baseline stages run only over a slot the ingest committed")
    sd.mkdir(parents=True, exist_ok=True)               # an observation may run before any state exists; nothing else is created here
    try:
        lease = Fence(sd).acquire(owner="stages-run")
    except LockedError:
        return _fail(X.LOCKED, "LOCKED", "another pipeline process owns the state directory")
    try:
        out = Path(args.out) if args.out else sd / "stage-runs" / f"{args.slot}-{utcnow().strftime('%Y%m%dT%H%M%SZ')}"
        try:
            with contextlib.redirect_stdout(sys.stderr):
                ev = ST.run_stages(plan, ws, out, state_dir=sd, slot=args.slot, mode=args.mode, authorization_ref=args.authorization_ref,
                                   authorization_file=Path(args.authorization_file) if args.authorization_file else None,
                                   timeout_scale=args.timeout_scale, budget_minutes=args.budget_minutes, stage_venv=venv, runtime=runtime_evidence)
        except ST.StageError as exc:
            hold = {"OBSERVATION_UNAUTHORIZED": X.POLICY_VIOLATION, "WORKSPACE_TAMPERED": X.INTEGRITY_FAILURE}.get(exc.code, X.PREFLIGHT_BLOCKED)
            return _fail(hold, exc.code, exc.detail[:400])
        ev["fence_token"] = lease.token
        summary = {"status": ev["status"], "mode": ev["mode"], "slot": ev["slot"], "counts": ev["counts"], "problems": ev["problems"][:10],
                   "failed_steps": [{"index": x["index"], "name": x["name"], "stage": x["stage"], "status": x["status"], "outcome_class": x["outcome_class"]}
                                    for x in ev["steps"] if x["disposition"] == "RUN" and x["outcome_class"] not in ("PASS", "APPROVED_SKIP")][:10],
                   "accounting": {"classes": ev["accounting"]["classes"], "reconciles": ev["accounting"]["reconciles"], "blocking_reasons": ev["accounting"]["blocking_reasons"],
                                  "unexecuted_stages": ev["accounting"]["unexecuted_stages"],
                                  "degraded_steps": [{"index": d["index"], "name": d["name"], "stage": d["stage"], "status": d["status"]} for d in ev["accounting"]["degraded"]][:20],
                                  "mandatory_failures": [{"index": d["index"], "name": d["name"], "class": d["mandatory"]["class"]} for d in ev["accounting"]["mandatory_failures"]]},
                   "observations": {"findings": ev["observations"].get("findings", [])[:20],
                                    "feed_newest_age_hours": (ev["observations"].get("feed") or {}).get("newest_age_hours"),
                                    "feed_within_24h": (ev["observations"].get("feed") or {}).get("within_24h"),
                                    "catalog_entries": (ev["observations"].get("report_catalog") or {}).get("entries"),
                                    "release_governance_state": (ev["observations"].get("release_governance") or {}).get("state"),
                                    "deployment_convergence": (ev["observations"].get("release_governance") or {}).get("deployment_convergence")},
                   "evidence_path": ev["evidence_path"], "evidence_sha256": ev["evidence_sha256"], "staging_path": ev["staging"]["path"],
                   "staging_files": ev["staging"]["files"], "protected_handoff_steps": ev["counts"]["handoff"], "duration_s": ev["duration_s"]}
        note = ("Stages 5-8 complete over the committed state generation. Nothing was published; pass the evidence to `build-candidate --stage-evidence`."
                if ev["status"] == "COMPLETE" and ev["mode"] == ST.MODE_FRESH else
                "Stale-baseline OBSERVATION: artifacts are for reviewers; no candidate built from them can ever be publishable."
                if ev["mode"] == ST.MODE_OBSERVATION else "Stages did not complete: nothing may be built from this run.")
        return _result(ev["exit_code"], ev["status"], "OK" if ev["status"] == "COMPLETE" else "BLOCKED", summary, note=note)
    finally:
        lease.release()


def cmd_verify_candidate(args) -> int:
    from . import candidate as C
    v = C.verify(Path(args.candidate))
    m = v.get("manifest") or {}
    code = X.OK if v["ok"] else X.INTEGRITY_FAILURE
    return _result(code, v["reason"], "OK" if v["ok"] else "BLOCKED", {"candidate_id": m.get("candidate_id"), "slot": m.get("slot"),
                                                                       "differences": v.get("differences", []), "publishable": m.get("publishable")})


def cmd_admit(args) -> int:
    from . import admission as A
    cfg = _setup(args)
    ws = W.resolve(Path(args.workspace)) if args.workspace else None
    with contextlib.redirect_stdout(sys.stderr):
        adm_cfg = dataclasses.replace(cfg.admission, node_executable=args.node) if args.node else cfg.admission
        dec = A.admit(Path(args.candidate), Path(args.state_dir), cfg=adm_cfg, workspace=ws, expect_slot=args.expect_slot, reserve=args.reserve)
    allow = dec["decision"] == "ALLOW"
    if allow and args.evidence_out:
        from .util import atomic_write_json
        atomic_write_json(Path(args.evidence_out), dec["evidence"])
    if args.evidence_out and not allow:
        Path(args.evidence_out).unlink(missing_ok=True)            # a stale evidence file from an earlier run must never look like this run's
    dec = {**dec, "evidence": ({"evidence_sha256": dec["evidence"]["evidence_sha256"], "valid_until": dec["evidence"]["valid_until"], "written_to": bool(args.evidence_out)}
                               if dec.get("evidence") else None)}
    return _result(X.OK if allow else X.ADMISSION_DENIED, "ADMITTED" if allow else "ADMISSION_DENIED", "ALLOW" if allow else "DENY", dec)


def cmd_verify_surfaces(args) -> int:
    from . import candidate as C
    from . import surfaces as SF
    now = _ts(args.now, "--now") or utcnow()
    v = C.verify(Path(args.candidate))
    if not v["ok"]:
        return _fail(X.INTEGRITY_FAILURE, f"CANDIDATE_INTEGRITY:{v['reason']}", "the candidate does not match its sealed manifest; its surfaces are not judged")
    with contextlib.redirect_stdout(sys.stderr):
        rep = SF.candidate_surfaces(Path(args.candidate), v["manifest"], now, surface_skew_s=float(args.surface_skew_seconds), index_skew_s=float(args.index_skew_seconds))
    code = X.OK if rep["ok"] else X.INTEGRITY_FAILURE
    return _result(code, "SURFACES_CONSISTENT" if rep["ok"] else "SURFACES_INCONSISTENT", _status(code),
                   {k: rep[k] for k in ("ok", "reasons", "reason_counts", "checks", "report_index", "generation", "serving")},
                   note="consistency of one generation's objects; the Worker's per-object serving verdict is `verify-serving`/`admit`")


def cmd_gateway_probe(args) -> int:
    from . import live_read as LR
    from .util import atomic_write_json
    kw = {"timeout": float(args.timeout_seconds)}
    obs = LR.probe(args.base_url or LR.DEFAULT_BASE_URL, **kw)
    atomic_write_json(Path(args.out), obs)
    counts: Dict[str, int] = {}
    for o in obs["observations"]:
        counts[str(o["http_status"])] = counts.get(str(o["http_status"]), 0) + 1
    return _result(X.OK, "GATEWAY_PROBED", "OK", {"routes": len(obs["observations"]), "status_counts": counts, "clock_skew_seconds": obs["clock_skew_seconds"], "observation_file": Path(args.out).name},
                   note="an observation was recorded; run `gateway-diagnose` to classify it. A 503 here is the thing being diagnosed, not an error of this command.")


def cmd_gateway_fetch_object(args) -> int:
    from . import live_read as LR
    from .util import atomic_write_json
    repo = Path(args.repo) if args.repo else Path(__file__).resolve().parents[2]
    meta = LR.fetch_object(Path(args.object_out), repo=repo, timeout=float(args.timeout_seconds))
    atomic_write_json(Path(args.meta_out), meta)
    ok = meta["state"] in ("present", "missing", "empty")          # missing/empty IS a finding; a failed read is not
    code = X.OK if ok else X.PREFLIGHT_BLOCKED
    return _result(code, "OBJECT_" + meta["state"].upper() if ok else "OBJECT_FETCH_FAILED", _status(code),
                   {k: meta.get(k) for k in ("state", "reason", "missing_names", "content_length", "last_modified", "bucket_binding")},
                   note="the object copy is a private working file: delete it after `gateway-diagnose`. No credential value was read into this output.")


def cmd_gateway_diagnose(args) -> int:
    from . import diagnose as DG
    from .util import atomic_write_json, strict_load
    now = _ts(args.now, "--now") or utcnow()

    def load(path: Optional[str]):
        if not path:
            return None
        try:
            return strict_load(Path(path))
        except (OSError, ValueError):
            return {}                                              # an unreadable input is reported as invalid by the sanitiser, never trusted
    meta = load(args.object_meta)
    state = meta.get("state") if isinstance(meta, dict) else None
    with contextlib.redirect_stdout(sys.stderr):
        rec = DG.diagnose(now=now, observations=load(args.observation), object_file=Path(args.object_file) if args.object_file else None,
                          object_state=state if state in DG.OBJECT_STATES else None, object_meta=meta, deployed_commit=args.deployed_commit,
                          parity_repo=Path(args.parity_repo) if args.parity_repo else None, state_dir=Path(args.state_dir) if args.state_dir else None, node=args.node,
                          synthetic_inputs=bool(args.synthetic_inputs or args.now))
    if args.out:
        atomic_write_json(Path(args.out), rec)
    return _result(X.OK, "DIAGNOSTIC_RECEIPT", "OK", {"root_cause": rec["root_cause"]["status"], "candidate_family": rec["root_cause"]["candidate_family"], "missing_or_failed": rec["root_cause"]["missing_or_failed"],
                                                      "receipt_written": bool(args.out)}, receipt=rec,
                   note="a receipt describes evidence. It recovers nothing and authorizes nothing; NOT_CONFIRMED means the live root cause is not established.")


def cmd_verify_admission(args) -> int:
    from . import admission as A
    from . import evidence as E
    from .util import strict_load
    cfg = _setup(args)
    ws = W.resolve(Path(args.workspace)) if args.workspace else None
    ev_path = Path(args.evidence)
    try:
        if ev_path.stat().st_size > E.MAX_EVIDENCE_BYTES:
            raise ValueError("evidence file too large")
        evidence = strict_load(ev_path)
    except (OSError, ValueError):
        evidence = None                                              # an unreadable file is simply not evidence: verification fails closed on it
    with contextlib.redirect_stdout(sys.stderr):
        adm_cfg = dataclasses.replace(cfg.admission, node_executable=args.node) if args.node else cfg.admission
        rep = A.verify_admission(Path(args.candidate), Path(args.state_dir), evidence, args.reservation, expect_worker_commit=args.expect_worker_commit,
                                 parity_repo=Path(args.parity_repo) if args.parity_repo else None, cfg=adm_cfg, workspace=ws, mark=not args.no_mark)
    ok = rep["decision"] == "VALID"
    return _result(X.OK if ok else X.ADMISSION_DENIED, "ADMISSION_VERIFIED" if ok else "ADMISSION_VERIFICATION_FAILED", rep["decision"], rep,
                   note="VALID means the gateway evidence holds right now. It does NOT authorize publication; the protected publication authorization is still required.")


def cmd_admission_confirm(args) -> int:
    from . import admission as A
    res = A.confirm(Path(args.state_dir), args.reservation, args.outcome, detail=args.detail)
    if not res["ok"]:
        return _result(X.ADMISSION_DENIED, res["reason"], "BLOCKED", res)
    if args.outcome == "PUBLISHED" and res.get("warnings"):          # recorded truthfully, but a customer-visible write skipped the publication-time gate: HOLD
        return _result(X.ADMISSION_DENIED, res["warnings"][0], "RECORDED_WITH_VIOLATION", res)
    return _result(X.PARTIAL_PUBLICATION if args.outcome == "PARTIAL" else X.OK, res["reason"], res["reason"], res)


def cmd_verify_receipt(args) -> int:
    from local_factory import receipts as RC
    stdout_text = None
    if args.stdout_file:
        try:
            stdout_text = Path(args.stdout_file).read_text(encoding="utf-8-sig")
        except OSError:
            stdout_text = ""
    v = RC.verify_adapter_receipt(Path(args.receipt), args.exit_code, stdout_text=stdout_text, require_stdout=stdout_text is not None,
                                  not_before=_ts(args.not_before, "--not-before"), expected_adapter_sha256=args.adapter_sha256,
                                  accepted_exit_codes=tuple(args.accept or (RC.PREPARED_EXIT,)), require_candidate=not args.no_candidate)
    return _result(X.OK if v.ok else X.INTEGRITY_FAILURE, v.code, "OK" if v.ok else "BLOCKED", v.as_dict(),
                   note="A failed receipt means the outcome cannot be trusted: do not treat the run as a production cycle and do not retry automatically.")


def cmd_publication_plan(args) -> int:
    from . import publication as PUB
    try:
        plan = PUB.build_plan(Path(args.candidate), Path(args.repo), Path(args.work_dir) / f"root-{Path(args.candidate).name}", python=args.python)
    except PUB.PublicationRefused as exc:
        return _fail(exc.exit_code, exc.code, exc.detail)
    if args.plan_out:
        from .util import atomic_write_json
        atomic_write_json(Path(args.plan_out), plan)
    by_stage: Dict[str, Dict[str, int]] = {}
    for o in plan["objects"]:
        s = by_stage.setdefault(o["stage"], {"objects": 0, "bytes": 0})
        s["objects"] += 1
        s["bytes"] += o["bytes"]
    summary = {k: plan[k] for k in ("candidate_id", "slot", "manifest_sha256", "plan_sha256", "object_count", "bytes", "paid_final_sync", "unmapped_count", "stages", "root", "expires_at")}
    summary["by_stage"] = by_stage
    return _result(X.OK, "PUBLICATION_PLAN_READY", "OK", summary, writes_production=False,
                   note="The plan is evidence, not authority. A transaction-specific protected grant bound to plan_sha256 is still required before any write.")


def cmd_publication_run(args) -> int:
    import dataclasses as _dc
    from . import evidence as E
    from . import publication as PUB
    from .util import strict_load
    cfg = _setup(args)
    if args.prepared_receipt_dir:
        if args.candidate or args.evidence or args.reservation:
            return _fail(X.USAGE, "USAGE", "--prepared-receipt-dir replaces --candidate/--evidence/--reservation; give one form only")
        try:
            prepared = PUB.resolve_prepared(Path(args.prepared_receipt_dir))
        except PUB.PublicationRefused as exc:
            return _fail(exc.exit_code, exc.code, exc.detail)
        args.candidate, args.evidence, args.reservation = prepared["candidate"], prepared["evidence_path"], prepared["reservation_id"]
        if not args.workspace and prepared.get("workspace"):
            args.workspace = prepared["workspace"]
    elif not (args.candidate and args.evidence and args.reservation):
        return _fail(X.USAGE, "USAGE", "give --candidate, --evidence and --reservation, or --prepared-receipt-dir")
    ev_path = Path(args.evidence)
    try:
        if ev_path.stat().st_size > E.MAX_EVIDENCE_BYTES:
            raise ValueError("evidence file too large")
        evidence = strict_load(ev_path)
    except (OSError, ValueError):
        evidence = None
    ws = W.resolve(Path(args.workspace)) if args.workspace else None
    adm_cfg = _dc.replace(cfg.admission, node_executable=args.node) if args.node else cfg.admission
    with contextlib.redirect_stdout(sys.stderr):
        rec = PUB.run_transaction(Path(args.candidate), Path(args.repo), Path(args.state_dir), Path(args.work_dir), evidence, reservation_id=args.reservation,
                                  grant_path=Path(args.grant) if args.grant else None, grant_dir=Path(args.grant_dir), worker_commit=args.expect_worker_commit, python=args.python,
                                  workspace=ws, dry_run=args.dry_run, adm_cfg=adm_cfg, parity_repo=Path(args.parity_repo) if args.parity_repo else None,
                                  wait_grant_s=args.wait_grant_seconds)
    code = int(rec["exit_code"])
    doc = {"schema": "cdb_cli_result/1", "exit_code": code, "exit_name": X.NAMES.get(code, "UNKNOWN"), "reason": rec["reason"], "status": rec["state"],
           "published": False, "production_writes_completed": bool(rec.get("published")), "customer_verified": False,
           "summary": {k: rec.get(k) for k in ("candidate_id", "slot", "plan_sha256", "object_count", "bytes", "grant_id", "admission", "stages", "writes_started",
                                               "reservation_confirmation", "receipt_path", "detail", "dry_run")},
           "next": "PUBLISHED is recorded only by the existing reconciliation after cache invalidation and paid-customer fetch-back; this command never does it."}
    _emit(doc)
    return code


def cmd_admission_resolve(args) -> int:
    from . import admission as A
    if args.action != "reset_clock_floor" and not args.slot:
        return _fail(X.USAGE, "USAGE", "--slot is required for unblock and release")
    res = A.resolve_slot(Path(args.state_dir), args.slot or "-", action=args.action)
    return _result(X.OK if res["ok"] else X.LOCKED, res["reason"], "OK" if res["ok"] else "BLOCKED", res)


def cmd_verify_published(args) -> int:
    from . import verify as V
    from .util import atomic_write_json
    credential = None
    if args.credential_env:
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{2,63}", args.credential_env):
            return _fail(X.USAGE, "CREDENTIAL_ENV_NAME_INVALID", "--credential-env takes the NAME of an environment variable (upper case letters, digits, underscore)")
        credential = os.environ.get(args.credential_env, "").strip() or None
        if credential is None:
            return _fail(X.PREFLIGHT_BLOCKED, "CREDENTIAL_ENV_EMPTY", f"environment variable {args.credential_env} is not set or empty (nothing was fetched)")
    vcfg = V.VerifyConfig(base_url=args.base_url, max_files=args.max_files, attempts=args.attempts, wait_s=args.wait_s,
                          allowed_hosts=(urllib_host(args.base_url),), credential=credential)
    with contextlib.redirect_stdout(sys.stderr):
        res = V.verify_published(Path(args.candidate), vcfg)
    if args.evidence_out:
        atomic_write_json(Path(args.evidence_out), res)
    code = {"VERIFIED": X.OK, "PARTIAL": X.PARTIAL_PUBLICATION}.get(res["status"], X.VERIFICATION_FAILED)
    summary = {k: res.get(k) for k in ("candidate_id", "slot", "checked", "total_files", "matched", "base_host", "reason", "identity")}
    summary["unmatched"] = [{"path": f["path"], "status": f["status"], "http": f["http"]} for f in res["files"] if f["status"] not in V.OK_STATUSES][:20]
    return _result(code, res["status"], res["status"], summary, note=res.get("note", ""))


def urllib_host(url: str) -> str:
    import urllib.parse
    host = urllib.parse.urlsplit(url).hostname
    if not host:
        raise ValueError(f"--base-url has no host: {url!r}")
    return host


def cmd_finops_request(args) -> int:
    from . import finops_read as F
    plan = strict_load(Path(args.plan))
    _gate, policy = F.load_policy(Path(args.repo))
    try:
        doc = F.build_request(plan, policy)
    except F.FinopsError as exc:
        return _fail(X.USAGE, "INVALID_PLAN", str(exc)[:600])
    _emit(doc)
    return X.OK


def cmd_finops_evaluate(args) -> int:
    from . import finops_read as F
    now = _ts(args.now, "--now") or utcnow()
    plan = strict_load(Path(args.plan))
    record = strict_load(Path(args.evidence))
    digests = {Path(p).name: sha256_file(Path(p)) for p in args.artifact}
    doc = F.evaluate(plan, record, repo_root=Path(args.repo), now=now, current_generation_utc=args.current_generation, artifact_digests=digests)
    _emit(doc)
    return {F.ALLOW: X.OK, F.INSUFFICIENT: X.PREFLIGHT_BLOCKED, F.DENY: X.ADMISSION_DENIED, F.INVALID_PLAN: X.USAGE}[doc["decision"]]


def cmd_registry(args) -> int:
    from . import registry as R
    from .util import atomic_write_bytes, atomic_write_json
    doc = R.build(Path(args.repo))
    matrix = R.render_matrix(doc)
    problems = list(doc["problems"])
    if args.out:
        atomic_write_json(Path(args.out), doc)
    if args.matrix_out:
        atomic_write_bytes(Path(args.matrix_out), matrix.encode("utf-8"))
    if args.check_matrix:
        committed = Path(args.check_matrix)
        if not committed.is_file() or committed.read_bytes() != matrix.encode("utf-8"):
            problems.append(f"{args.check_matrix}: coverage matrix is missing or differs from the generated one (regenerate with --matrix-out)")
    _emit({"schema": "cdb_registry_check/1", "ok": not problems, "problems": problems, "workflow_files": doc["workflow_files"],
           "coverage": doc["coverage"], "summary": doc["summary"], "customer_critical": doc["customer_critical"],
           "workflow_set_sha256": doc["workflow_set_sha256"], "curated_sha256": doc["curated_sha256"], "published": False})
    return X.OK if not problems else X.PREFLIGHT_BLOCKED


def _pairs(items: List[str], flag: str, digest: bool = False) -> Dict[str, str]:
    from . import reconcile as RC
    out: Dict[str, str] = {}
    for it in items:
        name, sep, val = it.partition("=")
        if not sep or not name or not val or name in out:
            raise ValueError(f"{flag}: expected a unique NAME=VALUE, got {it!r}")
        out[name] = RC.normalize_sha256(val, name) if digest else val       # a malformed digest is a usage error, never a comparison
    return out


def _hint_code(hint: str, require: bool = False) -> int:
    if hint == "NOT_CERTIFIED":
        return X.INTEGRITY_FAILURE if require else X.PREPARED_NOT_PUBLISHED      # valid evidence, but never a certification
    return {"OK": X.OK, "POLICY_VIOLATION": X.POLICY_VIOLATION}.get(hint, X.INTEGRITY_FAILURE)


def _status(code: int) -> str:
    return "OK" if code == X.OK else ("NOT_CERTIFIED" if code == X.PREPARED_NOT_PUBLISHED else "BLOCKED")


def _load_bound(path: str):
    """strict JSON load plus the SHA-256 of the exact bytes read (the library compares it with the expectation)."""
    from .util import sha256_file
    pth = Path(path)
    return strict_load(pth), sha256_file(pth)


def cmd_reconcile_archive(args) -> int:
    from . import reconcile as RC
    from .util import atomic_write_json
    try:
        expect = _pairs(args.expect_sha256, "--expect-sha256", digest=True)
        now = _ts(args.now, "--now") or utcnow()
        ct = RC.load_contract(Path(args.repo))
        canon, h1 = _load_bound(args.canonical)
        raw, h2 = _load_bound(args.raw_manifest)
        reg, h3 = _load_bound(args.retention_registry)
        archives, observed = [], {"canonical": h1, "raw-manifest": h2, "retention-registry": h3}
        for a in args.archive:
            doc, dg = _load_bound(a)
            archives.append((Path(a).name, doc)); observed[f"archive:{Path(a).name}"] = dg
        inputs = {"canonical_sha256": h1, "raw_manifest_sha256": h2, "retention_registry_sha256": h3,
                  "archive_sha256": {k.split(":", 1)[1]: v for k, v in observed.items() if k.startswith("archive:")}}
        rep = RC.reconcile(canon, raw, reg, contract=ct, now=now, archive_docs=archives, expected_sha256=expect, observed_sha256=observed,
                           allow_fields=args.allow_field, inputs=inputs)
    except (RC.ReconcileError, ValueError, OSError) as exc:
        return _fail(X.USAGE, "RECONCILE_INPUT_INVALID", str(exc))
    if args.out:
        atomic_write_json(Path(args.out), rep)
    code = _hint_code(rep["exit_hint"], args.require_certification)
    summary = {k: rep[k] for k in ("verdict", "certified", "certification_blockers", "payload_fully_proven", "canonical_records", "raw_manifest_records",
                                   "retention_registry_entries", "provenance_counts", "rejected_count", "reject_reason_counts", "input_rejects",
                                   "enrichment_differences", "unclassified_differences", "unclassified_record_count")}
    summary["retention_bound_only"] = {k: rep["retention_bound_only"][k] for k in ("count", "payload_integrity", "ids_sha256")}
    summary["input_hashes"] = [{"name": e["name"], "status": e["status"]} for e in rep["input_hashes"]]
    return _result(code, rep["verdict"], _status(code), summary, inputs=inputs, contract=rep["contract"],
                   note="retention metadata is not proof of archived payload integrity" if rep["retention_bound_only"]["count"] else "")


def cmd_commercial_baseline(args) -> int:
    from . import commercial_baseline as CB
    from .util import atomic_write_json
    if bool(args.tree) == bool(args.commit):
        return _fail(X.USAGE, "USAGE", "give exactly one of --tree or --commit")
    try:
        rep = CB.check_tree(Path(args.tree), require_all=args.require_all) if args.tree else CB.check_commit(Path(args.repo), args.commit, require_all=True)
    except (ValueError, OSError) as exc:
        return _fail(X.USAGE, "BASELINE_INPUT_INVALID", str(exc))
    if args.out:
        atomic_write_json(Path(args.out), rep)
    code = X.OK if rep["ok"] else X.POLICY_VIOLATION
    return _result(code, "R10_BASELINE_INTACT" if rep["ok"] else "COMMERCIAL_BASELINE_REGRESSION", "OK" if rep["ok"] else "BLOCKED",
                   {"release": rep["release"], "ok": rep["ok"], "violations": rep["violations"], "regressed": rep["regressed"], "absent": rep["absent"],
                    "checked": rep["checked"], "source": rep["source"], "require_all": rep["require_all"]}, note=rep["note"])


def cmd_verify_serving(args) -> int:
    from . import reconcile as RC
    from . import serving as SV
    from . import verify as V
    from .util import atomic_write_json, sha256_file
    try:
        expect = _pairs(args.expect_sha256, "--expect-sha256", digest=True)
        files = _pairs(args.surface, "--surface")
        now = _ts(args.now, "--now") or utcnow()
        binding = None
        if args.candidate:
            cb = V.candidate_expected_hashes(Path(args.candidate), _pairs(args.surface_path, "--surface-path"))
            if not cb["ok"]:
                return _fail(X.INTEGRITY_FAILURE, cb["reason"], "the candidate cannot bind the served objects")
            for n, h in cb["hashes"].items():
                if n in expect and expect[n] != h:
                    return _fail(X.USAGE, "EXPECTATION_CONFLICT", f"--expect-sha256 {n} differs from the candidate manifest")
                expect[n] = h
            binding = {"candidate_id": cb["candidate_id"], "slot": cb["slot"]}
        ct = RC.load_contract(Path(args.repo))
        canon = strict_load(Path(args.canonical))
        docs = {n: strict_load(Path(f)) for n, f in files.items()}
        observed = {n: sha256_file(Path(f)) for n, f in files.items()}
        observed["canonical"] = sha256_file(Path(args.canonical))
        gateway = None
        if not args.no_gateway_check:
            from . import gateway_gate as GG
            gfiles = {n: Path(f) for n, f in files.items() if n in GG.ROLES and n != "canonical"}
            gateway = GG.evaluate(gfiles, now=now, node=args.node) if gfiles else None            # no served surface => no Worker evidence (blocker, not a pass)
        rep = SV.verify_serving(canon, docs, contract=ct, now=now, expected_sha256=expect, observed_sha256=observed, top_n=args.top_n,
                                max_skew_s=args.max_skew_s, binding=binding, gateway=gateway)
    except (RC.ReconcileError, ValueError, OSError) as exc:
        return _fail(X.USAGE, "SERVING_INPUT_INVALID", str(exc))
    if args.out:
        atomic_write_json(Path(args.out), rep)
    code = _hint_code(rep["exit_hint"], args.require_certification)
    summary = {"verdict": rep["verdict"], "certified": rep["certified"], "certification_blockers": rep["certification_blockers"],
               "missing_surfaces": rep["missing_surfaces"], "canonical_records": rep["canonical_records"], "bytes_fully_bound": rep["bytes_fully_bound"],
               "generation": rep["generation"], "reject_codes": rep["reject_codes"],
               "hashes": [{"name": h["name"], "status": h["status"]} for h in rep["hashes"]],
               "gateway": {"evaluated": rep["gateway"]["evaluated"], "unavailable_reason": rep["gateway"]["unavailable_reason"]},
               "surfaces": [{"name": s["name"], "records": s["records"], "ok": s["ok"], "reason_counts": s["reason_counts"],
                             **({"worker_http_status": s["gateway"]["http_status"], "worker_reason": s["gateway"]["reason"]} if "gateway" in s else {})} for s in rep["surfaces"]]}
    return _result(code, rep["verdict"], _status(code), summary, note=rep["note"])


def cmd_funnel(args) -> int:
    from . import diversity as DV
    from . import funnel as FU
    from .util import atomic_write_json, sha256_file, strict_load
    repo = Path(args.repo)
    now = _ts(args.now, "--now") or utcnow()
    inputs: Dict[str, Any] = {}

    def load(path: Optional[str], default_rel: Optional[str], name: str, required: bool):
        pth = Path(path) if path else (repo / default_rel if default_rel else None)
        if pth is None or not pth.is_file():
            if required or path:
                raise FileNotFoundError(f"{name}: {pth} not found")
            return None
        inputs[name] = {"path": str(pth), "sha256": sha256_file(pth)}
        return strict_load(pth)
    try:
        manifest = load(args.manifest, "data/stix/feed_manifest.json", "manifest", True)
        feed = load(args.feed, "api/feed.json", "feed", False)
        catalog = load(args.catalog, "api/reports/index.json", "catalog", False)
        collect_doc = load(args.collect_evidence, None, "collect_evidence", False)
        eng = FU.Engines.from_repo(repo)
        rep = FU.build_from_documents(manifest, eng, now=now, thresholds=DV.load_thresholds(repo), feed_doc=feed, catalog_doc=catalog, collect_doc=collect_doc,
                                      record_freshness_hours=args.record_freshness_hours, inputs=inputs)
    except (OSError, ValueError, ImportError, AttributeError, KeyError) as exc:
        return _fail(X.USAGE, "FUNNEL_INPUT_INVALID", f"{type(exc).__name__}: {str(exc)[:300]}")
    if args.out:
        atomic_write_json(Path(args.out), rep)
    sufficient = rep["deficit"]["sufficient"]
    summary = {"stages": [{k: st.get(k) for k in ("stage", "name", "count")} for st in rep["stages"]], "withheld": {k: rep["withheld"][k] for k in ("total", "by_production_reason_code", "by_first_failed_stage")},
               "reconciliation": rep["reconciliation"], "freshness": {k: rep["freshness"][k] for k in ("newest_published_at", "newest_eligible_published_at", "eligible_in_last_6h", "eligible_in_last_24h")},
               "diversity": {k: {"status": v["status"], "violations": v["violations"], "unique_sources": v["metrics"]["unique_sources"], "max_share_pct": v["metrics"]["max_share_pct"],
                                 "entropy_bits": v["metrics"]["entropy_bits"]} for k, v in rep["diversity"].items() if isinstance(v, dict) and "metrics" in v},
               "deficit": rep["deficit"], "report": args.out or ""}
    code = X.COLLECTION_BLOCKED if (args.require_sufficient and not sufficient) else X.OK
    return _result(code, "FUNNEL_SUFFICIENT" if sufficient else "FUNNEL_DEFICIT", "OK" if code == X.OK else "BLOCKED", summary, inputs=inputs)


def cmd_handoff_matrix(args) -> int:
    from . import handoff as HM
    from .util import atomic_write_json
    try:
        doc = HM.build(HM.Inputs(workspace=args.workspace, state_dir=args.state_dir, slot=args.slot, ingest_evidence=args.ingest_evidence, stage_evidence=args.stage_evidence,
                                 candidate=args.candidate, admission_evidence=args.admission_evidence, protected_inspection=args.protected_inspection,
                                 now=_ts(args.now, "--now") or utcnow()))
    except (OSError, ValueError) as exc:
        return _fail(X.USAGE, "HANDOFF_INPUT_INVALID", f"{type(exc).__name__}: {str(exc)[:300]}")
    if args.out:
        atomic_write_json(Path(args.out), doc)
    summary = {"ready_for_protected_admission": doc["ready_for_protected_admission"], "ready_for_publication": doc["ready_for_publication"], "counts": doc["counts"],
               "portable_blockers": doc["portable_blockers"], "next_actions_now": doc["next_actions_now"], "matrix_sha256": doc["matrix_sha256"], "report": args.out or "",
               "rows": [{"id": r["id"], "owner": r["authorized_owner"], "basis": r["basis"], "availability": r["current_availability"]["status"], "blocked_by": r["blocked_by"]} for r in doc["rows"]]}
    code = X.PREFLIGHT_BLOCKED if (args.require_ready and not doc["ready_for_protected_admission"]) else X.OK
    return _result(code, "HANDOFF_READY" if doc["ready_for_protected_admission"] else "HANDOFF_INCOMPLETE", "OK" if code == X.OK else "BLOCKED", summary)


def _hold_result(res: Dict[str, Any]) -> int:
    reason = res.get("reason", "UNKNOWN")
    if res.get("ok"):
        return _result(X.OK, reason, "OK", res)
    code = {"HOLD_TAMPERED": X.INTEGRITY_FAILURE, "JOURNAL_TAMPERED": X.INTEGRITY_FAILURE, "HOLDS_BUSY": X.LOCKED, "HOLD_ALREADY_ACTIVE": X.LOCKED,
            "CONFIRMATION_MISMATCH": X.USAGE, "EVIDENCE_REQUIRED": X.USAGE}.get(reason, X.PREFLIGHT_BLOCKED)
    return _result(code, reason, "BLOCKED", res)


def cmd_hold_record(args) -> int:
    from . import holds as H
    try:
        res = H.record(Path(args.state_dir), run_id=args.run_id, step=args.step, exit_code=args.exit_code, slot=args.slot, commit=args.commit,
                       result_json=args.result_json, stderr_log=args.stderr_log, extra_evidence=args.evidence)
    except H.HoldError as exc:
        return _hold_result({"ok": False, "reason": exc.code, "detail": exc.detail})
    return _hold_result(res)


def cmd_hold_status(args) -> int:
    from . import holds as H
    doc = H.report(Path(args.state_dir), now=_ts(args.now, "--now") or utcnow())
    return _result(X.OK, doc["verdict"], "OK", doc)


def cmd_hold_recover(args) -> int:
    from . import holds as H
    return _hold_result(H.recover(Path(args.state_dir), now=_ts(args.now, "--now") or utcnow(), dry_run=args.dry_run))


def cmd_hold_resolve(args) -> int:
    from . import holds as H
    return _hold_result(H.resolve(Path(args.state_dir), hold_id=args.hold_id, confirm_hold_id=args.confirm_hold_id, operator=args.operator, evidence_file=args.evidence,
                                  note=args.note, receipt_file=args.receipt, now=_ts(args.now, "--now") or utcnow()))


def cmd_hold_ledger(args) -> int:
    from . import hold_reconcile as HR
    doc = HR.ledger(Path(args.state_dir), now=_ts(args.now, "--now") or utcnow())
    code = X.OK if doc["ok"] else X.INTEGRITY_FAILURE if doc["tampered"] else X.PREFLIGHT_BLOCKED
    return _result(code, doc["verdict"], "OK" if doc["ok"] else "BLOCKED", doc)


def cmd_hold_reconcile(args) -> int:
    from . import hold_reconcile as HR
    now = _ts(args.now, "--now") or utcnow()
    if not args.apply:
        return _hold_result(HR.assess(Path(args.state_dir), hold_id=args.hold_id, hold_file=args.hold_file, evidence_file=args.evidence, search_dirs=args.search,
                                      stage_evidence=args.stage_evidence, now=now))
    return _hold_result(HR.reconcile(Path(args.state_dir), hold_id=args.hold_id, confirm_hold_id=args.confirm_hold_id, hold_file=args.hold_file, operator=args.operator,
                                     evidence_file=args.evidence, note=args.note, receipt_file=args.receipt, stage_evidence=args.stage_evidence, now=now))


def cmd_exit_codes(_args) -> int:
    _emit({"schema": "cdb_exit_codes/1", "codes": {str(v): k for v, k in sorted(X.NAMES.items())}, "hold_codes": list(X.HOLD_CODES)})
    return X.OK


def _read_json_arg(path: str) -> Any:
    try:
        return strict_load(Path(path))
    except (OSError, ValueError):
        return None


def cmd_writer_status(args) -> int:
    from . import recovery_gate as RG
    doc = RG.writer_status(Path(args.state_dir), now=_ts(args.now, "--now") or utcnow(), production_generated_at=args.production_generated_at, production_evidence=args.production_evidence)
    return _result(X.OK, doc["verdict"], "OK", doc)


def cmd_admission_status(args) -> int:
    from . import recovery_gate as RG
    doc = RG.admission_status(Path(args.state_dir), args.reservation, candidate_id=args.candidate_id, now=_ts(args.now, "--now") or utcnow())
    return _result(X.OK, doc["state"], "OK", doc)


def cmd_handoff_bind(args) -> int:
    from . import recovery_gate as RG
    from .util import atomic_write_json
    adapter = _read_json_arg(args.adapter_result)
    cand = (adapter.get("candidate") or {}) if isinstance(adapter, dict) else {}
    adm = (adapter.get("admission") or {}) if isinstance(adapter, dict) else {}
    status = RG.admission_status(Path(args.state_dir), str(adm.get("reservation") or ""), candidate_id=cand.get("id"), now=_ts(args.now, "--now") or utcnow())
    doc = RG.bind_handoff(adapter, candidate_dir=Path(str(cand.get("path") or "")), status=status, commit=args.commit, preflight_slot=args.preflight_slot,
                          now=_ts(args.now, "--now") or utcnow(), min_window_minutes=args.min_window_minutes)
    doc["reservation_status"] = {k: v for k, v in status.items() if k not in ("schema",)}
    if args.out:
        atomic_write_json(Path(args.out), doc)
    code = X.OK if doc["ok"] else X.PREFLIGHT_BLOCKED
    return _result(code, "HANDOFF_BOUND" if doc["ok"] else "HANDOFF_BINDING_FAILED", "OK" if doc["ok"] else "BLOCKED", doc)


def cmd_deployment_parity(args) -> int:
    from . import recovery_gate as RG
    doc = RG.deployment_parity(Path(args.repo), args.expect_worker_commit)
    return _result(X.OK if doc["ok"] else X.PREFLIGHT_BLOCKED, "DEPLOYMENT_PARITY_HOLDS" if doc["ok"] else "DEPLOYMENT_PARITY_NOT_ESTABLISHED", "OK" if doc["ok"] else "BLOCKED", doc)


def cmd_git_readiness(args) -> int:
    from . import recovery_gate as RG
    rep = RG.git_readiness(Path(args.repo), args.commit, exclude=tuple(args.exclude), max_objects=args.max_objects,
                           status_timeout=getattr(args, "status_timeout_seconds", None))
    if args.materialize and rep.get("objects", {}).get("checked") and rep["objects"]["needed_oids"]:
        m = RG.materialize(Path(args.repo), rep["objects"]["needed_oids"], batch=args.batch, max_objects=args.max_objects)
        rep["materialize"] = m
        if m["ok"]:
            after = RG.git_readiness(Path(args.repo), args.commit, exclude=tuple(args.exclude), max_objects=args.max_objects)
            rep["after"] = {k: after.get(k) for k in ("ok", "reasons")}
            rep["after"]["missing_needed"] = after.get("objects", {}).get("missing_needed")
            rep["ok"] = after["ok"]
            rep["reasons"] = after["reasons"]
        else:
            rep["ok"] = False
            rep["reasons"] = list(rep["reasons"]) + [m.get("reason", "RETRIEVAL_FAILED")]
    rep.get("objects", {}).pop("needed_oids", None)               # the summary never carries tens of thousands of ids; the counts are the evidence
    code = X.OK if rep["ok"] else X.PREFLIGHT_BLOCKED
    return _result(code, "GIT_READY" if rep["ok"] else "GIT_NOT_READY", "OK" if rep["ok"] else "BLOCKED", rep)


COMMANDS = {"ingest": cmd_ingest, "nvd-recover": cmd_nvd, "status": cmd_status, "rollback-state": cmd_rollback, "slot": cmd_slot,
            "selftest": cmd_selftest, "exit-codes": cmd_exit_codes,
            "prepare-workspace": cmd_prepare_workspace, "verify-workspace": cmd_verify_workspace, "build-candidate": cmd_build_candidate,
            "verify-candidate": cmd_verify_candidate, "admit": cmd_admit, "verify-surfaces": cmd_verify_surfaces, "gateway-probe": cmd_gateway_probe, "gateway-fetch-object": cmd_gateway_fetch_object, "gateway-diagnose": cmd_gateway_diagnose, "verify-admission": cmd_verify_admission, "admission-confirm": cmd_admission_confirm,
            "admission-resolve": cmd_admission_resolve, "verify-published": cmd_verify_published,
            "stages-plan": cmd_stages_plan, "runtime-check": cmd_runtime_check, "stage-venv": cmd_stage_venv, "stages-run": cmd_stages_run, "finops-request": cmd_finops_request, "finops-evaluate": cmd_finops_evaluate, "registry": cmd_registry,
            "reconcile-archive": cmd_reconcile_archive, "verify-serving": cmd_verify_serving, "commercial-baseline": cmd_commercial_baseline, "funnel": cmd_funnel,
            "handoff-matrix": cmd_handoff_matrix, "hold-record": cmd_hold_record, "hold-status": cmd_hold_status, "hold-recover": cmd_hold_recover,
            "hold-resolve": cmd_hold_resolve, "hold-ledger": cmd_hold_ledger, "hold-reconcile": cmd_hold_reconcile,
            "writer-status": cmd_writer_status, "admission-status": cmd_admission_status, "handoff-bind": cmd_handoff_bind, "git-readiness": cmd_git_readiness,
            "deployment-parity": cmd_deployment_parity,
            "verify-receipt": cmd_verify_receipt, "publication-plan": cmd_publication_plan, "publication-run": cmd_publication_run}


def main(argv: Optional[List[str]] = None) -> int:
    # Log lines say "...Z" (the repository's scripts format them `%Y-%m-%dT%H:%M:%SZ`), but Python's logging renders LOCAL time unless told otherwise: on an IST host a
    # log line read 15:21:30Z while the same minute's adapter run id read 09:52:47Z (5 h 30 min apart, found on the host 2026-12-09). Data timestamps were never affected
    # (they are tz-aware UTC); only the label of log text was wrong. One process-wide setting makes the label true for every logger in this process, including the in-process
    # ingestor. It changes no stdout document, no evidence and no timestamp that is stored.
    logging.Formatter.converter = time.gmtime
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:                              # argparse: 0 for --help/--version, 2 for usage errors
        return int(exc.code or 0) if isinstance(exc.code, int) else X.USAGE
    try:
        return COMMANDS[args.command](args)
    except ValueError as exc:                              # bad config / timestamps / slot: nothing was changed
        return _fail(X.USAGE, "USAGE", str(exc))
    except Exception as exc:                               # noqa: BLE001
        traceback.print_exc(file=sys.stderr)
        return _fail(X.INTERNAL, "INTERNAL", f"{type(exc).__name__}: {str(exc)[:300]}")


if __name__ == "__main__":
    raise SystemExit(main())
