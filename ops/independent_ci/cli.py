"""Command line: ``plan``, ``certify``, ``verify``, ``keygen``, ``note``, ``exit-codes``.

Contract (for schedulers and the protected runtime): stdout is exactly ONE JSON document, stderr carries logs, the process exit code is the
verdict (see ``exitcodes``). Every result carries ``published: false`` and nothing here ever contacts GitHub or posts a status check.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import attest, certify as certify_mod, exitcodes, gatedef
from .policy import PolicyError, load as load_policy

DEFAULT_POLICY = "config/independent_ci.json"
DEFAULT_TRUST = "config/independent_ci_trust.json"


def _runner_repo() -> Path:
    return Path(__file__).resolve().parents[2]


def _emit(doc: Dict[str, Any]) -> None:
    doc.setdefault("published", False)
    sys.stdout.write(json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def _policy(args: argparse.Namespace):
    path = Path(args.policy) if args.policy else (_runner_repo() / DEFAULT_POLICY)
    policy = load_policy(path if path.exists() else None)
    if getattr(args, "timeout_scale", None) is not None:
        policy.raw["limits"]["timeout_scale"] = args.timeout_scale
        from .policy import validate
        validate(policy.raw)
    return policy


def cmd_plan(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    plan = gatedef.build_plan(repo, _runner_repo(), candidate=args.candidate, base=args.base, event=args.event)
    gates = {}
    for name in plan.routing:
        if name in plan.gates:
            gd = plan.gates[name]
            kinds: Dict[str, int] = {}
            for j in gd.jobs:
                for s in j.steps:
                    kinds[s.kind] = kinds.get(s.kind, 0) + 1
            gates[name] = {"workflow": gd.workflow_path, "workflow_sha256": gd.workflow_sha256, "definition_changed": gd.definition_changed,
                           "jobs": [j.key for j in gd.jobs], "step_kinds": kinds}
    _emit({"candidate_commit": plan.candidate_commit, "target_baseline_commit": plan.base_commit, "event": plan.event,
           "changed_file_count": None if plan.changed_files is None else len(plan.changed_files), "router_fail_open": plan.router_fail_open,
           "router_config_source": plan.router_config_source, "required_gates": plan.required, "skipped_by_router": plan.skipped_by_router,
           "gate_definitions": gates, "gate_errors": plan.gate_errors})
    return exitcodes.OK


def cmd_certify(args: argparse.Namespace) -> int:
    key = args.signing_key or os.environ.get("CDB_CI_SIGNING_KEY_FILE")
    if not key and not args.no_sign:
        sys.stderr.write("independent_ci: no signing key (--signing-key / CDB_CI_SIGNING_KEY_FILE); the result will be UNSIGNED. "
                         "Pass --no-sign to acknowledge that.\n")
        return exitcodes.USAGE
    result = certify_mod.certify(repo=Path(args.repo).resolve(), runner_repo=_runner_repo(), candidate=args.candidate, base=args.base,
                                 out=Path(args.out), policy=_policy(args), event=args.event, gates=args.gate or None,
                                 signing_key=Path(key) if key and not args.no_sign else None,
                                 work_dir=Path(args.work_dir) if args.work_dir else None, keep_work=args.keep_work)
    _emit(result)
    return int(result["exit_code"])


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        envelope = json.loads(Path(args.attestation).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _emit({"status": "INVALID", "exit_code": exitcodes.ATTESTATION_INVALID, "problems": [f"cannot read attestation: {exc}"]})
        return exitcodes.ATTESTATION_INVALID
    if isinstance(envelope, dict) and envelope.get("signature") is None:
        _emit({"status": "INVALID", "exit_code": exitcodes.ATTESTATION_INVALID, "signature_valid": False, "key_trusted": False,
               "problems": ["attestation is UNSIGNED: it proves nothing about who ran it"]})
        return exitcodes.ATTESTATION_INVALID
    trust_path = Path(args.trust_file) if args.trust_file else _runner_repo() / DEFAULT_TRUST
    now = datetime.fromisoformat(args.now.replace("Z", "+00:00")) if args.now else datetime.now(timezone.utc)
    repo = Path(args.repo).resolve() if args.repo else None

    def recompute(payload: Dict[str, Any]) -> List[str]:
        if repo is None:
            return []
        s = payload.get("subject") or {}
        plan = gatedef.build_plan(repo, _runner_repo(), candidate=s.get("candidate_commit", ""), base=s.get("target_baseline_commit", ""),
                                  event=s.get("event", "pull_request"))
        problems: List[str] = []
        claimed = (payload.get("routing") or {}).get("required_gates")
        if sorted(plan.required) != sorted(claimed or []):
            problems.append(f"required gate set differs from the repository's routing: attested {claimed}, recomputed {plan.required}")
        if plan.router_config_sha256 != (payload.get("routing") or {}).get("config_sha256"):
            problems.append("routing config hash differs from the baseline's config/ci_gates.json")
        by_name = {g.get("name"): g for g in payload.get("gates", [])}
        for gate in plan.required:
            g, gd = by_name.get(gate), plan.gates.get(gate)
            if g is None:
                problems.append(f"required gate {gate} is absent from the attestation")
            elif gd is not None and g.get("workflow_sha256") != gd.workflow_sha256:
                problems.append(f"gate {gate}: attested workflow hash differs from the candidate commit's {gd.workflow_path}")
            elif (payload.get("aggregate") or {}).get("verdict") == "CERTIFIED" and g.get("status") != "PASSED":
                problems.append(f"gate {gate} is {g.get('status')} but the verdict says CERTIFIED")
        return problems

    try:
        result = attest.verify(envelope, trust=attest.TrustStore.load(trust_path), extra_trusted_public_keys=args.trusted_key or [], now=now,
                               expect={"commit": args.expect_commit or "", "base": args.expect_base or "", "tree": args.expect_tree or ""},
                               forbid_caveats=args.forbid_caveat or [], recompute=recompute if repo else None,
                               evidence_dir=Path(args.evidence_dir) if args.evidence_dir else None)
    except (attest.AttestError, gatedef.GateDefError) as exc:
        _emit({"status": "INVALID", "exit_code": exitcodes.ATTESTATION_INVALID, "problems": [str(exc)]})
        return exitcodes.ATTESTATION_INVALID
    doc = result.as_dict()
    doc["candidate_commit"] = ((envelope.get("payload") or {}).get("subject") or {}).get("candidate_commit")
    _emit(doc)
    return result.exit_code


def cmd_keygen(args: argparse.Namespace) -> int:
    info = attest.generate_key(Path(args.out))
    sys.stderr.write("independent_ci: private key written with mode 0600; keep it OFF the repository. Add ONLY the public half to "
                     f"{DEFAULT_TRUST} through a reviewed change.\n")
    _emit({"key_id": info["key_id"], "public_key": info["public_key"], "private_key_file": info["private_key_file"],
           "trust_entry": {"key_id": info["key_id"], "public_key": info["public_key"], "not_before": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                           "not_after": None, "revoked": False, "note": "set an owner label"}})
    return exitcodes.OK


def cmd_note(args: argparse.Namespace) -> int:
    env = json.loads(Path(args.attestation).read_text(encoding="utf-8"))
    p = env["payload"]
    s, agg = p["subject"], p["aggregate"]
    lines = [f"Independent CI certification (NOT a GitHub status check): {agg['verdict']}",
             f"- candidate commit: {s['candidate_commit']}", f"- target baseline: {s['target_baseline_commit']}",
             f"- attestation payload sha256: {env['payload_sha256']}", f"- signed: {'yes, key ' + env['signature']['key_id'] if env.get('signature') else 'NO (unsigned)'}",
             f"- gates: " + ", ".join(f"{g['name']}={g['status']}" for g in p["gates"]),
             f"- caveats: {', '.join(agg['caveats']) or 'none'}", f"- valid until: {p['valid_until']}",
             "Verify with: python3 ops/independent_ci/launch.py verify --attestation <file> --expect-commit <sha>"]
    _emit({"note_markdown": "\n".join(lines), "note_only": True})
    return exitcodes.OK


def cmd_codes(args: argparse.Namespace) -> int:
    _emit(exitcodes.describe())
    return exitcodes.OK


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="independent_ci", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--repo", default=".", help="git repository that holds the candidate and baseline commits (default: .)")
        p.add_argument("--candidate", required=True, help="candidate ref or sha (the change under test)")
        p.add_argument("--base", required=True, help="target baseline ref or sha (what the candidate would merge into)")
        p.add_argument("--event", default="pull_request", choices=["pull_request", "push"])

    p = sub.add_parser("plan", help="route the change and list the required gates and their definition hashes; runs nothing")
    common(p)
    p.set_defaults(fn=cmd_plan)

    p = sub.add_parser("certify", help="run the required gates on the exact candidate commit and write signed evidence")
    common(p)
    p.add_argument("--out", required=True, help="evidence directory (must be empty or absent; never overwritten)")
    p.add_argument("--gate", action="append", help="run only this gate (repeatable). A subset can never certify.")
    p.add_argument("--policy", help=f"policy file (default {DEFAULT_POLICY} if present)")
    p.add_argument("--signing-key", help="Ed25519 PEM private key (or env CDB_CI_SIGNING_KEY_FILE). Keep it outside the repository.")
    p.add_argument("--no-sign", action="store_true", help="produce UNSIGNED evidence (verify will reject it)")
    p.add_argument("--timeout-scale", type=float, help="multiply declared timeouts (1.0-3.0); recorded in the attestation")
    p.add_argument("--work-dir", help="scratch directory for the checkout and virtualenvs (default: a new temp dir; ~3.5 GB)")
    p.add_argument("--keep-work", action="store_true", help="keep the scratch directory for debugging")
    p.set_defaults(fn=cmd_certify)

    p = sub.add_parser("verify", help="verify an attestation: signature, trust, validity, subject, gate set, evidence digests")
    p.add_argument("--attestation", required=True)
    p.add_argument("--trust-file", help=f"trusted public keys (default {DEFAULT_TRUST}; ships empty = everything is UNTRUSTED)")
    p.add_argument("--trusted-key", action="append", help="base64 raw Ed25519 public key to trust for this call only")
    p.add_argument("--expect-commit")
    p.add_argument("--expect-base")
    p.add_argument("--expect-tree")
    p.add_argument("--repo", help="recompute the required gate set and gate definition hashes from this repository")
    p.add_argument("--evidence-dir", help="check evidence.json and every log/artifact digest in this directory")
    p.add_argument("--forbid-caveat", action="append", help="treat this caveat code (e.g. GATE_DEFINITION_MODIFIED) as invalid")
    p.add_argument("--now", help="ISO-8601 time to verify at (default: now)")
    p.set_defaults(fn=cmd_verify)

    p = sub.add_parser("keygen", help="create an Ed25519 signing key OUTSIDE the repository (mode 0600)")
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_keygen)

    p = sub.add_parser("note", help="render a review note from an attestation (text only; never posted anywhere)")
    p.add_argument("--attestation", required=True)
    p.set_defaults(fn=cmd_note)

    p = sub.add_parser("exit-codes", help="print the exit-code table")
    p.set_defaults(fn=cmd_codes)
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (PolicyError, gatedef.GateDefError) as exc:
        sys.stderr.write(f"independent_ci: {exc}\n")
        _emit({"error": str(exc), "exit_code": exitcodes.USAGE})
        return exitcodes.USAGE
    except attest.AttestError as exc:
        sys.stderr.write(f"independent_ci: {exc}\n")
        _emit({"error": str(exc), "exit_code": exitcodes.USAGE})
        return exitcodes.USAGE
    except Exception as exc:  # never a pass
        sys.stderr.write(f"independent_ci: internal error: {type(exc).__name__}: {exc}\n")
        _emit({"error": f"{type(exc).__name__}: {exc}", "exit_code": exitcodes.INTERNAL})
        return exitcodes.INTERNAL


if __name__ == "__main__":
    sys.exit(main())
