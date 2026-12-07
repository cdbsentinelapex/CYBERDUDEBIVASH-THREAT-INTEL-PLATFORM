"""Shared helpers for the independent-CI tests: a tiny real git repository with routable gates. No network, no GitHub."""
from __future__ import annotations

import json
import subprocess
import textwrap
from pathlib import Path
from typing import Dict, List, Optional

REPO = Path(__file__).resolve().parents[1]


def git(cwd: Path, *args: str) -> str:
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(cwd)}
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, env=env, check=True)
    return r.stdout.strip()


def workflow(name: str, steps: List[str], *, job: str = "gate", timeout: Optional[float] = None, extra_jobs: str = "") -> str:
    def fmt(text: str) -> str:
        lines = text.strip("\n").splitlines()
        return "      - " + lines[0] + "".join("\n        " + l for l in lines[1:])
    body = "\n".join(fmt(s) for s in steps)
    t = f"    timeout-minutes: {timeout}\n" if timeout is not None else ""
    return (f"name: {name}\non:\n  workflow_call:\n  workflow_dispatch: {{}}\npermissions:\n  contents: read\n"
            f"jobs:\n  {job}:\n    runs-on: ubuntu-latest\n{t}    steps:\n{body}\n{extra_jobs}")


def step(name: str, run: str, **extra: str) -> str:
    lines = [f"name: {name}"] + [f"{k}: {v}" for k, v in extra.items()] + ["run: |"] + ["  " + l for l in run.strip("\n").splitlines()]
    return "\n".join(lines)


def make_repo(tmp: Path, gates: Dict[str, str], *, always: Optional[List[str]] = None, paths: Optional[Dict[str, Optional[List[str]]]] = None) -> Dict[str, str]:
    """Create ``tmp/src`` with a base commit (config + gate workflows) and a candidate commit touching app.txt.

    ``gates`` maps gate name -> workflow YAML text. Returns {'repo','base','cand'}.
    """
    repo = tmp / "src"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "config").mkdir()
    cfg = {"schema_version": 1, "always_run_paths": always if always is not None else [".github/workflows/ci.yml", "config/ci_gates.json", "ops/ci/**"],
           "gates": {}}
    for g, text in gates.items():
        wf = f"{g.replace('_', '-')}.yml"
        (repo / ".github" / "workflows" / wf).write_text(text, encoding="utf-8")
        gp = (paths or {}).get(g)
        cfg["gates"][g] = {"workflow": wf, "pull_request": {"paths": gp}, "push": {"paths": gp}}
    (repo / "config" / "ci_gates.json").write_text(json.dumps(cfg, indent=1), encoding="utf-8")
    (repo / "app.txt").write_text("v1\n", encoding="utf-8")
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    base = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "-b", "cand")
    (repo / "app.txt").write_text("v2\n", encoding="utf-8")
    git(repo, "commit", "-q", "-am", "candidate")
    return {"repo": str(repo), "base": base, "cand": git(repo, "rev-parse", "HEAD")}


def commit_change(repo: Path, rel: str, text: str, msg: str = "change") -> str:
    p = Path(repo) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", msg)
    return git(repo, "rev-parse", "HEAD")
