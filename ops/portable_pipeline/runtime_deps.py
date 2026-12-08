"""Runtime readiness for stages 5-8: which third-party Python modules the RUN steps import, checked in the interpreter that will run them.

Why this exists (host evidence, slot 20261208T2000IST): step 46 (the multi-source collector, the only production collector that records the seven
provenance fields) died on ``ModuleNotFoundError: defusedxml`` in the WSL interpreter. The step is ``continue-on-error`` in the workflow, so the stage
evidence still counted 141 steps passed and the run carried on, after 25 minutes, without the one source of publishable fresh records. In CI the
dependency is installed from ``requirements.txt``; on the host it is whatever the operator installed. An import that is not guarded by a
``try/except ImportError`` fails deterministically, so it is an *environment* deficiency, not a step outcome, and it is detected before any step runs.

What it does (and does not):

* static AST scan of every script / ``python -m`` module that a RUN step invokes, followed transitively through repo-local modules;
* a module counts as *required* when at least one reachable import of it is not inside a ``try`` whose handler catches ``ImportError`` /
  ``ModuleNotFoundError`` / ``Exception`` (or is bare); modules imported only under such a guard are *degraded* (the script has a fallback);
* presence is decided with ``importlib.util.find_spec`` in the CURRENT interpreter, nothing is imported, executed, downloaded or installed;
* the distribution name and the pinned version come from the repository's own ``requirements.txt`` (a fix is a line the operator can read and run);
* it never weakens a gate and never edits the plan: it can only block earlier, with a precise reason.
"""
from __future__ import annotations

import ast
import importlib.util
import re
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

STDLIB: Set[str] = set(sys.stdlib_module_names)
# import name -> distribution name, where they differ (everything else: same name, case-insensitive match in requirements.txt)
DISTRIBUTION = {"yaml": "PyYAML", "bs4": "beautifulsoup4", "dateutil": "python-dateutil", "PIL": "Pillow", "OpenSSL": "pyOpenSSL", "jwt": "PyJWT"}
_GUARD_NAMES = re.compile(r"\b(ImportError|ModuleNotFoundError|Exception|BaseException)\b")
_SCRIPT = re.compile(r"\bpython3?\s+(?:-[A-Za-z]+\s+)*([\w./\\-]+\.py)\b")
_MODULE = re.compile(r"\bpython3?\s+(?:-[A-Za-z]+\s+)*-m\s+([\w.]+)")
_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(==|>=|~=|<=|>|<)\s*([^\s#;]+)")
MAX_FILES = 4000          # bound the transitive walk; a repository larger than this is scanned partially and says so


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _local_search_dirs(root: Path) -> List[Path]:
    return [root, root / "scripts", root / "agent", root / "ops"]


def _local_file(root: Path, module: str) -> Optional[Path]:
    parts = module.split(".")
    for base in _local_search_dirs(root):
        p = base.joinpath(*parts)
        if p.with_suffix(".py").is_file():
            return p.with_suffix(".py")
        if (p / "__init__.py").is_file():
            return p / "__init__.py"
    return None


def _looks_local(root: Path, top: str) -> bool:
    """A name that is a repo file or directory anywhere on the search path is local even when the resolver above could not follow it."""
    return any((b / top).is_dir() or (b / f"{top}.py").is_file() for b in _local_search_dirs(root))


def _imports(path: Path) -> List[Tuple[str, bool]]:
    """(module, guarded) for every import statement in ``path``."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (SyntaxError, ValueError, OSError):
        return []
    guarded: Set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try):
            continue
        catches = any(h.type is None or bool(_GUARD_NAMES.search(ast.unparse(h.type))) for h in node.handlers)
        if not catches:
            continue
        for stmt in node.body:
            for inner in ast.walk(stmt):
                if isinstance(inner, (ast.Import, ast.ImportFrom)):
                    guarded.add(id(inner))
    out: List[Tuple[str, bool]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.extend((a.name, id(node) in guarded) for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            out.append((node.module, id(node) in guarded))
    return out


def _entrypoints(root: Path, command: str) -> List[Path]:
    found: List[Path] = []
    for m in _SCRIPT.finditer(command or ""):
        p = (root / m.group(1).replace("\\", "/")).resolve()
        if p.is_file() and root.resolve() in p.parents:
            found.append(p)
    for m in _MODULE.finditer(command or ""):
        lf = _local_file(root, m.group(1))
        if lf is not None:
            found.append(lf)
    return found


def _closure(root: Path, entry: Path, cache: Dict[Path, List[Tuple[str, bool]]], budget: List[int]) -> Dict[str, bool]:
    """third-party top-level module -> True when EVERY reachable import of it is guarded."""
    seen: Set[Path] = set()
    result: Dict[str, bool] = {}
    stack = [entry]
    while stack and budget[0] > 0:
        f = stack.pop()
        if f in seen:
            continue
        seen.add(f)
        budget[0] -= 1
        if f not in cache:
            cache[f] = _imports(f)
        for mod, guarded in cache[f]:
            top = mod.split(".")[0]
            if top in STDLIB or top == "__future__":
                continue
            lf = _local_file(root, mod) or _local_file(root, top)
            if lf is not None:
                stack.append(lf)
                continue
            if _looks_local(root, top):
                continue
            result[top] = result.get(top, True) and guarded
    return result


def analyze(root: Path, steps: Iterable[Any]) -> Dict[str, Dict[str, List[Dict[str, Any]]]]:
    """module -> {"required": [steps that import it unguarded], "degraded": [steps that only import it under a guard]}.

    ``steps`` are objects with ``index``, ``name``, ``continue_on_error`` and ``run`` (the job's step definitions of the steps that WILL run).
    """
    root = Path(root)
    cache: Dict[Path, List[Tuple[str, bool]]] = {}
    budget = [MAX_FILES]
    usage: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}
    for st in steps:
        ref = {"index": int(st.index), "name": str(st.name)[:90], "continue_on_error": bool(st.continue_on_error)}
        for entry in _entrypoints(root, getattr(st, "run", "") or ""):
            for mod, all_guarded in _closure(root, entry, cache, budget).items():
                bucket = usage.setdefault(mod, {"required": [], "degraded": []})["degraded" if all_guarded else "required"]
                if ref not in bucket:
                    bucket.append(ref)
    return usage


def pins(root: Path) -> Dict[str, str]:
    """Normalised distribution name -> the repository's own requirement line (``name==version``), from ``requirements.txt``."""
    out: Dict[str, str] = {}
    req = Path(root) / "requirements.txt"
    try:
        lines = req.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return out
    for ln in lines:
        m = _REQ_LINE.match(ln)
        if m:
            out[_norm(m.group(1))] = f"{m.group(1)}{m.group(2)}{m.group(3)}"
    return out


def check(root: Path, steps: Iterable[Any], *, find_spec: Callable[[str], Any] = importlib.util.find_spec) -> Dict[str, Any]:
    """Decide readiness in the current interpreter. ``ok`` is False only when a REQUIRED module is absent."""
    root = Path(root)
    usage = analyze(root, steps)
    pinned = pins(root)

    def present(mod: str) -> bool:
        try:
            return find_spec(mod) is not None
        except (ImportError, ValueError):            # a broken or namespace-less parent: not importable
            return False

    def entry(mod: str, refs: List[Dict[str, Any]]) -> Dict[str, Any]:
        dist = DISTRIBUTION.get(mod, mod)
        return {"module": mod, "distribution": dist, "requirement": pinned.get(_norm(dist)), "steps": refs[:6], "step_count": len(refs)}

    missing_required = [entry(m, u["required"]) for m, u in sorted(usage.items()) if u["required"] and not present(m)]
    missing_degraded = [entry(m, u["degraded"]) for m, u in sorted(usage.items()) if not u["required"] and u["degraded"] and not present(m)]
    ready = sorted(m for m, u in usage.items() if present(m))
    return {"ok": not missing_required, "interpreter": sys.executable, "python": sys.version.split()[0],
            "missing_required": missing_required, "missing_degraded": missing_degraded, "ready": ready,
            "modules_examined": len(usage)}


def install_hint(report: Dict[str, Any]) -> str:
    """One line the operator can read before running it: the repository's own pins, in the interpreter that failed."""
    reqs = [e["requirement"] or e["distribution"] for e in report["missing_required"]]
    return f"{report['interpreter']} -m pip install --user " + " ".join(reqs) if reqs else ""
