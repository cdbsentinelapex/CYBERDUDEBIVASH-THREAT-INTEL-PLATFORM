"""Runtime readiness for stages 5-8: which third-party Python modules the RUN steps import, checked in the environment the steps will really run in.

Why this exists (host evidence, slot 20261208T2000IST): step 46 (the multi-source collector, the only production collector that records the seven
provenance fields) died on ``ModuleNotFoundError: defusedxml`` in the WSL interpreter. The step is ``continue-on-error`` in the workflow, so the stage
evidence still counted 141 steps passed and the run carried on, after 25 minutes, without the one source of publishable fresh records. In CI the
dependency is installed from ``requirements.txt``; on the host it is whatever the operator installed. An import that is not guarded by a
``try/except ImportError`` fails deterministically, so it is an *environment* deficiency, not a step outcome, and it is detected before any step runs.

Two environments are involved and they are NOT the same:

* the CLI process: the operator's own HOME, user site, environment;
* a stage step: ``sandbox.step_env`` -- only ``PATH`` survives from the ambient environment, ``HOME``/``TMPDIR`` are a private empty directory per run,
  ``PATH`` is re-filtered to absolute entries, and ``python3`` is whatever that PATH resolves first.

A package installed with ``pip install --user`` lives under the operator's HOME and is therefore invisible to every step. ``check_in_step_env`` decides
readiness by importing the modules in a subprocess that is built with the SAME ``step_env`` (same policy, a private HOME, the optional stage venv
first on PATH), and, for a module that is missing there, repeats the import with the operator's HOME to say *why* (not installed / installed only in
the operator's user site / installed but failing to import).

Static classification of an import found by walking the scripts a RUN step invokes (and the repo-local modules they import):

* ``required``    -- executed when the script starts (module level, not under an ``ImportError`` guard);
* ``conditional`` -- inside a function and unguarded: it fails when that function runs (so it blocks too: a ``continue-on-error`` step would hide it);
* ``degraded``    -- under ``try/except ImportError|Exception`` (the script has a fallback): reported, never blocking.

``if TYPE_CHECKING:`` imports never execute and are ignored. A repo-local module imported from a function weakens everything it imports at module
level to ``conditional``. Bridge steps load ``scripts/run_pipeline.py`` by path; ``DYNAMIC_TARGETS`` names that edge (a test keeps it honest).
Inline ``python3 -c "..."`` / ``python3 - <<EOF`` bodies are parsed too. What cannot be resolved is counted and listed in ``coverage``, never ignored.

It never weakens a gate and never edits the plan: it can only block earlier, with a precise reason. Nothing is installed or downloaded here.
"""
from __future__ import annotations

import ast
import importlib.util
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

STDLIB: Set[str] = set(sys.stdlib_module_names)
# import name -> distribution name, where they differ (everything else: same name, case-insensitive match in requirements.txt)
DISTRIBUTION = {"yaml": "PyYAML", "bs4": "beautifulsoup4", "dateutil": "python-dateutil", "PIL": "Pillow", "OpenSSL": "pyOpenSSL", "jwt": "PyJWT"}
# A script that loads another repo file BY PATH (importlib), invisible to an import scan: entry file -> files it executes.
DYNAMIC_TARGETS: Dict[str, Tuple[str, ...]] = {"ops/portable_pipeline/orchestrator_bridge.py": ("scripts/run_pipeline.py",)}
_GUARD_NAMES = re.compile(r"\b(ImportError|ModuleNotFoundError|Exception|BaseException)\b")
_SCRIPT = re.compile(r"\bpython3?\s+(?:-[A-Za-z]+\s+)*([\w./\\-]+\.py)\b")
_MODULE = re.compile(r"\bpython3?\s+(?:-[A-Za-z]+\s+)*-m\s+([\w.]+)")
_PYTHON_WORD = re.compile(r"\bpython3?\b")
_INLINE_C = re.compile(r"\bpython3?\s+(?:-[A-Za-z]+\s+)*-c\s+([\"'])(.*?)\1", re.DOTALL)
_INLINE_HEREDOC = re.compile(r"\bpython3?\b[^\n<]*<<-?\s*([\"']?)(\w+)\1[^\n]*\n(.*?)\n[ \t]*\2[ \t]*(?:\n|$)", re.DOTALL)
_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(==|>=|~=|<=|>|<)\s*([^\s#;]+)")
MAX_FILES = 4000          # bound the transitive walk; a repository larger than this is scanned partially and says so
T_MODULE, T_FUNCTION, T_GUARDED = 2, 1, 0
BUCKET = {T_MODULE: "required", T_FUNCTION: "conditional", T_GUARDED: "degraded"}
BLOCKING_BUCKETS = ("required", "conditional")
PROBE_TIMEOUT_S = 180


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


# ----------------------------------------------------------------------------------------------------------------- static analysis
def _imports_of_tree(tree: ast.AST) -> List[Tuple[str, int]]:
    """(module, tier) for every import statement in ``tree``. Iterative: a deeply nested file cannot hit the recursion limit."""
    try_types = (ast.Try, getattr(ast, "TryStar", ast.Try))
    func_types = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
    out: List[Tuple[str, int]] = []
    stack: List[Tuple[ast.AST, bool, bool]] = [(tree, False, False)]           # node, inside a function, under an ImportError guard
    while stack:
        node, in_func, guard = stack.pop()
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            tier = T_GUARDED if guard else (T_FUNCTION if in_func else T_MODULE)
            if isinstance(node, ast.Import):
                out.extend((a.name, tier) for a in node.names)
            elif node.level == 0 and node.module:
                out.append((node.module, tier))
            continue
        if isinstance(node, ast.If) and re.search(r"\bTYPE_CHECKING\b", ast.unparse(node.test)):
            for child in node.orelse:                                           # the body never executes at runtime
                stack.append((child, in_func, guard))
            continue
        if isinstance(node, try_types):
            catches = any(h.type is None or bool(_GUARD_NAMES.search(ast.unparse(h.type))) for h in node.handlers)
            for child in node.body:
                stack.append((child, in_func, guard or catches))
            for child in [*node.handlers, *node.orelse, *node.finalbody]:
                stack.append((child, in_func, guard))
            continue
        inner = in_func or isinstance(node, func_types)
        for child in ast.iter_child_nodes(node):
            stack.append((child, inner, guard))
    return out


def _imports_tiered(path: Path) -> List[Tuple[str, int]]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (SyntaxError, ValueError, OSError, RecursionError):
        return []
    return _imports_of_tree(tree)


def _imports(path: Path) -> List[Tuple[str, bool]]:
    """(module, guarded) for every import statement in ``path`` (compatibility view of ``_imports_tiered``)."""
    return [(m, t == T_GUARDED) for m, t in _imports_tiered(path)]


def _inline_imports(command: str) -> Tuple[List[Tuple[str, int]], int]:
    """Imports of every inline python body in a shell command, and how many bodies could not be parsed."""
    bodies = [m.group(2) for m in _INLINE_C.finditer(command or "")] + [m.group(3) for m in _INLINE_HEREDOC.finditer(command or "")]
    found: List[Tuple[str, int]] = []
    bad = 0
    for body in bodies:
        try:
            found.extend(_imports_of_tree(ast.parse(body)))
        except (SyntaxError, ValueError, RecursionError):
            bad += 1
    return found, bad


def _entrypoints(root: Path, command: str) -> List[Path]:
    found: List[Path] = []
    rootr = root.resolve()
    for m in _SCRIPT.finditer(command or ""):
        rel = m.group(1).replace("\\", "/")
        # `cd scripts && python3 tool.py` is common: the script is also looked up under the usual script directories
        for base in (root, root / "scripts", root / "agent", root / "ops"):
            p = (base / rel).resolve()
            if p.is_file() and rootr in p.parents:
                found.append(p)
                break
    for m in _MODULE.finditer(command or ""):
        lf = _local_file(root, m.group(1))
        if lf is not None:
            found.append(lf)
    for p in list(found):
        try:
            rel = p.relative_to(rootr).as_posix()
        except ValueError:
            continue
        for tgt in DYNAMIC_TARGETS.get(rel, ()):
            tp = rootr / tgt
            if tp.is_file() and tp not in found:
                found.append(tp)
    return found


def _visit(root: Path, imports: Iterable[Tuple[str, int]], edge: int, stack: List[Tuple[Path, int]], result: Dict[str, int]) -> None:
    for mod, tier in imports:
        top = mod.split(".")[0]
        if top in STDLIB or top == "__future__":
            continue
        eff = min(edge, tier)
        lf = _local_file(root, mod) or _local_file(root, top)
        if lf is not None:
            stack.append((lf, eff))                                              # a local module inherits the weakest link on the path to it
            continue
        if _looks_local(root, top):
            continue
        if eff > result.get(top, -1):
            result[top] = eff


def _closure(root: Path, entry: Optional[Path], cache: Dict[Path, List[Tuple[str, int]]], budget: List[int],
             inline: Sequence[Tuple[str, int]] = ()) -> Dict[str, int]:
    """third-party top-level module -> the STRONGEST tier at which any reachable import uses it (T_MODULE > T_FUNCTION > T_GUARDED)."""
    reached: Dict[Path, int] = {}
    result: Dict[str, int] = {}
    stack: List[Tuple[Path, int]] = [(entry, T_MODULE)] if entry is not None else []
    _visit(root, inline, T_MODULE, stack, result)
    while stack and budget[0] > 0:
        f, t = stack.pop()
        if reached.get(f, -1) >= t:
            continue
        if f not in reached:
            budget[0] -= 1
        reached[f] = t
        if f not in cache:
            cache[f] = _imports_tiered(f)
        _visit(root, cache[f], t, stack, result)
    return result


def _analyze_full(root: Path, steps: Iterable[Any]) -> Tuple[Dict[str, Dict[str, List[Dict[str, Any]]]], Dict[str, Any]]:
    root = Path(root)
    cache: Dict[Path, List[Tuple[str, int]]] = {}
    budget = [MAX_FILES]
    usage: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}
    cov: Dict[str, Any] = {"steps": 0, "python_steps": 0, "resolved_steps": 0, "inline_bodies_unparsed": 0, "unresolved_python_steps": []}
    for st in steps:
        run = getattr(st, "run", "") or ""
        ref = {"index": int(st.index), "name": str(st.name)[:90], "continue_on_error": bool(st.continue_on_error)}
        cov["steps"] += 1
        entries = _entrypoints(root, run)
        inline, bad = _inline_imports(run)
        cov["inline_bodies_unparsed"] += bad
        if _PYTHON_WORD.search(run):
            cov["python_steps"] += 1
            if entries or inline:
                cov["resolved_steps"] += 1
            else:
                cov["unresolved_python_steps"].append(ref["index"])
        merged: Dict[str, int] = {}
        for i, entry in enumerate(entries):
            for mod, tier in _closure(root, entry, cache, budget, inline if i == 0 else ()).items():
                merged[mod] = max(merged.get(mod, -1), tier)
        if not entries and inline:
            for mod, tier in _closure(root, None, cache, budget, inline).items():
                merged[mod] = max(merged.get(mod, -1), tier)
        for mod, tier in merged.items():
            bucket = usage.setdefault(mod, {"required": [], "conditional": [], "degraded": []})[BUCKET[tier]]
            if ref not in bucket:
                bucket.append(ref)
    cov["budget_exhausted"] = budget[0] <= 0
    return usage, cov


def analyze(root: Path, steps: Iterable[Any]) -> Dict[str, Dict[str, List[Dict[str, Any]]]]:
    """module -> {"required": [...], "conditional": [...], "degraded": [...]}: the steps that import it at that tier (each step in its strongest tier only).

    ``steps`` are objects with ``index``, ``name``, ``continue_on_error`` and ``run`` (the job's step definitions of the steps that WILL run).
    """
    return _analyze_full(root, steps)[0]


def coverage(root: Path, steps: Iterable[Any]) -> Dict[str, Any]:
    return _analyze_full(root, steps)[1]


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


def requirement_for(module: str, pinned: Dict[str, str]) -> Optional[str]:
    return pinned.get(_norm(DISTRIBUTION.get(module, module)))


# ----------------------------------------------------------------------------------------------------------------- report assembly
Presence = Callable[[str], Dict[str, Any]]


def _report(usage: Dict[str, Dict[str, List[Dict[str, Any]]]], pinned: Dict[str, str], presence: Presence) -> Dict[str, Any]:
    pres = {m: presence(m) for m in usage}

    def entry(mod: str, refs: List[Dict[str, Any]], bucket: str) -> Dict[str, Any]:
        dist = DISTRIBUTION.get(mod, mod)
        e: Dict[str, Any] = {"module": mod, "distribution": dist, "requirement": pinned.get(_norm(dist)), "tier": bucket, "steps": refs[:6],
                             "step_count": len(refs), "state": pres[mod].get("status", "missing")}
        for k in ("error", "visible_with_operator_home", "operator_origin", "cause"):
            if pres[mod].get(k) is not None:
                e[k] = pres[mod][k]
        return e

    out: Dict[str, Any] = {"missing_required": [], "missing_conditional": [], "missing_degraded": []}
    for m, u in sorted(usage.items()):
        if pres[m].get("status") == "ok":
            continue
        for bucket in ("required", "conditional", "degraded"):
            if u[bucket]:
                out[f"missing_{bucket}"].append(entry(m, u[bucket], bucket))
                break                                                              # the strongest tier decides; one entry per module
    out["ready"] = sorted(m for m in usage if pres[m].get("status") == "ok")
    out["versions"] = {m: pres[m]["version"] for m in out["ready"] if pres[m].get("version")}
    out["modules_examined"] = len(usage)
    out["ok"] = not out["missing_required"] and not out["missing_conditional"]
    out["policy"] = {"blocks_on": list(BLOCKING_BUCKETS), "warns_on": ["degraded"]}
    return out


def check(root: Path, steps: Iterable[Any], *, find_spec: Callable[[str], Any] = importlib.util.find_spec) -> Dict[str, Any]:
    """Decide readiness in the CURRENT interpreter and environment (kept for callers that have no step environment; see ``check_in_step_env``)."""
    root = Path(root)
    usage = analyze(root, steps)

    def presence(mod: str) -> Dict[str, Any]:
        try:
            return {"status": "ok" if find_spec(mod) is not None else "missing"}
        except (ImportError, ValueError):                                         # a broken or namespace-less parent: not importable
            return {"status": "missing"}

    rep = _report(usage, pins(root), presence)
    rep.update({"interpreter": sys.executable, "python": sys.version.split()[0]})
    return rep


# ----------------------------------------------------------------------------------------------------------------- the step environment
class StageVenvError(Exception):
    """The operator-provided stage venv is not usable (reason code in ``args[0]``)."""


def expand_venv(path: Optional[str]) -> Optional[Path]:
    """``~`` is expanded here because the Windows adapter reaches this process through ``wsl.exe --`` (no shell, so no tilde expansion)."""
    return Path(os.path.abspath(os.path.expanduser(path))) if path else None       # absolute: the step PATH filter drops relative entries


def validate_stage_venv(venv: Path) -> Path:
    py = Path(venv) / "bin" / "python3"
    if not (Path(venv) / "pyvenv.cfg").is_file() or not py.exists():
        raise StageVenvError("STAGE_VENV_INVALID")
    if not os.access(py, os.X_OK):
        raise StageVenvError("STAGE_VENV_NOT_EXECUTABLE")
    return py


def stage_base_env(stage_venv: Optional[Path], environ: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """The ambient environment handed to the step engine: the host's, with the stage venv's ``bin`` first on PATH when one is given.

    Used by BOTH ``stages-run`` (base_env) and the readiness probe, so what is probed is what runs. ``VIRTUAL_ENV`` is not needed: the venv python finds
    ``pyvenv.cfg`` next to itself, and the step policy would drop the variable anyway.
    """
    env = dict(os.environ if environ is None else environ)
    if stage_venv is not None:
        env["PATH"] = os.pathsep.join([str(Path(stage_venv) / "bin"), env.get("PATH", "")])
    return env


def step_environment(*, stage_venv: Optional[Path], home: Path, tmp: Path, environ: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Exactly what the stage engine builds for a step (``sandbox.step_env`` with the step policy), minus the workflow's own ``env:`` layers."""
    from . import stages as ST
    _expr, _gd, policy_mod, _runner, sandbox = ST._ici()
    pol = policy_mod.load(None)
    return sandbox.step_env(base=stage_base_env(stage_venv, environ), allow=pol.allow, fixed=pol.fixed, home=home, tmp=tmp, venv=None,
                            extra_path=[], network={}, layers=[])


def _probe(args):
    """Self-contained and annotation-free (its source is shipped to the probed interpreter, which may be older): identity + a REAL import of
    each module. args[0] = JSON [[module, dist], ...]."""
    import importlib
    import importlib.util
    import json as _json
    import os as _os
    import platform
    import site
    import sys as _sys
    ident = {"executable": _sys.executable, "version": _sys.version.split()[0], "implementation": platform.python_implementation(),
                             "prefix": _sys.prefix, "base_prefix": _sys.base_prefix, "in_venv": _sys.prefix != _sys.base_prefix,
                             "platform": _sys.platform, "kernel": platform.release(), "home": _os.environ.get("HOME"),
                             "wsl_distro": _os.environ.get("WSL_DISTRO_NAME"), "enable_user_site": bool(site.ENABLE_USER_SITE), "sys_path": list(_sys.path)}
    ident["wsl"] = "microsoft" in platform.release().lower() or bool(ident["wsl_distro"])
    try:
        ident["user_site"] = site.getusersitepackages()
        ident["user_site_exists"] = _os.path.isdir(ident["user_site"])
    except Exception:                                    # noqa: BLE001
        ident["user_site"], ident["user_site_exists"] = None, False
    try:
        ident["uid"], ident["gid"] = _os.getuid(), _os.getgid()
        import pwd
        ident["user"] = pwd.getpwuid(_os.getuid()).pw_name
    except (ImportError, AttributeError, KeyError, OSError):         # not a POSIX host: no uid/user to report
        pass
    mods = {}
    for module, dist in (_json.loads(args[0]) if args else []):
        rec = {"status": "missing"}
        try:
            spec = importlib.util.find_spec(module)
        except (ImportError, ValueError):
            spec = None
        if spec is not None:
            rec["origin"] = getattr(spec, "origin", None)
            try:
                importlib.import_module(module)
                rec["status"] = "ok"
            except BaseException as exc:                 # noqa: BLE001 - a module that cannot be imported is the finding, whatever it raises
                if isinstance(exc, KeyboardInterrupt):
                    raise
                rec.update(status="import_error", error=f"{type(exc).__name__}: {str(exc)[:160]}")
            try:
                from importlib import metadata
                rec["version"] = metadata.version(dist)
            except Exception:                            # noqa: BLE001
                pass
        mods[module] = rec
    return {"identity": ident, "modules": mods}


_PROBE_SOURCE = "import sys\n" + inspect.getsource(_probe) + "\nimport json\nprint(json.dumps(_probe(sys.argv[1:])))\n"


def identity() -> Dict[str, Any]:
    """The CLI process's own identity (operator HOME, full environment) -- what the step environment is compared with."""
    return _probe([])["identity"]


def _run_probe(python: str, modules: List[Tuple[str, str]], env: Dict[str, str], cwd: Path, timeout: int) -> Dict[str, Any]:
    try:
        r = subprocess.run([python, "-c", _PROBE_SOURCE, json.dumps(modules)], env=env, cwd=str(cwd), capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"error": f"{type(exc).__name__}: {str(exc)[:160]}"}
    if r.returncode != 0:
        return {"error": f"probe exited {r.returncode}: {r.stderr.decode('utf-8', 'replace').strip()[-300:]}"}
    try:
        return json.loads(r.stdout.decode("utf-8", "replace"))
    except ValueError:
        return {"error": "probe produced no JSON"}


def check_in_step_env(root: Path, steps: Iterable[Any], *, stage_venv: Optional[Path] = None, declared_python: Optional[str] = None,
                      environ: Optional[Dict[str, str]] = None, timeout: int = PROBE_TIMEOUT_S) -> Dict[str, Any]:
    """Readiness decided in the environment the steps will run in. ``ok`` is False when a REQUIRED or CONDITIONAL module cannot be imported there,
    or when ``python3`` cannot be resolved / is the wrong minor version / the stage venv is unusable."""
    root = Path(root)
    usage, cov = _analyze_full(root, steps)
    pinned = pins(root)
    problems: List[Dict[str, str]] = []
    venv = Path(stage_venv) if stage_venv is not None else None
    if venv is not None:
        try:
            validate_stage_venv(venv)
        except StageVenvError as exc:
            problems.append({"code": str(exc), "detail": f"{venv} is not a usable virtual environment (needs pyvenv.cfg and an executable bin/python3)"})
    rep: Dict[str, Any] = {"stage_venv": str(venv) if venv is not None else None, "coverage": cov, "problems": problems,
                           "cli": {"interpreter": sys.executable, "python": sys.version.split()[0]}, "identity": {"cli": identity()}}
    empty = _report({}, pinned, lambda m: {"status": "missing"})

    def blocked(interpreter: Optional[str], python: Optional[str]) -> Dict[str, Any]:
        rep.update({**empty, "ok": False, "interpreter": interpreter, "python": python})
        return rep

    if problems:
        return blocked(None, None)
    with tempfile.TemporaryDirectory(prefix="cdb-runtime-check-") as tmpdir:
        tmp = Path(tmpdir)
        home, scratch, cwd = tmp / "home", tmp / "tmp", tmp / "cwd"
        for d in (home, scratch, cwd):
            d.mkdir()
        env = step_environment(stage_venv=venv, home=home, tmp=scratch, environ=environ)
        py = shutil.which("python3", path=env.get("PATH", ""))
        rep["stage_env"] = {"path": env.get("PATH", "").split(os.pathsep), "home": "private (empty) directory per run", "keys": sorted(env)}
        if py is None:
            problems.append({"code": "STEP_PYTHON_NOT_FOUND", "detail": "`python3` does not resolve on the step PATH (steps run `python3 ...`)"})
            return blocked(None, None)
        if venv is not None and not py.startswith(str(venv / "bin") + os.sep):
            problems.append({"code": "STAGE_VENV_NOT_ON_PATH", "detail": f"`python3` on the step PATH is {py}, not the stage venv's ({venv / 'bin'}); is the venv path absolute?"})
            return blocked(py, None)
        mods = sorted((m, DISTRIBUTION.get(m, m)) for m in usage)
        first = _run_probe(py, mods, env, cwd, timeout)
        if "error" in first:
            problems.append({"code": "PROBE_FAILED", "detail": first["error"]})
            return blocked(py, None)
        ident = first["identity"]
        rep["identity"]["step_env"] = ident
        if declared_python and ".".join(ident["version"].split(".")[:2]) != ".".join(str(declared_python).split(".")[:2]):
            problems.append({"code": "PYTHON_VERSION_MISMATCH",
                             "detail": f"the workflow declares python {declared_python}; `python3` on the step PATH is {ident['version']} ({ident['executable']})"})
        # Why is a module missing? Repeat with the operator's real HOME (everything else identical): visible there but not in the step env = user site.
        gone = [(m, d) for m, d in mods if first["modules"].get(m, {}).get("status") != "ok"]
        second: Dict[str, Any] = {}
        real_home = (environ if environ is not None else os.environ).get("HOME")
        if gone and real_home and real_home != str(home):
            second = _run_probe(py, gone, dict(env, HOME=real_home), cwd, timeout).get("modules", {})

        def presence(mod: str) -> Dict[str, Any]:
            rec = dict(first["modules"].get(mod, {"status": "missing"}))
            if rec.get("status") == "ok":
                return rec
            alt = second.get(mod, {})
            rec["visible_with_operator_home"] = alt.get("status") == "ok"
            if rec["visible_with_operator_home"]:
                rec["operator_origin"] = alt.get("origin")
                rec["cause"] = "INSTALLED_IN_OPERATOR_USER_SITE_ONLY"            # pip install --user: the step sandbox uses a private HOME
            else:
                rec["cause"] = "IMPORT_ERROR" if rec.get("status") == "import_error" else "NOT_INSTALLED"
            return rec

        rep.update(_report(usage, pinned, presence))
        rep["interpreter"], rep["python"] = ident["executable"], ident["version"]
        if problems:
            rep["ok"] = False
        return rep


def failure_reason(report: Dict[str, Any]) -> Optional[str]:
    """The CLI reason code for a failed report (``None`` when it is ready)."""
    if report.get("ok"):
        return None
    return "RUNTIME_DEPENDENCY_MISSING" if (report.get("missing_required") or report.get("missing_conditional")) else "RUNTIME_ENVIRONMENT_INVALID"


def failure_detail(report: Dict[str, Any]) -> str:
    """One precise sentence for the adapter summary and the log (the whole report is in the result JSON)."""
    parts: List[str] = []
    for p in report.get("problems", []):
        parts.append(f"{p['code']}: {p['detail']}")
    for e in [*report.get("missing_required", []), *report.get("missing_conditional", [])]:
        first = e["steps"][0] if e["steps"] else {}
        why = e.get("cause") or e.get("state")
        parts.append(f"{e['requirement'] or e['distribution']} (module {e['module']}, {e['tier']}, step {first.get('index')}"
                     f"{', continue-on-error' if first.get('continue_on_error') else ''}; {why})")
    where = report.get("interpreter") or "python3"
    return f"{where}: " + "; ".join(parts) if parts else ""


def install_hint(report: Dict[str, Any], *, repo: str = "<repo>") -> str:
    """One line the operator can read before running it. A ``--user`` install is never recommended: the step sandbox cannot see it."""
    blocking = [*report.get("missing_required", []), *report.get("missing_conditional", [])]
    if not blocking and not report.get("problems"):
        return ""
    reqs = " ".join(e["requirement"] or e["distribution"] for e in blocking)
    target = report.get("stage_venv") or "~/.cdb/stage-venv"
    line = f"python3 -B {repo}/ops/portable_pipeline/launch.py stage-venv --repo {repo} --venv {target}"
    if reqs:
        line += f"   # builds or repairs the isolated venv (needs: {reqs})"
    if not report.get("stage_venv"):
        line += f"; then pass --stage-venv {target} to runtime-check and stages-run"
    return line


def evidence_summary(report: Dict[str, Any]) -> Dict[str, Any]:
    """The compact, secret-free subset recorded in stage evidence: which interpreter and identity the steps ran under, and what it could import."""
    step = (report.get("identity") or {}).get("step_env") or {}
    cli_id = (report.get("identity") or {}).get("cli") or {}
    keep = ("executable", "version", "in_venv", "prefix", "wsl", "kernel", "enable_user_site", "user_site", "user", "uid")
    lock: Dict[str, Any] = {}
    if report.get("stage_venv"):                                   # the venv's own lock evidence (written by `stage-venv`), recorded by hash, not re-derived
        try:
            doc = json.loads((Path(report["stage_venv"]) / "cdb-stage-venv.json").read_text(encoding="utf-8"))
            lock = {k: doc.get(k) for k in ("status", "fingerprint", "freeze_sha256", "created_at", "requirements_sha256", "commit")}
        except (OSError, ValueError):
            lock = {"status": "UNREADABLE"}
    return {"schema": "cdb_runtime_evidence/1", "ok": report.get("ok"), "stage_venv_lock": lock, "interpreter": report.get("interpreter"), "python": report.get("python"),
            "stage_venv": report.get("stage_venv"), "step_identity": {k: step.get(k) for k in keep if k in step},
            "cli_identity": {k: cli_id.get(k) for k in (*keep, "wsl_distro") if k in cli_id},
            "ready": report.get("ready"), "versions": report.get("versions"), "modules_examined": report.get("modules_examined"),
            "missing_degraded": [e["module"] for e in report.get("missing_degraded", [])], "problems": report.get("problems"),
            "coverage": {k: v for k, v in (report.get("coverage") or {}).items() if k != "unresolved_python_steps"},
            "unresolved_python_steps": (report.get("coverage") or {}).get("unresolved_python_steps")}
