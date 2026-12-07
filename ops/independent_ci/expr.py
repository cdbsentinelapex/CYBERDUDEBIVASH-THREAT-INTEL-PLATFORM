"""A deliberately small, strict evaluator for the GitHub Actions expression subset the repository's gates use.

Anything outside the subset raises ``UnsupportedExpression``; the runner turns that into NOT_VERIFIED for the gate. It never guesses and
never evaluates Python: input is tokenised and parsed by a recursive-descent grammar.

Supported: string/number/boolean/null literals, dotted context lookups, ``== != && || !``, parentheses, and the status functions
``always() success() failure() cancelled()``. Contexts: github, env, steps, runner, job, needs, inputs. ``secrets``, ``vars``, ``matrix``
and ``strategy`` are refused on purpose (the runner holds no secrets and runs no matrix). ``vars`` is refused unless the caller passes an explicit
mapping (``Context(variables=...)``): repository variables are configuration the caller must state, never something to guess. ``secrets`` is
refused except for the NAMES the caller grants explicitly (``Context(secrets={...})``, the portable pipeline's optional API keys); any other
secret name is still refused. ``steps['id']`` index syntax is accepted for ids made of letters, digits, ``_`` and ``-``.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

REFUSED_ROOTS = ("secrets", "vars", "matrix", "strategy")
KNOWN_ROOTS = ("github", "env", "steps", "runner", "job", "needs", "inputs")
STATUS_FUNCS = ("always", "success", "failure", "cancelled")
INDEX = re.compile(r"\['([A-Za-z0-9_-]+)'\]")
EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)
TOKEN = re.compile(
    r"""\s*(?:
        (?P<str>'(?:[^']|'')*')
      | (?P<num>-?\d+(?:\.\d+)?)
      | (?P<op>==|!=|&&|\|\||!|\(|\)|,)
      | (?P<ident>[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_*-]+|\['[A-Za-z0-9_-]+'\])*)
    )""",
    re.X,
)


class UnsupportedExpression(ValueError):
    """The expression uses a construct, function or context this runner will not evaluate."""


class Context:
    """Evaluation state. ``status`` is the running job status for success()/failure()."""

    def __init__(self, *, github: Optional[Dict[str, Any]] = None, env: Optional[Dict[str, str]] = None,
                 steps: Optional[Dict[str, Any]] = None, runner: Optional[Dict[str, Any]] = None,
                 job: Optional[Dict[str, Any]] = None, needs: Optional[Dict[str, Any]] = None,
                 inputs: Optional[Dict[str, Any]] = None, status: str = "success", variables: Optional[Dict[str, str]] = None,
                 secrets: Optional[Dict[str, str]] = None) -> None:
        self.variables = variables
        self.secrets = secrets
        self.roots: Dict[str, Any] = {
            "github": github or {}, "env": env or {}, "steps": steps if steps is not None else {},
            "runner": runner or {}, "job": job or {}, "needs": needs or {}, "inputs": inputs or {},
        }
        self.status = status


def _tokenise(text: str) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    pos = 0
    text = text.rstrip()
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise UnsupportedExpression(f"cannot tokenise expression near {text[pos:pos + 20]!r}")
        pos = m.end()
        kind = m.lastgroup or ""
        out.append((kind, m.group(kind)))
    return out


def _truthy(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value != 0
    if isinstance(value, str):
        return value != ""
    return True


def _norm(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return value


def _equals(a: Any, b: Any) -> bool:
    """GitHub compares strings case-insensitively and coerces mixed types; booleans and numbers compare as their text."""
    na, nb = _norm(a), _norm(b)
    if isinstance(na, str) and isinstance(nb, str):
        return na.casefold() == nb.casefold()
    return na == nb


class _Parser:
    def __init__(self, tokens: List[Tuple[str, str]], ctx: Context) -> None:
        self.t, self.i, self.ctx = tokens, 0, ctx

    def _peek(self) -> Tuple[str, str]:
        return self.t[self.i] if self.i < len(self.t) else ("end", "")

    def _eat(self, value: Optional[str] = None) -> Tuple[str, str]:
        tok = self._peek()
        if tok[0] == "end" or (value is not None and tok[1] != value):
            raise UnsupportedExpression(f"expected {value!r}, found {tok[1]!r}")
        self.i += 1
        return tok

    def parse(self) -> Any:
        value = self._or()
        if self.i != len(self.t):
            raise UnsupportedExpression(f"unexpected token {self._peek()[1]!r}")
        return value

    def _or(self) -> Any:
        left = self._and()
        while self._peek() == ("op", "||"):
            self._eat()
            right = self._and()
            left = left if _truthy(left) else right
        return left

    def _and(self) -> Any:
        left = self._eq()
        while self._peek() == ("op", "&&"):
            self._eat()
            right = self._eq()
            left = right if _truthy(left) else left
        return left

    def _eq(self) -> Any:
        left = self._not()
        while self._peek()[1] in ("==", "!=") and self._peek()[0] == "op":
            op = self._eat()[1]
            right = self._not()
            same = _equals(left, right)
            left = same if op == "==" else not same
        return left

    def _not(self) -> Any:
        if self._peek() == ("op", "!"):
            self._eat()
            return not _truthy(self._not())
        return self._primary()

    def _primary(self) -> Any:
        kind, text = self._peek()
        if kind == "str":
            self._eat()
            return text[1:-1].replace("''", "'")
        if kind == "num":
            self._eat()
            return float(text) if "." in text else int(text)
        if kind == "op" and text == "(":
            self._eat()
            value = self._or()
            self._eat(")")
            return value
        if kind == "ident":
            self._eat()
            if self._peek() == ("op", "("):
                return self._call(text)
            return self._lookup(text)
        raise UnsupportedExpression(f"unexpected token {text!r}")

    def _call(self, name: str) -> Any:
        self._eat("(")
        if name not in STATUS_FUNCS:
            raise UnsupportedExpression(f"function {name}() is not supported")
        self._eat(")")
        status = self.ctx.status
        return {"always": True, "success": status == "success", "failure": status == "failure", "cancelled": False}[name]

    def _lookup(self, dotted: str) -> Any:
        if dotted in ("true", "false", "null"):
            return {"true": True, "false": False, "null": None}[dotted]
        dotted = INDEX.sub(lambda m: "." + m.group(1), dotted)
        root, *path = dotted.split(".")
        if root == "secrets" and self.ctx.secrets is not None and path and path[0] in self.ctx.secrets and len(path) == 1:
            return self.ctx.secrets[path[0]]
        if root == "vars" and self.ctx.variables is not None:
            node: Any = self.ctx.variables
        elif root in REFUSED_ROOTS:
            raise UnsupportedExpression(f"context {root!r} is not available to the independent runner")
        elif root not in KNOWN_ROOTS:
            raise UnsupportedExpression(f"unknown context {root!r}")
        else:
            node = self.ctx.roots[root]
        for part in path:
            if part == "*" or not isinstance(node, dict):
                return None
            node = node.get(part)
            if node is None:
                return None
        return node


def evaluate(expression: str, ctx: Context) -> Any:
    return _Parser(_tokenise(expression), ctx).parse()


def is_true(expression: str, ctx: Context) -> bool:
    return _truthy(evaluate(expression, ctx))


def substitute(text: str, ctx: Context) -> str:
    """Replace every ``${{ ... }}`` with its string value (missing values become the empty string, as on GitHub)."""
    def one(match: "re.Match[str]") -> str:
        value = evaluate(match.group(1).strip(), ctx)
        norm = _norm(value)
        return norm if isinstance(norm, str) else str(norm)
    return EXPR.sub(one, text)


def condition(expression: Any, ctx: Context, *, default: bool = True) -> bool:
    """A job/step ``if:``. Absent means ``success()``; a bare string may or may not carry ``${{ }}``."""
    if expression is None:
        return ctx.status == "success" if default else True
    if isinstance(expression, bool):
        return expression
    text = str(expression).strip()
    m = EXPR.fullmatch(text)
    inner = m.group(1).strip() if m else text
    if not any(f in inner for f in ("always()", "failure()", "cancelled()", "success()")):
        # GitHub implicitly wraps a condition without a status function in success() && (...)
        return ctx.status == "success" and is_true(inner, ctx)
    return is_true(inner, ctx)
