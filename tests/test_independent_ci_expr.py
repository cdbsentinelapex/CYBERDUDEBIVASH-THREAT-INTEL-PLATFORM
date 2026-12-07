"""Expression subset: supported forms evaluate like GitHub; everything else is refused (never guessed)."""
import sys

import pytest

from tests.ici_support import REPO

sys.path.insert(0, str(REPO / "ops"))
from independent_ci import expr  # noqa: E402


def ctx(**kw):
    return expr.Context(github={"event_name": "pull_request", "sha": "abc", "event": {"pull_request": {"head": {"sha": "H"}, "draft": False}}},
                        env={"A": "1"}, steps={"scope": {"outputs": {"need_scan": "true"}}}, **kw)


def test_substitute_contexts_and_missing_values_become_empty():
    c = ctx()
    assert expr.substitute("sha=${{ github.sha }} ev=${{ github.event_name }} x=${{ github.nope }}.", c) == "sha=abc ev=pull_request x=."
    assert expr.substitute("${{ github.event.pull_request.head.sha || github.sha }}", c) == "H"
    assert expr.substitute("${{ github.event.pull_request.base.sha || github.sha }}", c) == "abc"


@pytest.mark.parametrize("text,want", [
    ("steps.scope.outputs.need_scan == 'true'", True),
    ("steps.scope.outputs.need_scan == 'false'", False),
    ("steps.scope.outputs.need_scan != 'false'", True),
    ("github.event.pull_request.draft == false", True),
    ("github.event_name == 'pull_request' && github.sha == 'abc'", True),
    ("github.event_name == 'push' || github.sha == 'abc'", True),
    ("!(github.sha == 'zzz')", True),
    ("'TRUE' == 'true'", True),                      # GitHub compares strings case-insensitively
    ("github.missing", False),
])
def test_evaluate(text, want):
    assert expr.is_true(text, ctx()) is want


@pytest.mark.parametrize("status,always,success,failure", [("success", True, True, False), ("failure", True, False, True), ("skipped", True, False, False)])
def test_status_functions(status, always, success, failure):
    c = ctx(status=status)
    assert (expr.is_true("always()", c), expr.is_true("success()", c), expr.is_true("failure()", c)) == (always, success, failure)
    assert expr.is_true("cancelled()", c) is False


def test_condition_implies_success_unless_a_status_function_is_present():
    assert expr.condition(None, ctx(status="success")) is True
    assert expr.condition(None, ctx(status="failure")) is False
    assert expr.condition("steps.scope.outputs.need_scan == 'true'", ctx(status="failure")) is False
    assert expr.condition("${{ always() }}", ctx(status="failure")) is True
    assert expr.condition("failure()", ctx(status="failure")) is True
    assert expr.condition(True, ctx(status="failure")) is True


@pytest.mark.parametrize("text", [
    "secrets.TOKEN", "vars.X", "matrix.os", "strategy.job-index", "toJSON(needs)", "contains(github.sha, 'a')", "hashFiles('**')",
    "github.sha == ", "github.sha ===", "github.sha == 'a' &&", "(github.sha", "evil.__class__", "1 + 1", "github.sha == \"a\"",
])
def test_everything_outside_the_subset_is_refused(text):
    with pytest.raises(expr.UnsupportedExpression):
        expr.evaluate(text, ctx())


def test_secret_in_a_substitution_is_refused_not_blanked():
    with pytest.raises(expr.UnsupportedExpression):
        expr.substitute("token=${{ secrets.TELEGRAM_OPS_BOT_TOKEN }}", ctx())


def test_vars_are_refused_unless_the_caller_states_them_explicitly():
    with pytest.raises(expr.UnsupportedExpression):
        expr.substitute("${{ vars.A }}", expr.Context())
    c = expr.Context(variables={"A": "x"})
    assert expr.substitute("${{ vars.A }}-${{ vars.B || 'd' }}", c) == "x-d"            # an undefined variable is empty, so `|| default` applies
    with pytest.raises(expr.UnsupportedExpression):
        expr.substitute("${{ secrets.A }}", c)                                          # secrets stay refused whatever the caller passes


def test_named_secrets_are_readable_only_when_granted_by_name():
    c = expr.Context(secrets={"NVD_API_KEY": "k"})
    assert expr.substitute("${{ secrets.NVD_API_KEY }}", c) == "k"
    assert expr.evaluate("secrets.NVD_API_KEY != ''", c) is True
    assert expr.substitute("${{ secrets.NVD_API_KEY || 'none' }}", expr.Context(secrets={"NVD_API_KEY": ""})) == "none"   # granted-but-unset is empty
    for text in ("${{ secrets.OTHER }}", "${{ secrets.NVD_API_KEY.x }}", "${{ secrets.GH_TOKEN }}"):
        with pytest.raises(expr.UnsupportedExpression):                                                                   # an ungranted name is refused, not blanked
            expr.substitute(text, c)


def test_index_syntax_resolves_step_ids_and_rejects_other_characters():
    c = expr.Context(steps={"my-step": {"outputs": {"ok": "yes"}}})
    assert expr.substitute("${{ steps['my-step'].outputs.ok }}", c) == "yes"
    with pytest.raises(expr.UnsupportedExpression):
        expr.substitute("${{ steps['a b'].outputs.ok }}", c)
