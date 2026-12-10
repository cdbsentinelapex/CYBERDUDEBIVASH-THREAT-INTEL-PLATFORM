"""The monetization gate's support-channel check follows the commercial contract (owner decision B, 2026-12-10).

`scripts/validate_monetization.py` is STAGE 5.7 of the publication pipeline: a non-zero exit blocks every downstream publication. It used to demand the
unverified telephone/WhatsApp number on `upgrade.html`. Owner decision B withholds that number from the promoted R11 page, so promoting R11 without
this change would have frozen publication. The gate now reads `config/commercial-contract.json` (`contact.publish_phone`) - the single source of truth
for which channels are published - and:

* while the telephone is unpublished it requires the canonical mailbox and requires the number to be absent;
* once the owner publishes it the historical requirement (the number must be present) applies again;
* a missing, unreadable or malformed contract fails closed to the historical requirement.

These tests load the real gate module and drive only `validate_upgrade_html`; they never relax any other check.
"""
from __future__ import annotations

import importlib.util
import json
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
GATE = REPO / "scripts" / "validate_monetization.py"
NUMBER = "8179881447"
EMAIL = "contact@cyberdudebivash.in"


def _load():
    spec = importlib.util.spec_from_file_location("validate_monetization_under_test", GATE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_upgrade(mod, tmp_path, html: bytes, *, phone_published: bool):
    page = tmp_path / "upgrade.html"
    page.write_bytes(html)
    mod.page_file = lambda name: page if name == "upgrade.html" else tmp_path / name
    mod.phone_published = lambda: phone_published
    mod.ERRORS.clear()
    mod.PASSES.clear()
    mod.validate_upgrade_html()
    return list(mod.ERRORS)


def _promoted_page() -> bytes:
    return (REPO / "upgrade.html").read_bytes()


def _support_errors(errors):
    return [e for e in errors if "support contact" in e or "telephone/WhatsApp" in e or "WhatsApp +91" in e]


def test_the_contract_currently_withholds_the_telephone_and_the_gate_reads_it():
    contract = json.loads((REPO / "config" / "commercial-contract.json").read_text(encoding="utf-8"))
    assert contract["contact"]["publish_phone"] is False
    assert _load().phone_published() is False


def test_the_promoted_upgrade_page_passes_the_support_channel_check(tmp_path):
    mod = _load()
    assert _support_errors(_run_upgrade(mod, tmp_path, _promoted_page(), phone_published=False)) == []


def test_an_unpublished_phone_requires_the_canonical_mailbox_on_the_checkout_page(tmp_path):
    mod = _load()
    html = _promoted_page().replace(EMAIL.encode(), b"support@invalid.example")
    errors = _support_errors(_run_upgrade(mod, tmp_path, html, phone_published=False))
    assert any("support contact" in e and "MISSING" in e for e in errors), errors


def test_an_unpublished_phone_must_not_reappear_on_the_checkout_page(tmp_path):
    mod = _load()
    html = _promoted_page().replace(b"</body>", f"<p>WhatsApp +91 {NUMBER}</p></body>".encode(), 1)
    assert NUMBER.encode() in html
    errors = _support_errors(_run_upgrade(mod, tmp_path, html, phone_published=False))
    assert any("telephone/WhatsApp" in e and "withholds" in e for e in errors), errors


def test_once_the_owner_publishes_the_phone_the_historical_requirement_applies_again(tmp_path):
    mod = _load()
    absent = _support_errors(_run_upgrade(mod, tmp_path, _promoted_page(), phone_published=True))
    assert any("WhatsApp +91 8179881447" in e and "MISSING" in e for e in absent), absent
    html = _promoted_page().replace(b"</body>", f"<p>WhatsApp +91 {NUMBER}</p></body>".encode(), 1)
    present = _support_errors(_run_upgrade(mod, tmp_path, html, phone_published=True))
    assert present == [], present


@pytest.mark.parametrize("body", [None, "{not json", json.dumps({"contact": {}}), json.dumps({"contact": {"publish_phone": "no"}}), json.dumps({"contact": {"publish_phone": None}})])
def test_a_missing_or_malformed_contract_fails_closed_to_the_historical_requirement(tmp_path, body):
    mod = _load()
    contract = tmp_path / "commercial-contract.json"
    if body is not None:
        contract.write_text(body, encoding="utf-8")
    mod.COMMERCIAL_CONTRACT = contract
    assert mod.phone_published() is True


def test_only_an_explicit_false_unlocks_the_mailbox_path(tmp_path):
    mod = _load()
    contract = tmp_path / "commercial-contract.json"
    contract.write_text(json.dumps({"contact": {"publish_phone": False}}), encoding="utf-8")
    mod.COMMERCIAL_CONTRACT = contract
    assert mod.phone_published() is False
