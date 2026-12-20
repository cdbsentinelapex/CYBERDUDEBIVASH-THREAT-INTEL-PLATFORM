import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = "CYBERDUDEBIVASH ECOSYSTEM®"

# Build retired identities without embedding the complete personal-name literal
# in this guard itself, so the scanner cannot self-trigger.
_PERSONAL = "BIVASHA" + " KUMAR" + " NAYAK"
_PERSONAL_MIXED = "Bivash" + " Kumar" + " Nayak"
RETIRED = (
    _PERSONAL,
    _PERSONAL_MIXED,
    _PERSONAL + " trading as CYBERDUDEBIVASH",
)

# These are internal statutory/mirror sources, not customer-facing branding.
# They retain the legally required seller identity for GST/invoice correctness.
ALLOWLIST = {
    Path("config/commercial-contract.json"),
    Path("workers/intel-gateway/src/cyber-watchdog.js"),
    Path("workers/intel-gateway/src/__tests__/fixtures/watchdog-v2/cyber-watchdog.js"),
    Path("deploy/cyber-watchdog/safe-rollback/overlay/workers/intel-gateway/src/cyber-watchdog.js"),
    # The sanitizer's own test: it names the retired identity only inside a negative assertion (`assert.ok(!/.../.test(out))`) to prove it never survives.
    Path("scripts/sentinel-branding.test.cjs"),
}

TEXT_SUFFIXES = {
    ".html", ".htm", ".txt", ".md", ".json", ".js", ".mjs", ".cjs",
    ".ts", ".tsx", ".jsx", ".py", ".yml", ".yaml", ".xml", ".css",
}


def _iter_customer_capable_text_files():
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if rel in ALLOWLIST:
            continue
        if any(part in {".git", "node_modules", ".venv", "venv", "__pycache__"} for part in rel.parts):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        yield rel, path


def test_retired_personal_identity_is_absent_from_customer_capable_surfaces():
    violations = []
    for rel, path in _iter_customer_capable_text_files():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for retired in RETIRED:
            if retired.casefold() in text.casefold():
                violations.append(str(rel))
                break

    assert not violations, (
        "Retired personal identity found outside statutory internal sources: "
        + ", ".join(sorted(violations))
    )


def test_canonical_public_identity_is_defined_in_commercial_contract():
    contract = (ROOT / "config/commercial-contract.json").read_text(encoding="utf-8")
    assert f'"seller_display_name": "{CANONICAL}"' in contract


def test_homepage_public_identity_is_canonical_everywhere():
    homepage = (ROOT / "index.html").read_text(encoding="utf-8")
    folded = homepage.casefold()
    assert _PERSONAL.casefold() not in folded
    assert _PERSONAL_MIXED.casefold() not in folded
    assert "trading as cyberdudebivash" not in folded
    # The SOURCE file carries the two JSON-LD identities. The visible footer identity and the builder attribution are added at BUILD time by
    # scripts/sentinel-branding.cjs (run by scripts/build_dist_artifact.py), not in index.html; the next test asserts the built result.
    assert homepage.count("CYBERDUDEBIVASH ECOSYSTEM&reg;") >= 2


def test_built_homepage_carries_the_visible_identity_and_builder_attribution():
    """The original guarantee (identity visible beyond the structured data) is checked on the BUILT page, where it is actually produced."""
    node = shutil.which("node")
    assert node, "node is required: the dist build runs scripts/sentinel-branding.cjs"
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copy(ROOT / "index.html", Path(tmp) / "index.html")
        subprocess.run([node, str(ROOT / "scripts" / "sentinel-branding.cjs"), tmp, "CYBERDUDEBIVASH SENTINEL APEX Threat Intel Platform"],
                       check=True, capture_output=True, timeout=60)
        built = (Path(tmp) / "index.html").read_text(encoding="utf-8")
    assert 'data-sentinel-attribution="true"' in built, "the builder attribution block must be present in the built page"
    # Owner policy 2026-12-20: the product name is always shown with the CYBERDUDEBIVASH prefix.
    assert "<title>CYBERDUDEBIVASH SENTINEL APEX" in built, "the built page title must carry the house prefix"
    assert built.count("CYBERDUDEBIVASH ECOSYSTEM&reg;") >= 3, "two structured-data identities plus the visible identity"
    folded = built.casefold()
    assert _PERSONAL.casefold() not in folded and _PERSONAL_MIXED.casefold() not in folded


def test_homepage_structured_data_uses_canonical_organization_entity():
    homepage = (ROOT / "index.html").read_text(encoding="utf-8")
    assert '"@id": "https://www.cyberdudebivash.com/#organization"' in homepage
    assert '"name": "CYBERDUDEBIVASH ECOSYSTEM®"' in homepage
    assert '"name": "CYBERDUDEBIVASH ECOSYSTEM&reg;"' not in homepage
    assert '"@id": "https://intel.cyberdudebivash.com/#website"' in homepage
