"""Offline negative controls: no Pages release on inconsistent catalog/manifest."""
import json
from contextlib import redirect_stdout
from io import StringIO
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from p0_pages_report_parity_preflight import preflight, main  # noqa: E402

BASE = "https://intel.cyberdudebivash.com"


def report(letter="a", timestamp="2025-10-02T00:00:00Z"):
    slug = "intel--" + letter * 24
    path = "/reports/2025/10/" + slug + ".html"
    return {"id": slug, "path": path, "url": BASE + path, "timestamp": timestamp}


class PreflightTests(unittest.TestCase):
    def check(self, catalog, manifest):
        with tempfile.TemporaryDirectory() as d:
            c, m = Path(d) / "catalog.json", Path(d) / "manifest.json"
            c.write_text(json.dumps(catalog), encoding="utf-8")
            m.write_text(json.dumps(manifest), encoding="utf-8")
            with redirect_stdout(StringIO()):
                code = main(["--catalog", str(c), "--manifest", str(m)])
            return preflight(c, m), code

    def test_valid_pages_parity_is_only_precheck(self):
        item = report()
        result, code = self.check({"reports": [item]}, {"files": {item["path"].lstrip("/"): {}}})
        self.assertEqual(code, 0)
        self.assertEqual(result["verdict"], "PARITY_PRECHECK_ONLY")
        self.assertFalse(result["delivery_certified"])
        self.assertEqual(result["selected_probes"], 1)

    def test_missing_pages_report_blocks_before_deployment(self):
        first, second = report("a"), report("b", "2025-10-03T00:00:00Z")
        result, code = self.check({"reports": [first, second]},
                                  {"files": {first["path"].lstrip("/"): {}}})
        self.assertEqual(code, 2)
        self.assertEqual(result["reason_code"], "PAGES_MANIFEST_REPORT_MISMATCH")
        self.assertEqual(result["missing_selected_report_count"], 1)
        self.assertEqual(result["catalog_report_count"], 2)
        self.assertEqual(result["pages_report_count"], 1)
        self.assertNotIn("intel--", json.dumps(result))

    def test_multiple_missing_pages_reports_have_only_sanitized_counts(self):
        items = [report("a", "2025-10-02T00:00:00Z"),
                 report("b", "2025-10-03T00:00:00Z"),
                 report("c", "2025-10-04T00:00:00Z")]
        items[2]["title"] = "PRIVATE_REPORT_TITLE_DO_NOT_LOG"
        result, code = self.check(
            {"reports": items},
            {"files": {items[0]["path"].lstrip("/"): {}}},
        )
        self.assertEqual(code, 2)
        self.assertEqual(result["verdict"], "BLOCKED")
        self.assertFalse(result["delivery_certified"])
        self.assertEqual(result["reason_code"], "PAGES_MANIFEST_REPORT_MISMATCH")
        self.assertEqual(result["missing_selected_report_count"], 2)
        self.assertEqual(result["catalog_report_count"], 3)
        self.assertEqual(result["pages_report_count"], 1)
        self.assertNotIn("PRIVATE_REPORT_TITLE_DO_NOT_LOG", json.dumps(result))
        self.assertNotIn("intel--", json.dumps(result))

    def test_naive_timestamp_blocks(self):
        item = report(timestamp="2025-10-02T00:00:00")
        result, code = self.check({"reports": [item]}, {"files": {}})
        self.assertEqual(code, 2)
        self.assertEqual(result["reason_code"], "CATALOG_TIMESTAMP_NOT_EXPLICIT_UTC")

    def test_invalid_manifest_files_blocks(self):
        result, code = self.check({"reports": [report()]}, {"files": []})
        self.assertEqual(code, 2)
        self.assertEqual(result["reason_code"], "PAGES_MANIFEST_INVALID")

    def test_empty_catalog_blocks(self):
        result, code = self.check({"reports": []}, {"files": {}})
        self.assertEqual(code, 2)
        self.assertEqual(result["reason_code"], "CATALOG_EMPTY")

    def test_missing_files_block(self):
        with tempfile.TemporaryDirectory() as d:
            result = preflight(Path(d) / "absent-catalog", Path(d) / "absent-manifest")
        self.assertEqual(result["verdict"], "BLOCKED")
        self.assertFalse(result["delivery_certified"])

    def test_r2_first_empty_pages_manifest_is_not_delivery_proof(self):
        result, code = self.check({"reports": [report()]}, {"files": {}})
        self.assertEqual(code, 0)
        self.assertFalse(result["delivery_certified"])
        self.assertTrue(any("R2/Pages" in x for x in result["remaining_gates"]))

    def test_no_untrusted_report_details_leak(self):
        item = report(timestamp="SECRET_PRIVATE_REPORT_MARKER")
        item["title"] = "SECRET_PRIVATE_REPORT_MARKER"
        result, code = self.check({"reports": [item]}, {"files": {}})
        self.assertEqual(code, 2)
        self.assertNotIn("SECRET_PRIVATE_REPORT_MARKER", json.dumps(result))


class ManifestDiagnosisTests(unittest.TestCase):
    """2026-12-20: a manifest that is not a Pages manifest used to be an anonymous PAGES_MANIFEST_INVALID, and an absent or
    unparsable manifest was reported under a CATALOG_* code. reason_code is unchanged (consumers match on it); the diagnosis
    fields are additive and bounded. The local autopilot controller once wrote its own artifact digest to
    dist/deployment_manifest.json, which is exactly the FOREIGN_ARTIFACT_LIST_SCHEMA case."""

    def run_case(self, manifest_text, catalog=None, write_manifest=True):
        with tempfile.TemporaryDirectory() as d:
            c, m = Path(d) / "catalog.json", Path(d) / "manifest.json"
            c.write_text(json.dumps(catalog if catalog is not None else {"reports": [report()]}), encoding="utf-8")
            if write_manifest:
                m.write_text(manifest_text, encoding="utf-8")
            buf = StringIO()
            with redirect_stdout(buf):
                code = main(["--catalog", str(c), "--manifest", str(m)])
            return preflight(c, m), code, buf.getvalue()

    def test_autopilot_controller_digest_is_named_not_misread(self):
        digest = {"generated_at_utc": "2026-12-20T02:52:27Z", "hold_id": "hold-SENSITIVE-ID", "hold_enforced": True,
                  "artifact_count": 1, "artifacts": [{"path": "api/feed.json", "bytes": 10, "sha256": "0" * 64}]}
        result, code, out = self.run_case(json.dumps(digest))
        self.assertEqual(code, 2)
        self.assertEqual(result["verdict"], "BLOCKED")
        self.assertFalse(result["delivery_certified"])
        self.assertEqual(result["reason_code"], "PAGES_MANIFEST_INVALID")
        self.assertEqual(result["failed_artifact"], "manifest")
        self.assertEqual(result["manifest_diagnosis"], "FOREIGN_ARTIFACT_LIST_SCHEMA")
        self.assertNotIn("hold-SENSITIVE-ID", out)
        self.assertNotIn("api/feed.json", out)

    def test_each_manifest_shape_has_one_bounded_diagnosis(self):
        cases = {
            "MANIFEST_NOT_OBJECT": "[]",
            "MANIFEST_FILES_MISSING": json.dumps({"total_files": 3}),
            "MANIFEST_FILES_NOT_OBJECT": json.dumps({"files": []}),
            "SCHEMA_ID_UNEXPECTED": json.dumps({"schema": "something_else_v9", "files": {}}),
        }
        for expected, text in cases.items():
            with self.subTest(expected):
                result, code, _ = self.run_case(text)
                self.assertEqual(code, 2)
                self.assertEqual(result["reason_code"], "PAGES_MANIFEST_INVALID")
                self.assertEqual(result["manifest_diagnosis"], expected)
                self.assertEqual(result["failed_artifact"], "manifest")

    def test_canonical_schema_id_is_accepted_and_schema_less_legacy_manifest_still_is(self):
        item = report()
        files = {item["path"].lstrip("/"): {"sha256": "a" * 64, "size": 5}}
        for manifest in ({"schema": "sentinel_apex_deployment_manifest_v1", "files": files}, {"files": files}):
            result, code, _ = self.run_case(json.dumps(manifest), {"reports": [item]})
            self.assertEqual(code, 0)
            self.assertEqual(result["verdict"], "PARITY_PRECHECK_ONLY")
            self.assertNotIn("failed_artifact", result)
            self.assertNotIn("manifest_diagnosis", result)

    def test_absent_or_unparsable_manifest_is_attributed_to_the_manifest_with_reason_code_unchanged(self):
        absent, code, _ = self.run_case("", write_manifest=False)
        self.assertEqual((code, absent["verdict"], absent["failed_artifact"]), (2, "BLOCKED", "manifest"))
        self.assertEqual(absent["reason_code"], "CATALOG_IO_ERROR", "legacy reason_code is pinned for existing consumers")
        broken, code, _ = self.run_case("{not json")
        self.assertEqual((code, broken["failed_artifact"]), (2, "manifest"))
        self.assertEqual(broken["reason_code"], "CATALOG_JSON_INVALID")

    def test_catalog_and_selection_failures_keep_their_own_attribution(self):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d) / "manifest.json"
            m.write_text(json.dumps({"files": {}}), encoding="utf-8")
            self.assertEqual(preflight(Path(d) / "absent-catalog.json", m)["failed_artifact"], "catalog")
        empty, code, _ = self.run_case(json.dumps({"files": {}}), {"reports": []})
        self.assertEqual((code, empty["reason_code"], empty["failed_artifact"]), (2, "CATALOG_EMPTY", "selection"))

    def test_diagnosis_is_deterministic_and_output_is_stable(self):
        digest = json.dumps({"artifacts": []})
        first, _, out1 = self.run_case(digest)
        second, _, out2 = self.run_case(digest)
        self.assertEqual(first, second)
        self.assertEqual(out1, out2)
        self.assertEqual(json.loads(out1), first)
        self.assertEqual(list(json.loads(out1)), sorted(json.loads(out1)))


if __name__ == "__main__":
    unittest.main()
