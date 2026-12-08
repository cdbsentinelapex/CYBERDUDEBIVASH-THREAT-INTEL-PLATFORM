"""P0 R39 — provenance from observed RSS bytes, never from invented defaults.

The digest is a fingerprint of the *captured RSS entry fields*, not a
publisher-signed checksum or a cryptographic attestation of article truth.
Retrieval time must be supplied by the caller at the actual fetch boundary.
Unknown source trust and publication time intentionally remain absent.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlsplit

_TRUST_FILE = Path(__file__).resolve().parents[1] / "data/quality/source_trust_scores.json"


def _host(url: str) -> str:
    if not isinstance(url, str):
        return ""
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in ("https", "http"):
            return ""
        return (parsed.hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def _utc_stamp(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        return ""
    try:
        d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            d = parsedate_to_datetime(value)
        except (ValueError, TypeError, IndexError):
            return ""
    if not d.tzinfo:
        return ""  # Do not assume ambiguous time zone.
    d = d.astimezone(timezone.utc)
    if d.year < 2000:
        return ""
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def _verified_trust(host: str, registry: Path) -> float | None:
    if not host or not registry.is_file():
        return None
    try:
        source = json.loads(registry.read_text(encoding="utf-8"))
        observed = source.get("trust_scores", {}).get(host)
        if not isinstance(observed, dict):
            return None
        raw = observed.get("trust_score")
        score = float(raw)
        if not math.isfinite(score) or score <= 0 or score > 1:
            return None
        return round(score * 10, 2)
    except (OSError, ValueError, TypeError):
        return None



_GHSA_ID = re.compile(r"^GHSA-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}$")


def capture_ghsa_api_evidence(advisory: dict, retrieved_at: str,
                              registry: Path = _TRUST_FILE) -> dict:
    """Provenance from one fetched public GitHub Advisory REST record.

    A digest fingerprints the *observed API JSON*, not article truth or a
    publisher signature. One REST record is ONE evidence artifact, never two.
    Unknown trust, missing published_at, wrong GHSA IDs and non-GitHub URLs
    stay ineligible under the unchanged downstream prewrite gate.
    """
    if not isinstance(advisory, dict):
        return {}
    advisory_id = advisory.get("ghsa_id")
    url = advisory.get("html_url")
    if not isinstance(advisory_id, str) or not _GHSA_ID.fullmatch(advisory_id):
        return {}
    if not isinstance(url, str):
        return {}
    try:
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or parsed.hostname != "github.com"
                or parsed.username is not None or parsed.password is not None
                or parsed.port not in (None, 443)
                or parsed.path != "/advisories/" + advisory_id
                or parsed.query or parsed.fragment):
            return {}
    except ValueError:
        return {}

    observed_at = _utc_stamp(retrieved_at)
    if not observed_at:
        return {}
    # Do not let Python 3.15's hour-24 normalization attest invalid source
    # publication clocks, or use created_at as a substitute for published_at.
    original = advisory.get("published_at")
    if not isinstance(original, str) or not re.match(
        r"^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d"
        r"(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$", original
    ):
        return {}
    published_at = _utc_stamp(original)
    if not published_at:
        return {}
    try:
        pub = datetime.fromisoformat(published_at.replace("Z", "+00:00"))
        retrieval = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
    except ValueError:
        return {}
    if pub > retrieval + timedelta(minutes=5):
        return {}

    digest = hashlib.sha256(json.dumps(
        advisory, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")).hexdigest()
    evidence = {
        "source_name": "github.com",
        "source_domain": "github.com",
        "source_url": url,
        "retrieval_timestamp": observed_at,
        "publication_timestamp": published_at,
        "content_hash": digest,
        "content_hash_scope": "captured_ghsa_api_record_sha256",
        "evidence_count": 1,
        "evidence_basis": ["captured_github_advisory_api"],
    }
    score = _verified_trust("github.com", registry)
    if score is not None:
        evidence["trust_score"] = score
    return evidence


def capture_rss_evidence(entry: dict, feed_url: str, retrieved_at: str,
                         registry: Path = _TRUST_FILE) -> dict:
    """Preserve only fields observed in an actual RSS/Atom collection."""
    if not isinstance(entry, dict):
        return {}
    host = _host(feed_url)
    article_url = entry.get("link", "")
    if not host or not _host(article_url):
        return {}
    when = _utc_stamp(retrieved_at)
    if not when:
        return {}
    raw_title = entry.get("title", "") or ""
    raw_summary = entry.get("summary", "") or ""
    raw_content = entry.get("content", "") or ""
    if not any(isinstance(v, str) and v.strip() for v in (raw_title, raw_summary, raw_content)):
        return {}
    original = {"title": raw_title, "summary": raw_summary, "content": raw_content, "link": article_url}
    digest = hashlib.sha256(json.dumps(original, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    result = {
        "source_name": host,
        "source_domain": host,
        "source_url": article_url,
        "retrieval_timestamp": when,
        "content_hash": digest,
        "content_hash_scope": "rss_entry_fields_sha256",
        "evidence_count": 1,
        "evidence_basis": ["captured_rss_entry"],
    }
    pub = _utc_stamp(entry.get("published", "") or entry.get("published_at", ""))
    if pub:
        try:
            if datetime.fromisoformat(pub.replace("Z", "+00:00")) <= datetime.fromisoformat(when.replace("Z", "+00:00")) + timedelta(minutes=5):
                result["publication_timestamp"] = pub
        except ValueError:
            pass
    trust = _verified_trust(host, registry)
    if trust is not None:
        result["trust_score"] = trust
    return result


def append_fetched_article_evidence(provenance: dict, fetched: dict | None) -> dict:
    """Second distinct retrieved artifact, never a fabricated second source."""
    updated = dict(provenance or {})
    if not isinstance(fetched, dict) or fetched.get("fetch_status") != "success":
        return updated
    body = fetched.get("full_text")
    if not isinstance(body, str) or not body.strip() or not updated.get("content_hash"):
        return updated
    updated["evidence_count"] = 2
    updated["evidence_basis"] = ["captured_rss_entry", "separately_fetched_article"]
    updated["article_content_hash"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return updated


# --------------------------------------------------------------------------------------------------- NVD CVE API 2.0
_NVD_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
# NVD API 2.0 emits ``2026-12-08T10:15:07.347`` (zone-less, fractional seconds). A zone, when present, must be explicit and in range.
_NVD_STAMP = re.compile(
    r"^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?(?P<zone>Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)?$"
)
_NVD_HOST = "nvd.nist.gov"
NVD_WINDOW_TOLERANCE = timedelta(seconds=1)


def _nvd_instant(value: object, window: tuple | None) -> tuple[str, str]:
    """``(canonical UTC second, basis)`` for one NVD timestamp, or ``("", "")`` when it cannot be attested.

    An explicit zone is honoured. A zone-less stamp is attested ONLY against the UTC query window the caller actually submitted and the provider
    honoured: the instant, read as UTC, must fall inside ``window`` (+/- 1 s). That is evidence the zone is UTC, not an assumption of it; with no
    window the stamp stays unattested (same rule the GHSA builder applies to ambiguous clocks). Canonical form: UTC, second precision, truncated."""
    if not isinstance(value, str):
        return "", ""
    m = _NVD_STAMP.match(value)
    if not m:
        return "", ""
    try:
        if m.group("zone"):
            d = datetime.fromisoformat(value.replace("Z", "+00:00"))
            basis = "source_explicit_zone"
        else:
            if not window or len(window) != 2:
                return "", ""
            d = datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
            start, end = window
            if not (isinstance(start, datetime) and isinstance(end, datetime) and start.tzinfo and end.tzinfo):
                return "", ""
            if d < start - NVD_WINDOW_TOLERANCE or d > end + NVD_WINDOW_TOLERANCE:
                return "", ""
            basis = "nvd_zoneless_utc_verified_against_query_window"
    except ValueError:
        return "", ""
    d = d.astimezone(timezone.utc)
    if d.year < 2000:
        return "", ""
    return d.strftime("%Y-%m-%dT%H:%M:%SZ"), basis


def capture_nvd_api_evidence(cve: dict, retrieved_at: str, window: tuple | None = None,
                             registry: Path = _TRUST_FILE) -> dict:
    """Provenance from ONE fetched NVD CVE API 2.0 record (the ``cve`` object of a ``vulnerabilities`` entry).

    * ``retrieval_timestamp``: the instant the response that carried the record was received (caller-supplied at the fetch boundary).
    * ``publication_timestamp``: the record's own ``published`` (original publication), never ``lastModified``; kept apart from
      ``source_modified_timestamp`` (``lastModified``, optional) and from the platform's own times, which this function never writes.
    * ``content_hash``: SHA-256 of the observed record, canonical JSON (sorted keys, compact separators, UTF-8, no ASCII escaping); scope is
      recorded in ``content_hash_scope``. It fingerprints what NVD sent, not a signed attestation.
    * ``trust_score``: only from the reviewed registry (0..1 scaled to 0..10); unknown host -> field absent (record stays ineligible).
    * ``evidence_count``: 1 - one captured artifact, never inflated.

    Anything that cannot be attested returns ``{}``; nothing is defaulted, rebased or repaired."""
    if not isinstance(cve, dict):
        return {}
    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not _NVD_CVE_ID.fullmatch(cve_id):
        return {}
    observed_at = _utc_stamp(retrieved_at)
    if not observed_at:
        return {}
    published_at, basis = _nvd_instant(cve.get("published"), window)
    if not published_at:
        return {}
    try:
        pub = datetime.fromisoformat(published_at.replace("Z", "+00:00"))
        retrieval = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
    except ValueError:
        return {}
    if pub > retrieval + timedelta(minutes=5):
        return {}
    digest = hashlib.sha256(json.dumps(
        cve, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")).hexdigest()
    evidence = {
        "source_name": _NVD_HOST,
        "source_domain": _NVD_HOST,
        "source_url": f"https://{_NVD_HOST}/vuln/detail/{cve_id}",
        "retrieval_timestamp": observed_at,
        "publication_timestamp": published_at,
        "publication_timestamp_basis": basis,
        "content_hash": digest,
        "content_hash_scope": "captured_nvd_cve_api_record_sha256",
        "evidence_count": 1,
        "evidence_basis": ["captured_nvd_cve_api_record"],
    }
    modified_at, _ = _nvd_instant(cve.get("lastModified"), window) if cve.get("lastModified") else ("", "")
    if modified_at:
        evidence["source_modified_timestamp"] = modified_at
    score = _verified_trust(_NVD_HOST, registry)
    if score is not None:
        evidence["trust_score"] = score
    return evidence
