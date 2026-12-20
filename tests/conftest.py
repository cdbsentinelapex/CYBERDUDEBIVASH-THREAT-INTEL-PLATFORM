"""
conftest.py — CyberDudeBivash SENTINEL APEX ULTRA
Pytest shared fixtures and configuration for the full test suite.
"""
import os
import sys
import json
import pytest

# Ensure project root is on the path so agent.* imports work
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# agent/config.py calls sys.exit(1) at import time when CDB_JWT_SECRET is unset.
# In CI the real secret is injected via GitHub secrets; locally we provide a
# dummy sentinel so collection succeeds.  setdefault() never overwrites a real value.
os.environ.setdefault("CDB_JWT_SECRET", "pytest-dummy-secret-not-for-production")


# ─── Portable-pipeline test isolation ──────────────────────────────────────────
# ops/portable_pipeline/loader.py evicts helper modules cached from ANOTHER checkout from sys.modules so a sealed workspace never reads
# sibling scripts of a different tree. That is required inside the dedicated pipeline process, but in a shared pytest session it leaves the
# next test importing the same helper with a second module object (different exception classes, monkeypatches that no longer apply):
# R10's tests/test_customer_ready_latest.py::test_protocol_single_snapshot_and_fail_closed failed only after the whole test_portable_* family ran.
# Restore the interpreter's module table after each portable test module. Scoped by file name; no other test is affected.
@pytest.fixture(autouse=True, scope="module")
def _portable_tests_do_not_leak_module_state(request):
    if not request.module.__name__.rsplit(".", 1)[-1].startswith("test_portable_"):
        yield
        return
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    before = dict(sys.modules)
    yield
    for name, mod in before.items():
        if sys.modules.get(name) is not mod:           # evicted or replaced by a workspace copy
            sys.modules[name] = mod
    for name in set(sys.modules) - set(before):        # helpers first imported from a throw-away workspace outside this checkout
        origin = getattr(sys.modules[name], "__file__", None)
        if origin and not os.path.abspath(origin).startswith(repo + os.sep):
            del sys.modules[name]


# ─── Tracked-report isolation ──────────────────────────────────────────────────
# scripts/generate_intel_reports.py rewrites the tracked data/health/report_continuity_barrier.json on every run, and many tests run it as a
# subprocess with the repository as cwd. That is how the committed file came to hold fixture data (a /tmp manifest path, status DEGRADED) and
# why a clean checkout showed it as modified after the suite. The generator honours an optional CDB_BARRIER_REPORT_PATH; point it at a
# session-private file so no test can dirty tracked state. An explicit value from the caller still wins, and production never sets it.
@pytest.fixture(autouse=True, scope="session")
def _barrier_report_is_session_private(tmp_path_factory):
    name = "CDB_BARRIER_REPORT_PATH"
    owned = name not in os.environ
    if owned:
        os.environ[name] = str(tmp_path_factory.mktemp("barrier_report") / "report_continuity_barrier.json")
    try:
        yield
    finally:
        if owned:
            os.environ.pop(name, None)


# ─── Shared Sample Data ────────────────────────────────────────────────────────

SAMPLE_THREAT_TEXT = """
Emerging threat detected from 185.220.101.45 and C2 server at 45.33.32.156.
Malware hash: a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a
Phishing domain: evil-login.example-malware.com
Registry persistence: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\malware-svc
CVE-2024-12345 exploited in the wild.  CVE-2023-44487 also observed.
Contact attacker@darknet.org
Payload: dropper.exe downloaded from https://malware-cdn.evil.net/payload.zip
Private IP 192.168.1.1 should be excluded.
Loopback 127.0.0.1 should also be excluded.
"""

SAMPLE_RANSOMWARE_TEXT = """
LockBit 3.0 variant detected.  Ransomware encrypted files and deleted shadow copies.
vssadmin delete shadows used to destroy backups.
C2: 203.0.113.99  Ransom note found: YOUR_FILES_HAVE_BEEN_ENCRYPTED.txt
"""

SAMPLE_NATION_STATE_TEXT = """
APT41 nation-state actor exploiting supply chain vulnerability in widely-used library.
CVE-2024-99999 active exploitation confirmed by CISA KEV catalogue.
"""


@pytest.fixture
def sample_text():
    return SAMPLE_THREAT_TEXT


@pytest.fixture
def ransomware_text():
    return SAMPLE_RANSOMWARE_TEXT


@pytest.fixture
def sample_iocs():
    """Pre-built IOC dict matching SAMPLE_THREAT_TEXT extraction."""
    return {
        "ipv4": ["185.220.101.45", "45.33.32.156"],
        "domain": ["evil-login.example-malware.com", "malware-cdn.evil.net", "darknet.org"],
        "url": ["https://malware-cdn.evil.net/payload.zip"],
        "sha256": ["a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"],
        "md5": [],
        "sha1": [],
        "email": ["attacker@darknet.org"],
        "cve": ["CVE-2024-12345", "CVE-2023-44487"],
        "registry": ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\malware-svc"],
        "artifacts": ["dropper.exe"],
    }


@pytest.fixture
def empty_iocs():
    return {
        "ipv4": [], "domain": [], "url": [], "sha256": [],
        "md5": [], "sha1": [], "email": [], "cve": [], "registry": [], "artifacts": [],
    }


@pytest.fixture
def minimal_iocs():
    """Minimal IOC set that produces a LOW base risk score (~3-4/10).
    Used for signal-isolation tests where additional signals need headroom
    below the 10.0 ceiling to demonstrate their boost effect.
    v46.0 FIX: Prevents ceiling-collision in test_kev_boosts_score etc."""
    return {
        "ipv4": ["203.0.113.50"],
        "domain": [],
        "url": [],
        "sha256": [],
        "md5": [],
        "sha1": [],
        "email": [],
        "cve": ["CVE-2024-99999"],
        "registry": [],
        "artifacts": [],
    }


@pytest.fixture
def minimal_stix_bundle():
    """A minimal valid STIX 2.1 bundle for schema testing."""
    return {
        "type": "bundle",
        "id": "bundle--12345678-1234-1234-1234-123456789abc",
        "spec_version": "2.1",
        "objects": [
            {
                "type": "identity",
                "id": "identity--12345678-1234-1234-1234-123456789abc",
                "spec_version": "2.1",
                "created": "2024-01-01T00:00:00Z",
                "modified": "2024-01-01T00:00:00Z",
                "name": "CyberDudeBivash GOC",
                "identity_class": "organization",
            }
        ],
    }
