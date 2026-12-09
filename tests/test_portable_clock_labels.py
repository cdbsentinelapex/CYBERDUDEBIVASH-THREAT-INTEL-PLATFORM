"""Clock and timezone consistency (P0-E, host finding 2026-12-09): a selftest log line read `15:21:30Z` while the adapter run id of the next minute read `095247Z`.

Cause (source): the repository's scripts configure logging with `datefmt="%Y-%m-%dT%H:%M:%SZ"`; Python's logging uses the LOCAL clock for %-fields, so on an IST host the literal `Z` labelled
IST wall time. Stored data is unaffected: every data timestamp in the ingest path is `datetime.now(timezone.utc)` or the tz-aware canonical parser. Offline, POSIX (needs time.tzset)."""
import logging
import os
import time
from datetime import datetime, timezone

import pytest

from tests.pp_support import REPO
from portable_pipeline import cli
from portable_pipeline.loader import load_script

pytestmark = pytest.mark.skipif(not hasattr(time, "tzset"), reason="needs time.tzset (POSIX)")
FMT = "%(asctime)s [true-ingestor] %(levelname)s: %(message)s"
DATEFMT = "%Y-%m-%dT%H:%M:%SZ"
INSTANT = 1796808167        # 2026-12-09T09:22:47Z


@pytest.fixture
def ist(monkeypatch):
    monkeypatch.setenv("TZ", "Asia/Kolkata")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def render(instant=INSTANT):
    rec = logging.LogRecord("x", logging.INFO, __file__, 1, "m", (), None)
    rec.created = instant
    return logging.Formatter(FMT, DATEFMT).format(rec)


def test_python_logging_labels_local_time_as_z_which_is_the_defect_found_on_the_host(ist, monkeypatch):
    monkeypatch.setattr(logging.Formatter, "converter", time.localtime)
    assert render().startswith("2026-12-09T14:52:47Z"), "an IST host renders local wall time under a Z label"


def test_the_pipeline_entry_point_makes_every_z_label_true_utc(ist, monkeypatch, capsys):
    monkeypatch.setattr(logging.Formatter, "converter", time.localtime)
    cli.main(["exit-codes"])
    assert logging.Formatter.converter is time.gmtime
    assert render().startswith("2026-12-09T09:22:47Z")


def test_stored_data_timestamps_do_not_depend_on_the_host_timezone(ist):
    ing = load_script(REPO, "true_intel_ingestor", "cdb_clock_label_ref")
    stamp = ing._utc_now()
    assert abs((datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).total_seconds()) < 5
    parsed = ing._parse_ts("2026-12-09T09:52:47Z")
    assert parsed.utcoffset().total_seconds() == 0 and ing._ts_to_str(parsed) == "2026-12-09T09:52:47Z"
    assert os.environ["TZ"] == "Asia/Kolkata" and time.timezone == -19800     # the zone really was IST while this ran
