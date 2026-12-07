from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from customer_ready_historical_selection import (select_authorized_latest_probes, select_authorized_historical_probes, ReportSelectionBlocked)
CLOCK = datetime(2026, 12, 7, 3, tzinfo=timezone.utc)
BASE = 'https://intel.cyberdudebivash.com'

def fixtures():
    rows=[]
    for i in range(34):
        rid=f'intel--{i:024x}'
        path=f'/reports/2026/12/{rid}.html'
        rows.append(dict(id=rid,path=path,url=BASE+path,timestamp=(CLOCK-timedelta(hours=6)+timedelta(minutes=i)).isoformat().replace('+00:00','Z'),tlp='TLP:CLEAR'))
    stamp=(CLOCK-timedelta(hours=1)).isoformat().replace('+00:00','Z')
    local=dict(schema_version='1.0', generated_at=stamp,reports=rows)
    public=dict(schema_version='2.0.0',feed_type='customer_ready_catalog',generated_at=stamp,validated_at=CLOCK.isoformat().replace('+00:00','Z'),policy_version='1',total_candidates=34,customer_ready_count=17,withheld_count=17,total_reports=34,reports_listed=17,reports=[dict(r) for r in rows[:17]])
    return local, public

def choose(local, public, manifest=None):
    return select_authorized_latest_probes(local,public,manifest_files=manifest or {},now=CLOCK)

def test_incident_newest_15_withheld():
    local,public=fixtures()
    assert choose(local,public)==[r['url'] for r in reversed(public['reports'][-15:])]
    history=select_authorized_historical_probes(local,public,manifest_files={},now=CLOCK)
    assert len(history)==2 and not set(history)&set(choose(local,public))

@pytest.mark.parametrize('field,value', [('schema_version','1'),('feed_type','candidate'),('total_candidates',33),('customer_ready_count',0),('reports_listed',18),('policy_version',''),('validated_at','2026-12-07T06:00:00Z'),('generated_at','2026-12-05T00:00:00Z')])
def test_invalid_catalog(field,value):
    local,public=fixtures(); public[field]=value
    with pytest.raises(ReportSelectionBlocked): choose(local,public)

def test_generation_drift():
    local,public=fixtures(); local['generated_at']='2026-12-07T01:00:00Z'
    with pytest.raises(ReportSelectionBlocked,match='generation parity'): choose(local,public)

@pytest.mark.parametrize('field,value',[('tlp','TLP:AMBER'),('url','https://example.org/x'),('timestamp','2026-12-06T23:20:00Z'),('id','unbound')])
def test_public_row_invalid(field,value):
    local,public=fixtures(); public['reports'][-1][field]=value
    with pytest.raises(ReportSelectionBlocked): choose(local,public)

def test_local_tlp_denial():
    local,public=fixtures(); local['reports'][16]['tlp']='TLP:AMBER'
    with pytest.raises(ReportSelectionBlocked,match='not public in local'): choose(local,public)

def test_public_ready_not_in_manifest():
    local,public=fixtures(); manifest={r['path'][1:]:{} for r in local['reports'] if r['id']!=public['reports'][16]['id']}
    with pytest.raises(ReportSelectionBlocked): choose(local,public,manifest)

def test_empty_public():
    local,public=fixtures(); public.update(reports=[],reports_listed=0,customer_ready_count=0,withheld_count=34)
    with pytest.raises(ReportSelectionBlocked): choose(local,public)


# Protocol integration: use the actual Phase 2-5 logic and score calculation
# with an offline transport. No live requests or production writes.
@pytest.mark.parametrize("mode", ["stable", "missing_catalog", "ready_denial"])
def test_protocol_single_snapshot_and_fail_closed(monkeypatch, tmp_path, mode):
    import json
    import deployment_convergence_validator as dcv

    local, public = fixtures()
    class FixedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return CLOCK if tz is not None else CLOCK.replace(tzinfo=None)

    catalog = tmp_path / "index.json"
    catalog.write_text(json.dumps(local), encoding="utf-8")
    monkeypatch.setattr(dcv, "datetime", FixedClock)
    monkeypatch.setattr(dcv, "REPORTS_CATALOG_PATH", catalog)
    monkeypatch.setattr(dcv, "CONFIDENCE_OUT", tmp_path / "confidence.json")
    monkeypatch.setattr(dcv, "_load_same_run_prior_receipt", lambda: None)
    monkeypatch.setattr(dcv, "_load_feed", lambda: [{"title": "offline"}])
    monkeypatch.setattr(dcv, "_load_manifest", lambda: {"files": {}})
    monkeypatch.setattr(dcv, "phase1_pages_push_detection", lambda: dcv.PhaseResult(
        phase=1, name="offline", success=True, probes=[], duration_s=0, message="offline"))
    monkeypatch.setattr(dcv, "_bounded_wait", lambda *_: None)
    catalog_calls = []
    def fetch():
        catalog_calls.append(1)
        if len(catalog_calls) > 1:
            pytest.fail("generation rollover: a second catalog fetch is forbidden")
        if mode == "missing_catalog":
            raise OSError("offline unavailable")
        return public
    monkeypatch.setattr(dcv, "_fetch_live_customer_ready_catalog", fetch)
    ready_urls = {row["url"] for row in public["reports"]}
    denied_url = choose(local, public)[0]
    probes = []
    def batch(urls, label):
        results = []
        for url in urls:
            probes.append((label, url))
            if "/reports/" in url:
                assert url in ready_urls
            denied = mode == "ready_denial" and url == denied_url and label.startswith("Phase3")
            results.append(dcv.ProbeResult(
                url=url, status_code=404 if denied else 200, latency_ms=1.0,
                success=True, gate_rejected=denied,
            ))
        return results, len(results), 0
    monkeypatch.setattr(dcv, "_probe_batch", batch)
    assert dcv.run_convergence_protocol() == (0 if mode == "stable" else 1)
    assert len(catalog_calls) == 1
    report = json.loads(dcv.CONFIDENCE_OUT.read_text(encoding="utf-8"))
    current = {url for label, url in probes if label.startswith("Phase3")}
    history = {url for label, url in probes if label.startswith("Phase5")}
    assert not current & history
    if mode == "stable":
        assert len(current) == 15 and len(history) == 2
        assert report["classification"] == "DEPLOYMENT_STABLE"
        assert all(phase["success"] for phase in report["phases"])
    elif mode == "missing_catalog":
        assert not current and not history
        assert report["classification"] == "DEPLOYMENT_FAILED"
    else:
        assert sum(url == denied_url and label.startswith("Phase3") for label, url in probes) == 1
        assert report["classification"] == "DEPLOYMENT_FAILED"
        assert not report["phases"][2]["success"]
