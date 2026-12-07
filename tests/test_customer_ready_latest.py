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
