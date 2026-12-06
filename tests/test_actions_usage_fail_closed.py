import sys
from pathlib import Path
from datetime import datetime, timezone
from types import SimpleNamespace
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ops'/'local_factory'))
import actions_usage as au
LIMITS={'daily_run_cap':60,'hourly_burst_limit':10,'warn_fraction':.5,'critical_fraction':.8}
@pytest.mark.parametrize('sample',[au.Sample(None,None),au.Sample(31,None),au.Sample(None,3),au.Sample(0,0,'failed'),au.Sample(-1,0),au.Sample(0,-1),au.Sample(True,0),au.Sample(0,False),au.Sample(1.5,0),au.Sample(0,'0')])
def test_invalid_samples_not_green(sample):
    with pytest.raises(ValueError,match='incomplete or invalid'):
        au.classify(sample,LIMITS)

def test_sampler_inconsistent_counts():
    calls=[]
    def fake(argv,timeout_s,**kwargs):
        calls.append(argv)
        return SimpleNamespace(error='',timed_out=False,exit_code=0,tail=['3','4'][len(calls)-1])
    s=au.sample(fake,'owner/repo',datetime(2026,12,6,18,tzinfo=timezone.utc),{})
    assert s.total_24h==3 and s.total_1h is None and s.error
    assert len(calls)==2 and all(c[3]=='GET' for c in calls)
    with pytest.raises(ValueError): au.classify(s,LIMITS)

def test_valid_zero_is_still_valid():
    assert au.classify(au.Sample(0,0),LIMITS)[:2]==('ok',False)

def test_observed_warning():
    assert au.classify(au.Sample(31,3),LIMITS)[:2]==('warn',False)
