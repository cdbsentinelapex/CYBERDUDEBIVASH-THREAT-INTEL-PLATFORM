from datetime import datetime, timezone
import pytest
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ops" / "actions_budget"))
import actions_scope_check as a

NOW=datetime(2026,12,6,18,14,4,tzinfo=timezone.utc)

def rows(day=0,hour=0):
    r={i:{'day':0,'hour':0} for i in a.SCOPE}; r[next(iter(r))]={'day':day,'hour':hour}; return r

@pytest.mark.parametrize('day,hour,inc,state',[(0,0,1,'BELOW_WARNING_NOT_ADMISSION'),(29,0,1,'HOLD_WARNING_REVIEW'),(31,3,1,'HOLD_WARNING_REVIEW'),(47,0,1,'HOLD_CONTAINMENT'),(59,0,1,'HOLD_CEILING'),(9,9,1,'HOLD_CEILING'),(60,0,0,'HOLD_CEILING')])
def test_limits(day,hour,inc,state):
    x=a.assess(rows(day,hour),inc); assert x['state']==state and x['authorized_new_runs']==0

@pytest.mark.parametrize('day,hour',[(None,0),(True,0),(-1,0),(1,2),(1,False),(1,-1)])
def test_invalid(day,hour):
    assert a.assess(rows(day,hour),0)['state']=='HOLD_INVALID_COUNTS'

def test_missing():
    r=rows(); r.pop(next(iter(r))); assert a.assess(r,0)['state']=='HOLD_INCOMPLETE_SCOPE'

@pytest.mark.parametrize('body',[None,{}, {'total_count':True,'workflow_runs':[{}]}, {'total_count':-1,'workflow_runs':[]},{'total_count':2,'workflow_runs':[]},{'total_count':0,'workflow_runs':[{}]}])
def test_count_invalid(body):
    with pytest.raises(ValueError): a.count(body)

def fake(path, fields, timeout):
    if path.startswith('repositories/'):
        rid=int(path.split('/')[-1]); return {'id':rid,'full_name':f'{a.OWNER}/{a.SCOPE[rid]}','archived':False}
    assert fields['per_page']=='1'; assert fields['created'].endswith('..2026-12-06T18:14:04Z'); return {'total_count':0,'workflow_runs':[]}

def test_full_scope():
    x=a.collect(fake,now=NOW,candidate_runs=1); assert x['complete_repos']==8 and x['requests']==24 and x['authorized_new_runs']==0

def test_bad_identity():
    def bad(path, fields, timeout):
        if path==f'repositories/{next(iter(a.SCOPE))}': return {'id':42,'full_name':'wrong/repo','archived':False}
        return fake(path,fields,timeout)
    x=a.collect(bad,now=NOW); assert x['complete_repos']==7 and x['state']=='HOLD_INCOMPLETE_SCOPE' and x['requests']==22

def test_failed_request():
    def bad(path, fields, timeout):
        if 'actions/runs' in path: raise OSError('hidden secret')
        return fake(path,fields,timeout)
    x=a.collect(bad,now=NOW); assert x['complete_repos']==0 and 'hidden secret' not in str(x) and x['authorized_new_runs']==0

def test_deadline():
    ticks=iter([0,91,91]); x=a.collect(fake,now=NOW,clock=lambda:next(ticks)); assert x['requests']==0 and x['state']=='HOLD_INCOMPLETE_SCOPE'

def test_candidate_bad():
    with pytest.raises(ValueError): a.assess(rows(),11)
