import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import copy, datetime as dt, unittest
from verify_customer_delivery import evaluate, unique_object, invalid_constant
class AcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.now=dt.datetime(2026,12,6,18,tzinfo=dt.timezone.utc)
        self.g='2026-12-06T14:02:16Z'
        self.h={'status':'ok','advisory_count':2,'intelligence':{'status':'fresh','generated_at':self.g}}
        self.f={'generated_at':self.g,'count':2,'items':[{'id':'a'},{'id':'b'}]}
        self.l=copy.deepcopy(self.f)
    def check(self):return evaluate(self.h,self.f,self.l,self.now)
    def test_pass(self):self.assertTrue(self.check()['same_id_set'])
    def test_reordered(self):self.l['items'].reverse();self.check()
    def test_stale(self):self.now+=dt.timedelta(hours=3);self.assertRaises(ValueError,self.check)
    def test_future(self):self.now-=dt.timedelta(hours=5);self.assertRaises(ValueError,self.check)
    def test_generation_mismatch(self):self.l['generated_at']='2026-12-06T14:03:16Z';self.assertRaises(ValueError,self.check)
    def test_duplicate_id(self):self.l['items'][1]['id']='a';self.assertRaises(ValueError,self.check)
    def test_count_mismatch(self):self.f['count']=1;self.assertRaises(ValueError,self.check)
    def test_id_drift(self):self.l['items'][1]['id']='c';self.assertRaises(ValueError,self.check)
    def test_health_degraded(self):self.h['status']='degraded';self.assertRaises(ValueError,self.check)
    def test_empty(self):self.f['items']=[];self.f['count']=0;self.assertRaises(ValueError,self.check)
    def test_anonymous_health_view_withholds_the_count_so_feed_parity_decides(self):
        self.h={'status':'ok','view':'public','intelligence':{'status':'fresh','generated_at':self.g}}
        r=self.check();self.assertEqual(r['health_count_basis'],'WITHHELD_BY_ANONYMOUS_HEALTH_VIEW');self.assertEqual(r['count'],2)
    def test_anonymous_view_still_fails_on_feed_disagreement(self):
        self.h={'status':'ok','view':'public','intelligence':{'status':'fresh','generated_at':self.g}}
        self.l['items'].append({'id':'c'});self.l['count']=3;self.assertRaises(ValueError,self.check)
    def test_full_view_without_a_count_is_not_silently_accepted(self):
        del self.h['advisory_count'];self.assertRaises(KeyError,self.check)
    def test_full_view_count_still_must_match(self):
        self.h['advisory_count']=3;self.assertRaises(ValueError,self.check)
    def test_duplicate_json_key(self):self.assertRaises(ValueError,unique_object,[('x',1),('x',2)])
    def test_invalid_constant(self):self.assertRaises(ValueError,invalid_constant,'NaN')
if __name__=='__main__':unittest.main()
