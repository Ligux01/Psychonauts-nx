"""Fixture cache must not cache mutable oracle state or stale contracts."""
import os,unittest
from unittest import mock
from tools.contracts import startup_fixture as F;from tools.validation import validate_recomp as V
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned executable')
class StartupFixtureReuse(unittest.TestCase):
    def setUp(self):F.clear()
    def test_reuses_decoding_with_fresh_mutable_adapter_and_contract(self):
        a,p,path,c,i=F.get(4,{})
        a.execution_summary['poison']=1;p['callbacks'].append(1)
        b,q,_,d,j=F.get(4,{})
        self.assertIsNot(a,b);self.assertEqual(b.execution_summary,{})
        self.assertNotEqual(p['callbacks'],q['callbacks']);self.assertIs(i,j);self.assertIs(c,d)
        self.assertEqual(F.STATS,dict(hits=1,misses=1))
    def test_environment_and_budget_changes_invalidate(self):
        F.get(4,{})
        with mock.patch.dict(os.environ,PSYCHONAUTS_INIT_STOP_TOKEN='0xfe000100'):F.get(4,{})
        F.get(4,dict(max_functions=49))
        self.assertEqual(F.STATS['misses'],3)
    def test_same_size_manifest_corruption_is_not_trusted(self):
        _,_,path,_,_=F.get(4,{});old=path.read_bytes()
        try:
            changed=bytearray(old);changed[-2]=ord(' ');path.write_bytes(changed)
            F.get(4,{})
            self.assertEqual(F.STATS['misses'],2)
        finally:path.write_bytes(old)
