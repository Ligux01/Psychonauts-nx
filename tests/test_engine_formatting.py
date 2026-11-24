"""Original continued engine prefix, independent x86 plus all native/A64 modes."""
import json,os,unittest
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V;from tools.contracts import guest_process as P
from tools.contracts.startup_fixture import get
from tools.graphics.window_host import WindowHost
from tools.pipeline.arm64_audit import target_settings,binary_name
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable')
class OriginalEngineFormatting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        profile=json.loads((V.ROOT/'manifests/profiles/engine_formatting_profile.json').read_text())
        cls.budgets=dict(profile['budgets'],timing_profile='standard',continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,extra_roots=tuple(int(a,0)for a in profile['extra_roots']),indirect_edges=profile['indirect_edges'])
        cls.targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
        cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
        t,cls.plan,cls.path,_,_=get(1648,cls.budgets)
        for target in cls.targets:W.build(M.load(cls.path),cls.plan['group'],target=target)
    def sample(self,target='native',opt='O2',flat=False,stop=None):
        t,plan,path,code,ins=get(1648,self.budgets);case=t.make_case(0);v=t.make_vector(case,0)
        env=dict(os.environ);env.pop('PSYCHONAUTS_TEST_FLAT',None)
        if flat:env['PSYCHONAUTS_TEST_FLAT']='1'
        if stop:env['PSYCHONAUTS_CPP_STOP_TOKEN']=t.imports[stop]['token']
        from unittest.mock import patch
        with patch.dict(os.environ,env,clear=True):o=t.oracle(code,ins,v,case,0)
        n=W.S.native(path.parent/binary_name(opt,target),v,W.K.CRT_HANDOFF,extra_words=t.EXTRA_WORDS,input_words=t.services(case,0),runner=target_settings(target)[3],env=env)
        self.assertEqual(t.compare(n,o,v,case,0),[],getattr(t,'last_wire_differences',None));return t,o
    def test_all_architectures_optimizations_and_dispatch_preserve_complete_state(self):
        for target in self.targets:
            for opt in ('O0','O2'):
                for flat in (False,True):
                    with self.subTest(target=target,opt=opt,flat=flat):
                        t,o=self.sample(target,opt,flat);s=t.execution_summary
                        self.assertEqual((len(t.addresses),s['executed'],s['returned']),(1794,1777,1765))
                        self.assertEqual((s['blocker']['name'],s['blocker']['site']),('FindFirstFileA','0x5358dd'))
                        self.assertEqual(o['function_counts'][0x6a8490],[1,1]);self.assertEqual(o['function_counts'][0x536bd0],[1,1])
                        self.assertEqual(o['function_counts'][0x6a6ad0],[1,1])
                        names={r['name'] for r in o['service_owners']}
                        self.assertTrue({'_snprintf','GetFileAttributesA','vsprintf_s','_vsnprintf'}.issubset(names))
                        self.assertIn(dict(operation='attributes',name='migrated.txt',exists=False,error=2),o['file_events'])
    def test_each_new_import_remains_an_independent_before_effects_negative_boundary(self):
        for target in self.targets:
            for name in ('_snprintf','GetFileAttributesA','vsprintf_s','_vsnprintf'):
                with self.subTest(target=target,import_name=name):
                    t,o=self.sample(target,stop=name);self.assertEqual(o['stop'][:2],[8,int(t.imports[name]['token'],16)])
                    self.assertEqual(o['cpp_services'][-1][6:8],[0,0])
