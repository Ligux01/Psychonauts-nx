"""Original engine continuation beyond MUL/SETO, through actual reached services."""
import json,os,struct,unittest
from tools.pipeline import automatic_startup as B;from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V;from tools.contracts import guest_process as P;from tools.contracts import initializer_spec as J
from tools.contracts.startup_fixture import get
from tools.graphics.window_host import WindowHost
from tools.pipeline.arm64_audit import target_settings,binary_name
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable')
class OriginalEngineContinuation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        profile=json.loads((V.ROOT/'manifests/profiles/engine_startup_profile.json').read_text())
        cls.budgets=dict(profile['budgets'],timing_profile='standard',continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,extra_roots=tuple(int(a,0)for a in profile['extra_roots']),indirect_edges=profile['indirect_edges'])
        cls.targets=('native','aarch64') if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1' else ('native',)
        cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
        t,cls.plan,cls.path,_,_=get(1648,cls.budgets)
        for target in cls.targets:W.build(M.load(cls.path),cls.plan['group'],target=target)
    def sample(self,target='native',opt='O2',flat=False,patch=(),stop=None):
        t,plan,path,code,ins=get(1648,self.budgets);c=t.make_case(0);v=t.make_vector(c,0)
        if patch:
            memory=bytearray(v[3])
            for a,raw in patch:
                off=P.memory_offset(t.process(),a,len(raw),P.R|P.W);memory[off:off+len(raw)]=raw
            v=(*v[:3],bytes(memory))
        env=dict(os.environ);env.pop('PSYCHONAUTS_TEST_FLAT',None)
        if flat:env['PSYCHONAUTS_TEST_FLAT']='1'
        if stop:env['PSYCHONAUTS_CPP_STOP_TOKEN']=t.imports[stop]['token']
        from unittest.mock import patch as env_patch
        with env_patch.dict(os.environ,env,clear=True):o=t.oracle(code,ins,v,c,0)
        n=W.S.native(path.parent/binary_name(opt,target),v,W.K.CRT_HANDOFF,extra_words=t.EXTRA_WORDS,input_words=t.services(c,0),runner=target_settings(target)[3],env=env)
        self.assertEqual(t.compare(n,o,v,c,0),[],getattr(t,'last_wire_differences',None));return t,v,o,n
    def test_original_engine_all_architectures_optimizations_and_dispatch_modes(self):
        for target in self.targets:
            for opt in ('O0','O2'):
                for flat in (False,True):
                    with self.subTest(target=target,opt=opt,flat=flat):
                        t,v,o,n=self.sample(target,opt,flat)
                        self.assertEqual(len(t.addresses),1789);self.assertEqual(t.execution_summary['executed'],1772)
                        self.assertEqual(t.execution_summary['returned'],1760)
                        self.assertEqual(t.execution_summary['blocker']['name'],'_snprintf')
                        self.assertEqual(t.execution_summary['blocker']['site'],'0x6a90ec')
                        self.assertIn(0x6a626c,o['trace']);self.assertEqual(o['function_counts'][0x6a61c0],[2,2])
                        self.assertEqual(o['function_counts'][0x4f8f60],[1,1])
                        self.assertEqual(o['function_counts'][0x534f50],[1,0])
                        self.assertEqual(P.read32(t.process(),o['memory'],J.CRT+0xe00),2)
                        for i in range(2):
                            ptr=P.read32(t.process(),o['memory'],J.CRT+0xe04+8*i);identifier=P.read32(t.process(),o['memory'],J.CRT+0xe08+8*i)
                            off=P.memory_offset(t.process(),ptr+4,1)
                            self.assertTrue(o['memory'][off]&1);self.assertEqual(P.read32(t.process(),n['memory'],ptr+8),identifier)
    def test_callback_entry_stop_and_registry_capacity_remain_real_boundaries(self):
        for target in self.targets:
            t,v,o,n=self.sample(target,stop='SteamAPI_RegisterCallback')
            self.assertEqual(o['stop'][0],8);self.assertEqual(P.read32(t.process(),o['memory'],J.CRT+0xe00),0)
            t,v,o,n=self.sample(target,patch=((J.CRT+0xe00,struct.pack('<I',32)),))
            self.assertEqual(o['stop'][:2],[8,int(t.imports['SteamAPI_RegisterCallback']['token'],16)])
            self.assertEqual(P.read32(t.process(),o['memory'],J.CRT+0xe00),32)
    def test_global_object_cell_vtable_proof_and_window_callback_are_both_retained(self):
        plan,path=B.prepare(1648,**self.budgets)
        edge=plan['approved_indirect_edges'][0x465c8f]
        self.assertEqual((edge['vtable'],edge['target']),(0x70dc64,0x534f50))
        deps=M.CONTRACTS[B.ID]['callback_dependencies']['auto_004659c0']
        self.assertIn('auto_00534f50',deps);self.assertIn('auto_00465e00',deps)
        bad=dict(self.budgets);bad['indirect_edges']=[*bad['indirect_edges'][:-1],dict(site='0x465c8f',slot='0x70dc68',target='0x534f51')]
        with self.assertRaises(ValueError):B.prepare(1648,**bad)
