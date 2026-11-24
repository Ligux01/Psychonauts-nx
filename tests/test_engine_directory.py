"""Original continued engine prefix, independent x86 plus all native/A64 modes."""
import json,os,unittest,hashlib,copy,struct
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V;from tools.contracts import guest_process as P
from tools.contracts.startup_fixture import get,fingerprint
from tools.graphics.window_host import WindowHost
from tools.pipeline.arm64_audit import target_settings,binary_name
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable')
class OriginalEngineDirectory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        profile=json.loads((V.ROOT/'manifests/profiles/engine_directory_profile.json').read_text())
        cls.budgets=dict(profile['budgets'],timing_profile='standard',continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,directory_services=True,extra_roots=tuple(int(a,0)for a in profile['extra_roots']),indirect_edges=profile['indirect_edges'])
        cls.targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
        cls.oracles={};cls.oracle_hits=0
        cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
        t,cls.plan,cls.path,_,_=get(1648,cls.budgets)
        cls.geometry=t.volume_geometry
        for target in cls.targets:W.build(M.load(cls.path),cls.plan['group'],target=target)
    def sample(self,target='native',opt='O2',flat=False,stop=None,tamper=False):
        t,plan,path,code,ins=get(1648,self.budgets);case=t.make_case(0);case["volume_geometry"]=self.geometry;v=t.make_vector(case,0)
        if tamper:
            m=bytearray(v[3]);struct.pack_into('<I',m,0x71d920-t.process()['base'],0x6a9141);v=(*v[:3],bytes(m))
        env=dict(os.environ);env.pop('PSYCHONAUTS_TEST_FLAT',None)
        if flat:env['PSYCHONAUTS_TEST_FLAT']='1'
        if stop:env['PSYCHONAUTS_CPP_STOP_TOKEN']=t.imports[stop]['token']
        from unittest.mock import patch
        # Target, C optimization and dispatch do not affect original x86.
        # Reuse only complete reference output for identical inputs/dependencies;
        # every native run and every comparison below remains fresh.
        key=(fingerprint(1648,self.budgets,W.R.verify_input()),tuple(v[0]),v[1],v[2],hashlib.sha256(v[3]).hexdigest(),json.dumps(case,sort_keys=True),stop)
        if key not in self.oracles:
            with patch.dict(os.environ,env,clear=True):o=t.oracle(code,ins,v,case,0)
            self.oracles[key]=(o,copy.deepcopy(t.execution_summary))
        else:
            type(self).oracle_hits+=1;o,summary=self.oracles[key];t.execution_summary=copy.deepcopy(summary)
        n=W.S.native(path.parent/binary_name(opt,target),v,W.K.CRT_HANDOFF,extra_words=t.EXTRA_WORDS,input_words=t.services(case,0),runner=target_settings(target)[3],env=env)
        self.assertEqual(t.compare(n,o,v,case,0),[],getattr(t,'last_wire_differences',None));return t,o
    def test_all_architectures_optimizations_and_dispatch_preserve_complete_state(self):
        for target in self.targets:
            for opt in ('O0','O2'):
                for flat in (False,True):
                    with self.subTest(target=target,opt=opt,flat=flat):
                        t,o=self.sample(target,opt,flat);s=t.execution_summary
                        self.assertEqual((len(t.addresses),s['executed'],s['returned']),(1797,1782,1770))
                        self.assertEqual((s['blocker']['name'],s['blocker']['site']),('CreateFileA','0x6a82ae'))
                        self.assertEqual(o['function_counts'][0x6a8490],[1,1]);self.assertEqual(o['function_counts'][0x536bd0],[1,1])
                        self.assertEqual(o['function_counts'][0x6a6ad0],[19,19])
                        names={r['name'] for r in o['service_owners']}
                        self.assertTrue({'_snprintf','GetFileAttributesA','vsprintf_s','_vsnprintf'}.issubset(names))
                        self.assertIn(dict(operation='attributes',name='migrated.txt',exists=False,error=2),o['file_events'])
                        self.assertEqual(o['find_handles_live'],0)
                        operations={e['operation']for e in o['directory_events']}
                        self.assertEqual(operations,{'FindFirstFileA','FindNextFileA','FindClose'})
                        self.assertTrue(any(e['name']=='profile 1'for e in o['directory_events']))
                        self.assertTrue(any(e['name']=='steam_autocloud.vdf'for e in o['directory_events']))
                        self.assertEqual(s['blocker']['arguments'][1:],['0x40000000','0x0','0x0','0x2','0x80','0x0'])
                        self.assertEqual(o['cpp_services'][-1][6:8],[0,0])
    def test_each_new_import_remains_an_independent_before_effects_negative_boundary(self):
        for target in self.targets:
            for name in ('FindFirstFileA','FindNextFileA','FindClose','_stricmp'):
                with self.subTest(target=target,import_name=name):
                    t,o=self.sample(target,stop=name);self.assertEqual(o['stop'][:2],[8,int(t.imports[name]['token'],16)])
                    self.assertEqual(o['cpp_services'][-1][6:8],[0,0])

    def test_new_vtable_guard_rejects_tampered_target_before_call(self):
        for target in self.targets:
            t,o=self.sample(target,tamper=True)
            self.assertEqual(o['stop'][:2],[9,0x535be4])
            self.assertEqual(o['function_counts'][0x6a9140],[0,0])
