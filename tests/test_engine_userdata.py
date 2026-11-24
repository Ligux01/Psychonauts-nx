"""Original x86 writes persisted userdata; native/A64 full-state comparisons."""
import copy,hashlib,json,os,unittest
from unittest.mock import patch
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V
from tools.contracts import userdata_contract as U
from tools.contracts.startup_fixture import get,fingerprint
from tools.pipeline.engine_feedback import userdata_files
from tools.graphics.window_host import WindowHost
from tools.pipeline.arm64_audit import target_settings,binary_name
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable')
class OriginalEngineUserdata(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  profile=json.loads((V.ROOT/'manifests/profiles/engine_userdata_profile.json').read_text())
  cls.budgets=dict(profile['budgets'],timing_profile=profile['timing_profile'],continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,directory_services=True,userdata_services=True,extra_roots=tuple(int(a,0)for a in profile['extra_roots']),indirect_edges=profile['indirect_edges'])
  cls.targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',);cls.oracles={}
  cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
  t,plan,path,_,_=get(1648,cls.budgets);cls.geometry=t.volume_geometry
  for target in cls.targets:W.build(M.load(path),plan['group'],target=target)
 def sample(self,target,opt='O2',flat=False,stop=None):
  t,plan,path,code,ins=get(1648,self.budgets);case=t.make_case(0);case['volume_geometry']=self.geometry;v=t.make_vector(case,0)
  env=dict(os.environ);env.pop('PSYCHONAUTS_TEST_FLAT',None);env.pop('PSYCHONAUTS_CPP_STOP_TOKEN',None)
  if flat:env['PSYCHONAUTS_TEST_FLAT']='1'
  if stop:env['PSYCHONAUTS_CPP_STOP_TOKEN']=t.imports[stop]['token']
  k=(fingerprint(1648,self.budgets,W.R.verify_input()),tuple(v[0]),v[1],v[2],hashlib.sha256(v[3]).hexdigest(),json.dumps(case,sort_keys=True),stop,'fresh-owned-empty-userdata-v1')
  if k not in self.oracles:
   root=U.new_namespace();original_env=dict(env,PSYCHONAUTS_USERDATA_ROOT=str(root))
   with patch.dict(os.environ,original_env,clear=True):o=t.oracle(code,ins,v,case,0)
   self.oracles[k]=(o,copy.deepcopy(t.execution_summary),userdata_files(root))
  o,summary,files=self.oracles[k];t.execution_summary=copy.deepcopy(summary)
  root=U.new_namespace();env['PSYCHONAUTS_USERDATA_ROOT']=str(root)
  n=W.S.native(path.parent/binary_name(opt,target),v,W.K.CRT_HANDOFF,extra_words=t.EXTRA_WORDS,input_words=t.services(case,0),runner=target_settings(target)[3],env=env)
  self.assertEqual(t.compare(n,o,v,case,0),[],getattr(t,'last_wire_differences',None));self.assertEqual(userdata_files(root),files)
  return t,o,files
 def test_original_file_writes_full_architecture_optimization_dispatch_matrix(self):
  for target in self.targets:
   for opt in ('O0','O2'):
    for flat in (False,True):
     with self.subTest(target=target,opt=opt,flat=flat):
      t,o,files=self.sample(target,opt,flat);s=t.execution_summary
      self.assertEqual((len(t.addresses),s['executed'],s['returned']),(1805,1790,1779));self.assertEqual((s['blocker']['name'],s['blocker']['site'],s['blocker']['return_address']),('TlsAlloc','0x508bc7','0x508bcd'))
      self.assertEqual(files,{'migrated.txt':{'size':55,'sha256':'9739ff6f4c9c4731b96549dbb6291dee1e323d58fe710c0979538badb9d15f25'}})
      names={r['name']for r in o['service_owners']};self.assertTrue({'WriteFile','CloseHandle','CreateFileA'}.issubset(names));self.assertFalse(any('Direct3D'in name for name in names));self.assertEqual(o['cpp_services'][-1][6:8],[0,0])
 def test_write_negative_boundary_stops_before_original_data_is_written(self):
  for target in self.targets:
   t,o,files=self.sample(target,stop='WriteFile');self.assertEqual(o['stop'][:2],[8,int(t.imports['WriteFile']['token'],16)]);self.assertEqual(o['cpp_services'][-1][6:8],[0,0])
   # Crash-safe writes: stopped before the first write, only the empty unfinished copy exists;
   # the next start drops it, so no partial migrated.txt is ever left behind.
   self.assertEqual(list(files),['migrated.txt.nx-new']);self.assertEqual(files['migrated.txt.nx-new']['size'],0)
