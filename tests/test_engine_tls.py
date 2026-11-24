"""Original startup through TLS/path/keyboard contracts to real DirectInput boundary."""
import copy,hashlib,json,os,unittest
from unittest.mock import patch
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V;from tools.contracts import guest_process as P
from tools.contracts import userdata_contract as U
from tools.contracts.startup_fixture import get,fingerprint
from tools.pipeline.engine_feedback import userdata_files
from tools.graphics.window_host import WindowHost
from tools.pipeline.arm64_audit import target_settings,binary_name
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable')
class OriginalEngineTLS(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  p=json.loads((V.ROOT/'manifests/profiles/engine_tls_profile.json').read_text());cls.profile=p;cls.expected=p['expected_execution'];cls.oracles={}
  cls.budgets=dict(p['budgets'],timing_profile=p['timing_profile'],continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,directory_services=True,userdata_services=True,tls_services=True,path_services=True,guest_ui_language=p['guest_ui_language'],guest_keyboard_layout=p['guest_keyboard_layout'],extra_roots=tuple(int(a,0)for a in p['extra_roots']),indirect_edges=p['indirect_edges'])
  cls.targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
  t,plan,path,_,_=get(1648,cls.budgets);cls.geometry=t.volume_geometry
  for target in cls.targets:W.build(M.load(path),plan['group'],target=target)
 def sample(self,target,opt='O2',flat=False,stop=None):
  t,plan,path,code,ins=get(1648,self.budgets);case=t.make_case(0);case['volume_geometry']=self.geometry;v=t.make_vector(case,0)
  env=dict(os.environ);env.pop('PSYCHONAUTS_TEST_FLAT',None);env.pop('PSYCHONAUTS_CPP_STOP_TOKEN',None)
  if flat:env['PSYCHONAUTS_TEST_FLAT']='1'
  if stop:env['PSYCHONAUTS_CPP_STOP_TOKEN']=t.imports[stop]['token']
  key=(fingerprint(1648,self.budgets,W.R.verify_input()),tuple(v[0]),v[1],v[2],hashlib.sha256(v[3]).hexdigest(),json.dumps(case,sort_keys=True),stop,'fresh-owned-empty-userdata-v1')
  if key not in self.oracles:
   root=U.new_namespace()
   with patch.dict(os.environ,dict(env,PSYCHONAUTS_USERDATA_ROOT=str(root)),clear=True):o=t.oracle(code,ins,v,case,0)
   self.oracles[key]=(o,copy.deepcopy(t.execution_summary),userdata_files(root))
  o,summary,files=self.oracles[key];t.execution_summary=copy.deepcopy(summary)
  root=U.new_namespace();env['PSYCHONAUTS_USERDATA_ROOT']=str(root)
  n=W.S.native(path.parent/binary_name(opt,target),v,W.K.CRT_HANDOFF,extra_words=t.EXTRA_WORDS,input_words=t.services(case,0),runner=target_settings(target)[3],env=env)
  self.assertEqual(t.compare(n,o,v,case,0),[],getattr(t,'last_wire_differences',None));self.assertEqual(userdata_files(root),files)
  return t,o,files
 def test_original_TLS_path_keyboard_full_architecture_optimization_dispatch_matrix(self):
  for target in self.targets:
   for opt in ('O0','O2'):
    for flat in (False,True):
     with self.subTest(target=target,opt=opt,flat=flat):
      t,o,files=self.sample(target,opt,flat);s=t.execution_summary;e=self.expected;b=s['blocker']
      self.assertEqual((len(t.addresses),s['executed'],s['returned']),(e['compiled_ranges'],e['starts'],e['rets']))
      self.assertEqual({k:b[k]for k in ('name','site','return_address')},e['blocker']);self.assertEqual(b['stack_arguments'],5)
      self.assertEqual([int(a,0)for a in b['arguments']],[0x400000,0x800,0x71fea4,0x782ef0,0])
      self.assertEqual(P.read32(t.process(),o['memory'],0x782ef0),0);self.assertEqual(o['cpp_services'][-1][7],0) # factory stopped before effects
      calls={name:[r for r in o['cpp_services']if r[0]==int(t.imports[name]['token'],16)]for name in ('TlsAlloc','TlsSetValue','GetUserDefaultUILanguage','GetKeyboardLayout','_splitpath','tolower')}
      self.assertEqual(calls['TlsAlloc'][0][6],0);self.assertEqual(calls['TlsSetValue'][0][6],1)
      self.assertEqual(calls['GetUserDefaultUILanguage'][0][6],self.profile['guest_ui_language']);self.assertEqual(calls['GetKeyboardLayout'][0][3:4],[0]);self.assertEqual(calls['GetKeyboardLayout'][0][6],self.profile['guest_keyboard_layout'])
      self.assertTrue(all(r[7]for rows in calls.values()for r in rows));self.assertEqual((s['callbacks_completed'],s['crt_state'],s['startup_lock']),(1648,2,'0x0'))
      self.assertEqual(files,{'migrated.txt':{'size':55,'sha256':'9739ff6f4c9c4731b96549dbb6291dee1e323d58fe710c0979538badb9d15f25'}})
      self.assertFalse(any('Direct3D'in row['name']for row in o['service_owners']))
 def test_before_TlsAlloc_negative_keeps_original_boundary_and_userdata(self):
  for target in self.targets:
   t,o,files=self.sample(target,stop='TlsAlloc');self.assertEqual(t.execution_summary['blocker']['name'],'TlsAlloc');self.assertEqual(o['stop'][:2],[8,int(t.imports['TlsAlloc']['token'],16)]);self.assertEqual(o['cpp_services'][-1][7],0)
   self.assertFalse(any(r['name']=='TlsSetValue'for r in o['service_owners']));self.assertEqual(files['migrated.txt']['size'],55)
