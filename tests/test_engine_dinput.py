"""Genuine original DirectInput startup with a guarded CoInitialize frontier."""
import copy,hashlib,json,os,unittest
from unittest.mock import patch
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V;from tools.contracts import guest_process as P
from tools.contracts import userdata_contract as U
from tools.contracts.startup_fixture import get,fingerprint
from tools.pipeline.engine_feedback import userdata_files
from tools.graphics.window_host import WindowHost
from tools.pipeline.arm64_audit import target_settings,binary_name
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable')
class OriginalEngineDirectInput(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  p=json.loads((V.ROOT/'manifests/profiles/engine_dinput_profile.json').read_text());cls.profile=p;cls.expected=p['expected_execution'];cls.oracles={}
  cls.budgets=dict(p['budgets'],timing_profile=p['timing_profile'],continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,directory_services=True,userdata_services=True,tls_services=True,path_services=True,dinput_services=True,guest_ui_language=p['guest_ui_language'],guest_keyboard_layout=p['guest_keyboard_layout'],extra_roots=tuple(int(a,0)for a in p['extra_roots']),indirect_edges=p['indirect_edges'])
  cls.targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
  t,plan,path,_,_=get(1648,cls.budgets);cls.geometry=t.volume_geometry
  for target in cls.targets:W.build(M.load(path),plan['group'],target=target)
 def sample(self,target,opt='O2',flat=False,stop=None):
  t,plan,path,code,ins=get(1648,self.budgets);case=t.make_case(0);case['volume_geometry']=self.geometry;v=t.make_vector(case,0)
  env=dict(os.environ);env.pop('PSYCHONAUTS_TEST_FLAT',None);env.pop('PSYCHONAUTS_CPP_STOP_TOKEN',None)
  if flat:env['PSYCHONAUTS_TEST_FLAT']='1'
  if stop:env['PSYCHONAUTS_CPP_STOP_TOKEN']=t.imports[stop]['token']
  key=(fingerprint(1648,self.budgets,W.R.verify_input()),tuple(v[0]),v[1],v[2],hashlib.sha256(v[3]).hexdigest(),json.dumps(case,sort_keys=True),stop)
  if key not in self.oracles:
   root=U.new_namespace()
   with patch.dict(os.environ,dict(env,PSYCHONAUTS_USERDATA_ROOT=str(root)),clear=True):o=t.oracle(code,ins,v,case,0)
   self.oracles[key]=(o,copy.deepcopy(t.execution_summary),userdata_files(root))
  o,summary,files=self.oracles[key];t.execution_summary=copy.deepcopy(summary)
  root=U.new_namespace();env['PSYCHONAUTS_USERDATA_ROOT']=str(root)
  n=W.S.native(path.parent/binary_name(opt,target),v,W.K.CRT_HANDOFF,extra_words=t.EXTRA_WORDS,input_words=t.services(case,0),runner=target_settings(target)[3],env=env,timeout=getattr(t,"NATIVE_TIMEOUT",2))
  self.assertEqual(t.compare(n,o,v,case,0),[],getattr(t,'last_wire_differences',None));self.assertEqual(userdata_files(root),files)
  return t,o,files
 def test_original_input_initialization_native_arm64_optimization_dispatch_matrix(self):
  from tools.contracts.dinput_contract import CALLS
  for target in self.targets:
   for opt in('O0','O2'):
    for flat in(False,True):
     with self.subTest(target=target,opt=opt,flat=flat):
      t,o,files=self.sample(target,opt,flat);s=t.execution_summary;e=self.expected;b=s['blocker']
      self.assertEqual((len(t.addresses),s['executed'],s['returned'],s['instructions_executed']),(e['compiled_ranges'],e['starts'],e['rets'],e['instructions']))
      self.assertEqual({k:b[k]for k in('name','site','return_address')},e['blocker']);self.assertEqual(b['arguments'],['0x0']);self.assertEqual(b['stack_arguments'],1)
      names={r['name']for r in o['service_owners']};self.assertTrue({meta[4]for meta in CALLS.values()}<=names)
      self.assertTrue({'DirectInput8Create','XInputGetState'}<=names);self.assertFalse(any('Direct3D'in name for name in names))
      for row in o['cpp_services']:
       if row[0]==0xfd12001c:self.assertEqual(row[6],0x80070005);self.assertEqual(row[7],row[1]+8)
       elif row[0]&0xffff0000 in(0xfd100000,0xfd110000,0xfd120000):self.assertEqual(row[6],0);self.assertTrue(row[7])
      p=t.process();root=P.read32(p,o['memory'],0x782ef0);keyboard=P.read32(p,o['memory'],0x782ef8);mouse=P.read32(p,o['memory'],0x782efc)
      self.assertEqual(len({root,keyboard,mouse}),3);self.assertTrue(all(root_address>=0x10000000 for root_address in(root,keyboard,mouse)))
      self.assertEqual((s['callbacks_completed'],s['crt_state'],s['startup_lock']),(1648,2,'0x0'))
      self.assertEqual(files,{'migrated.txt':{'size':55,'sha256':'9739ff6f4c9c4731b96549dbb6291dee1e323d58fe710c0979538badb9d15f25'}})
  counts=[r for r in self.host.events if r['op']=='attached_input_count'];focus=[r for r in self.host.events if r['op']=='input_focus']
  self.assertTrue(counts);self.assertTrue(focus);self.assertTrue(all(r['count']==0 and r['success']for r in counts));self.assertTrue(all(r['focus']==0 and r['success']for r in focus))
 def test_stop_before_factory_keeps_original_phase27_frontier_and_output_untouched(self):
  for target in self.targets:
   t,o,files=self.sample(target,stop='DirectInput8Create');s=t.execution_summary
   self.assertEqual((s['executed'],s['returned'],s['instructions_executed']),(1841,1827,369029));self.assertEqual(s['blocker']['site'],'0x40283d')
   self.assertEqual(P.read32(t.process(),o['memory'],0x782ef0),0);self.assertEqual(o['cpp_services'][-1][7],0)
   self.assertFalse(any(r['name'].startswith('IDirectInput')for r in o['service_owners']));self.assertEqual(files['migrated.txt']['size'],55)
