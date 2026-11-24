"""Original startup through observed COM activation to guarded DxDiag Initialize."""
import json,os,unittest
import test_engine_dinput as D
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V
from tools.contracts.startup_fixture import get
from tools.graphics.window_host import WindowHost
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable')
class OriginalEngineCOM(unittest.TestCase):
 sample=D.OriginalEngineDirectInput.sample
 @classmethod
 def setUpClass(cls):
  p=json.loads((V.ROOT/'manifests/profiles/engine_com_profile.json').read_text());cls.profile=p;cls.expected=p['expected_execution'];cls.oracles={}
  cls.budgets=dict(p['budgets'],timing_profile=p['timing_profile'],continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,directory_services=True,userdata_services=True,tls_services=True,path_services=True,dinput_services=True,com_services=True,guest_ui_language=p['guest_ui_language'],guest_keyboard_layout=p['guest_keyboard_layout'],extra_roots=tuple(int(a,0)for a in p['extra_roots']),indirect_edges=p['indirect_edges'])
  cls.targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
  t,plan,path,_,_=get(1648,cls.budgets);cls.geometry=t.volume_geometry
  for target in cls.targets:W.build(M.load(path),plan['group'],target=target)
 def test_original_COM_full_architecture_optimization_dispatch_matrix(self):
  for target in self.targets:
   for opt in('O0','O2'):
    for flat in(False,True):
     with self.subTest(target=target,opt=opt,flat=flat):
      t,o,files=self.sample(target,opt,flat);s=t.execution_summary;e=self.expected;b=s['blocker']
      self.assertEqual((len(t.addresses),s['executed'],s['returned'],s['instructions_executed']),(1869,1850,1835,372809))
      self.assertEqual({k:b[k]for k in('name','site','return_address')},e['blocker']);self.assertEqual(b['target'],'0xfd14000c');self.assertEqual(b['parameter_words'],[16,111,0,0]);self.assertFalse(b['native_method_implemented'])
      rows={name:[r for r in o['cpp_services']if r[0]==int(t.imports[name]['token'],16)]for name in('CoInitialize','CoCreateInstance')}
      self.assertEqual(len(rows['CoInitialize']),1);self.assertEqual(rows['CoInitialize'][0][6],0);self.assertEqual(rows['CoInitialize'][0][7],rows['CoInitialize'][0][1]+8)
      self.assertEqual(rows['CoCreateInstance'][0][3:6],[0x7031b0,0,1]);self.assertEqual(rows['CoCreateInstance'][0][6],0);self.assertEqual(rows['CoCreateInstance'][0][7],rows['CoCreateInstance'][0][1]+24)
      self.assertEqual((s['callbacks_completed'],s['crt_state'],s['startup_lock']),(1648,2,'0x0'));self.assertEqual(files['migrated.txt']['size'],55)
      self.assertFalse(any('Direct3D'in r['name']for r in o['service_owners']))
 def test_stop_before_CoInitialize_preserves_verified_phase28_frontier(self):
  for target in self.targets:
   t,o,files=self.sample(target,stop='CoInitialize');s=t.execution_summary
   self.assertEqual((s['executed'],s['returned'],s['instructions_executed']),(1850,1835,372776));self.assertEqual(s['blocker']['site'],'0x406948');self.assertEqual(o['cpp_services'][-1][7],0)
   self.assertFalse(any(r['name']=='CoCreateInstance'for r in o['service_owners']));self.assertEqual(files['migrated.txt']['size'],55)
