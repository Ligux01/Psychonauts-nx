"""Original missing configuration path reaches the guarded D3D9 factory."""
import json,os,unittest
import test_engine_dinput as D
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V
from tools.contracts.startup_fixture import get
from tools.graphics.window_host import WindowHost
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable')
class OriginalEngineConfiguration(unittest.TestCase):
 sample=D.OriginalEngineDirectInput.sample
 @classmethod
 def setUpClass(cls):
  p=json.loads((V.ROOT/'manifests/profiles/engine_config_profile.json').read_text());cls.profile=p;cls.expected=p['expected_execution'];cls.oracles={}
  cls.budgets=dict(p['budgets'],timing_profile=p['timing_profile'],continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,directory_services=True,userdata_services=True,tls_services=True,path_services=True,dinput_services=True,com_services=True,crt_config_services=True,dxdiag_profile=p['dxdiag_profile'],guest_ui_language=p['guest_ui_language'],guest_keyboard_layout=p['guest_keyboard_layout'],extra_roots=tuple(int(a,0)for a in p['extra_roots']),indirect_edges=p['indirect_edges'])
  cls.targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
  t,plan,path,_,_=get(1648,cls.budgets);cls.geometry=t.volume_geometry
  for target in cls.targets:W.build(M.load(path),plan['group'],target=target)
 def test_original_missing_config_reaches_D3D9_all_architectures_modes(self):
  for target in self.targets:
   for opt in('O0','O2'):
    for flat in(False,True):
     with self.subTest(target=target,opt=opt,flat=flat):
      t,o,files=self.sample(target,opt,flat);s=t.execution_summary;b=s['blocker']
      self.assertEqual((len(t.addresses),s['executed'],s['returned'],s['instructions_executed']),(1885,1860,1844,378077))
      self.assertEqual({k:b[k]for k in('name','site','return_address')},self.expected['blocker']);self.assertEqual(b['arguments'],['0x20']);self.assertEqual(b['iat'],'0x700450')
      opened=[r for r in o['cpp_services']if r[0]==int(t.imports['fopen']['token'],16)];self.assertEqual(len(opened),1);self.assertEqual(opened[0][6],0);self.assertEqual(opened[0][7],opened[0][1]+4)
      factory=[r for r in o['cpp_services']if r[0]==int(t.imports['Direct3DCreate9']['token'],16)];self.assertEqual(len(factory),1);self.assertEqual(factory[0][2:4],[0x67dc6a,32]);self.assertEqual(factory[0][7],0)
      self.assertEqual(set(files),{'migrated.txt'});self.assertEqual(files['migrated.txt']['size'],55)
      from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K
      self.assertEqual(P.read32(t.process(),o['memory'],K.TIB+0x34),2)
      self.assertFalse(any(r['name']in('fread','fgets','fclose')for r in o['service_owners']))
 def test_before_fopen_retains_phase30_execution_without_factory_effects(self):
  for target in self.targets:
   t,o,files=self.sample(target,stop='fopen');s=t.execution_summary
   self.assertEqual((s['executed'],s['returned'],s['instructions_executed']),(1856,1842,375608));self.assertEqual(s['blocker']['site'],'0x50b1dd');self.assertEqual(o['cpp_services'][-1][7],0)
   self.assertFalse(any(r['name']=='Direct3DCreate9'for r in o['service_owners']));self.assertEqual(set(files),{'migrated.txt'})
