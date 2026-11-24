"""Original managed texture and descriptor calls; unsafe next function guarded."""
import json,os,unittest
import test_engine_dinput as D
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V;from tools.contracts import guest_process as P
from tools.contracts.startup_fixture import get
from tools.graphics.window_host import WindowHost
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable')
class OriginalManagedTexture(unittest.TestCase):
 PROFILE_PATH='manifests/profiles/engine_d3d9_managed_texture_profile.json'
 sample=D.OriginalEngineDirectInput.sample
 @classmethod
 def setUpClass(cls):
  p=json.loads((V.ROOT/cls.PROFILE_PATH).read_text());cls.expected=p['expected_execution'];cls.oracles={}
  cls.budgets=dict(p['budgets'],timing_profile=p['timing_profile'],continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,directory_services=True,extra_roots=tuple(int(a,0)for a in p['extra_roots']),indirect_edges=p['indirect_edges'])
  for key in ('userdata_services','tls_services','path_services','dinput_services','com_services','d3d9_services','d3d9_identity','d3d9_caps','d3d9_device','d3d9_queries','d3d9_textures','crt_pow_services','d3d9_gamma','crt_config_services','dxdiag_profile','guest_ui_language','guest_keyboard_layout','d3d9_shader_profile','d3d9_managed_textures'):cls.budgets[key]=p[key]
  for key in ('managed_texture_formats','d3dx_filter_services','crt_exp_services','d3d9_cubes','expanded_startup','d3d9_buffers','crt_pow_hemisphere','crt_trig_services'):
   if p.get(key):cls.budgets[key]=p[key]
  if p.get('guarded_layouts'):cls.budgets['guarded_layouts']=p['guarded_layouts']
  cls.targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
  t,plan,path,_,_=get(1648,cls.budgets);cls.geometry=t.volume_geometry
  for target in cls.targets:W.build(M.load(path),plan['group'],target=target)
 def test_original_l8_creation_and_descriptors_all_architectures_modes(self):
  for target in self.targets:
   for opt in ('O0','O2'):
    for flat in (False,True):
     with self.subTest(target=target,opt=opt,flat=flat):
      t,o,files=self.sample(target,opt,flat);s=t.execution_summary;e=self.expected
      self.assertEqual((len(t.addresses),s['executed'],s['returned'],s['instructions_executed']),(e['compiled_ranges'],e['starts'],e['rets'],e['instructions']))
      self.assertEqual(s['blocker'],e['blocker']);self.assertEqual(s['fp_top'],0)
      rows=s['device_calls'];self.assertEqual([r['name']for r in rows[-3:]],['CreateTexture','GetLevelCount','GetLevelDesc']);self.assertEqual([r['status']for r in rows[-3:]],['implemented']*3)
      self.assertEqual(rows[-3]['arguments'][1:],['0x1','0x1','0x1','0x0','0x32','0x1','0x100e82c','0x0']);self.assertEqual(rows[-2]['result'],1);self.assertEqual(rows[-1]['result'],0)
      self.assertEqual((rows[-1]['site'],rows[-1]['return_address']),('0x6894ae','0x6894b0'))
      texture=int(rows[-3]['output'],0);vtable=P.read32(t.process(),o['memory'],texture);self.assertEqual(P.read32(t.process(),o['memory'],vtable+13*4),0xfd1a0034);self.assertEqual(P.read32(t.process(),o['memory'],vtable+17*4),0xfd1a0044)
      self.assertFalse(any(r['name']in ('LockRect','UnlockRect','Clear','Present')for r in rows));self.assertEqual(files['migrated.txt']['size'],55)
  self.assertIsNone(self.host.error);self.assertTrue(any(r['op']=='texture'and r['operation']==13 for r in self.host.events))
