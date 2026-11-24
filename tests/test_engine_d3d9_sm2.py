"""Opt-in desktop SM2 processor profile; no original frame or full HAL claim."""
import json,os,unittest
import test_engine_dinput as D
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V;from tools.contracts import guest_process as P
from tools.contracts.startup_fixture import get
from tools.graphics.window_host import WindowHost
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable')
class OriginalEngineSM2Core(unittest.TestCase):
 sample=D.OriginalEngineDirectInput.sample
 @classmethod
 def setUpClass(cls):
  p=json.loads((V.ROOT/'manifests/profiles/engine_d3d9_sm2_core_profile.json').read_text());cls.expected=p['expected_execution'];cls.oracles={}
  cls.budgets=dict(p['budgets'],timing_profile=p['timing_profile'],continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,directory_services=True,extra_roots=tuple(int(a,0)for a in p['extra_roots']),indirect_edges=p['indirect_edges'])
  for key in ('userdata_services','tls_services','path_services','dinput_services','com_services','d3d9_services','d3d9_identity','d3d9_caps','d3d9_device','d3d9_queries','d3d9_textures','crt_pow_services','d3d9_gamma','crt_config_services','dxdiag_profile','guest_ui_language','guest_keyboard_layout','d3d9_shader_profile'):
   cls.budgets[key]=p[key]
  cls.targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
  t,plan,path,_,_=get(1648,cls.budgets);cls.geometry=t.volume_geometry
  for target in cls.targets:W.build(M.load(path),plan['group'],target=target)
 def test_original_passes_shader_checks_and_stops_before_unsupported_l8_texture(self):
  for target in self.targets:
   for opt in ('O0','O2'):
    for flat in (False,True):
     with self.subTest(target=target,opt=opt,flat=flat):
      t,o,files=self.sample(target,opt,flat);s=t.execution_summary;e=self.expected
      self.assertEqual((len(t.addresses),s['executed'],s['returned'],s['instructions_executed']),(e['compiled_ranges'],e['starts'],e['rets'],e['instructions']))
      self.assertEqual(s['blocker'],e['blocker']);self.assertEqual(s['fp_top'],0)
      row=s['device_calls'][-1];self.assertEqual((row['name'],row['site'],row['return_address'],row['status']),('CreateTexture','0x684785','0x684787','blocked'))
      self.assertEqual(row['arguments'][1:],['0x1','0x1','0x1','0x0','0x32','0x1','0x100e82c','0x0'])
      self.assertFalse(any(r['name']in ('Reset','Clear','Present')for r in s['device_calls']))
      self.assertTrue({0x6815c0,0x681760,0x681930,0x681ad0}<=set(o['function_counts']))
      enter=[r for r in o['cpp_services']if r[0]==0xfe000780];self.assertEqual(len(enter),1);self.assertEqual(enter[0][3],0x791490);self.assertEqual(enter[0][7],enter[0][1]+8)
      from tools.graphics.d3d9_caps import caps_bytes,CORE2
      start=P.memory_offset(t.process(),0x10044428);self.assertEqual(o['memory'][start:start+304],caps_bytes(True,CORE2))
      self.assertEqual(files['migrated.txt']['size'],55)
