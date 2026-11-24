"""Original conservative FFP caps and virtual mode reach guarded CreateDevice."""
import json,os,unittest
import test_engine_dinput as D
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V
from tools.contracts.startup_fixture import get
from tools.graphics.window_host import WindowHost
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable')
class OriginalEngineD3D9Caps(unittest.TestCase):
 sample=D.OriginalEngineDirectInput.sample
 @classmethod
 def setUpClass(cls):
  p=json.loads((V.ROOT/'manifests/profiles/engine_d3d9_caps_profile.json').read_text());cls.profile=p;cls.expected=p['expected_execution'];cls.oracles={}
  cls.budgets=dict(p['budgets'],timing_profile=p['timing_profile'],continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,directory_services=True,userdata_services=True,tls_services=True,path_services=True,dinput_services=True,com_services=True,d3d9_services=True,d3d9_identity=True,d3d9_caps=True,crt_config_services=True,dxdiag_profile=p['dxdiag_profile'],guest_ui_language=p['guest_ui_language'],guest_keyboard_layout=p['guest_keyboard_layout'],extra_roots=tuple(int(a,0)for a in p['extra_roots']),indirect_edges=p['indirect_edges'])
  cls.targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
  t,plan,path,_,_=get(1648,cls.budgets);cls.geometry=t.volume_geometry
  for target in cls.targets:W.build(M.load(path),plan['group'],target=target)
 def test_original_caps_modes_reach_create_device_all_modes(self):
  for target in self.targets:
   for opt in('O0','O2'):
    for flat in(False,True):
     with self.subTest(target=target,opt=opt,flat=flat):
      t,o,files=self.sample(target,opt,flat);s=t.execution_summary;b=s['blocker'];e=self.expected
      self.assertEqual((len(t.addresses),s['executed'],s['returned'],s['instructions_executed']),(e['compiled_ranges'],e['starts'],e['rets'],e['instructions']))
      self.assertEqual({k:b[k]for k in('name','site','return_address')},e['blocker']);self.assertEqual(b['target'],'0xfd170040');self.assertEqual(b['arguments'][1:3],['0x0','0x1'])
      calls=[r for r in o['cpp_services']if r[0]==int(t.imports['Direct3DCreate9']['token'],16)];self.assertEqual(len(calls),1);self.assertTrue(calls[0][6]);self.assertEqual(calls[0][7],calls[0][1]+8)
      self.assertEqual(set(files),{'migrated.txt'});self.assertEqual(files['migrated.txt']['size'],55)
      self.assertEqual(b['presentation_parameters'],dict(BackBufferWidth=640,BackBufferHeight=480,BackBufferFormat=21,BackBufferCount=0,MultiSampleType=0,MultiSampleQuality=0,SwapEffect=2,hDeviceWindow=0,Windowed=0,EnableAutoDepthStencil=1,AutoDepthStencilFormat=75,Flags=0,FullScreen_RefreshRateInHz=60,PresentationInterval=0))
      self.assertEqual(b['arguments'][3:5],['0x10001','0x46']);self.assertEqual(b['presentation_bytes'],56);self.assertFalse(b['effects_applied']);self.assertIsNone(b['hresult']);self.assertEqual(b['output_pointer_before'],'0x0')
      from tools.graphics.d3d9_caps import SPEC
      reads={(r['offset'],int(r['site'],16))for r in s['caps_reads']}
      for offset,value,pc,why in SPEC.values():self.assertIn((offset,pc),reads)
      calls=s['d3d9_calls'];self.assertEqual(calls[-1]['name'],'IDirect3D9.CreateDevice')
      self.assertEqual(sum(r['name']=='IDirect3D9.CheckDeviceMultiSampleType'for r in calls),6)
