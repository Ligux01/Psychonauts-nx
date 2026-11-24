"""Original unsupported-gamma/caps query exposes genuine pixel-shader2 rejection."""
import json,os,unittest,struct
import test_engine_dinput as D
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V;from tools.contracts import guest_process as P
from tools.contracts.startup_fixture import get
from tools.graphics.window_host import WindowHost
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable')
class OriginalEngineD3D9Gamma(unittest.TestCase):
 sample=D.OriginalEngineDirectInput.sample
 @classmethod
 def setUpClass(cls):
  p=json.loads((V.ROOT/'manifests/profiles/engine_d3d9_gamma_profile.json').read_text());cls.profile=p;cls.expected=p['expected_execution'];cls.oracles={}
  cls.budgets=dict(p['budgets'],timing_profile=p['timing_profile'],continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,directory_services=True,userdata_services=True,tls_services=True,path_services=True,dinput_services=True,com_services=True,d3d9_services=True,d3d9_identity=True,d3d9_caps=True,d3d9_device=True,d3d9_queries=True,d3d9_textures=True,crt_pow_services=True,d3d9_gamma=True,crt_config_services=True,dxdiag_profile=p['dxdiag_profile'],guest_ui_language=p['guest_ui_language'],guest_keyboard_layout=p['guest_keyboard_layout'],extra_roots=tuple(int(a,0)for a in p['extra_roots']),indirect_edges=p['indirect_edges'])
  cls.targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
  t,plan,path,_,_=get(1648,cls.budgets);cls.geometry=t.volume_geometry
  for target in cls.targets:W.build(M.load(path),plan['group'],target=target)
 def test_original_no_gamma_caps_query_exposes_shader_rejection_all_modes(self):
  for target in self.targets:
   for opt in('O0','O2'):
    for flat in(False,True):
     with self.subTest(target=target,opt=opt,flat=flat):
      t,o,files=self.sample(target,opt,flat);s=t.execution_summary;e=self.expected;b=s['blocker']
      self.assertEqual((len(t.addresses),s['executed'],s['returned'],s['instructions_executed']),(e['compiled_ranges'],e['starts'],e['rets'],e['instructions']))
      self.assertEqual({k:b[k]for k in('name','site','return_address')},e['blocker']);self.assertEqual(b['arguments'][1:],['0x100d73c']);self.assertEqual(b['name'],'IDirect3DDevice9.Reset');self.assertEqual(s['fp_top'],0)
      rows=s['device_calls'];self.assertEqual([r['name']for r in rows],['CreateQuery','Release','CreateTexture','SetGammaRamp','GetDeviceCaps','Reset']);self.assertEqual([r['status']for r in rows],['implemented','implemented','implemented','ignored_unsupported_capability','implemented','blocked']);self.assertEqual(rows[1]['arguments'],[rows[0]['output']]);self.assertEqual(rows[1]['result'],0)
      self.assertEqual(rows[2]['arguments'][1:],['0x280','0x1e0','0x1','0x1','0x15','0x0','0x78d388','0x0'])
      service=[r for r in o['cpp_services']if r[0]in(0xfd1801d8,0xfd190008,0xfd18005c)];self.assertEqual(len(service),3)
      for row in service:self.assertEqual(row[6],0);self.assertEqual(row[7],row[1]+(40 if row[0]==0xfd18005c else 16 if row[0]==0xfd1801d8 else 8))
      p=t.process();query=int(rows[0]['output'],0);vt=P.read32(p,o['memory'],query);self.assertEqual(P.read32(p,o['memory'],vt+7*4),0xfd19001c)
      texture=P.read32(p,o['memory'],0x78d388);self.assertEqual(hex(texture),rows[2]['output']);self.assertNotEqual(texture,0);tvt=P.read32(p,o['memory'],texture);self.assertEqual(P.read32(p,o['memory'],tvt+21*4),0xfd1a0054);
      self.assertEqual(files['migrated.txt']['size'],55)
      self.assertEqual(rows[3]['return_type'],'void');self.assertFalse(rows[3]['gamma_applied']);self.assertNotIn('result',rows[3])
      from tools.graphics.d3d9_caps import caps_bytes
      start=P.memory_offset(p,0x10044428);self.assertEqual(o['memory'][start:start+304],caps_bytes(True));self.assertEqual(P.read32(p,o['memory'],0x10044428+0xcc),0)
      self.assertEqual(P.read32(p,o['memory'],o['state'][5]+8),0x70)
      presentation=struct.unpack('<14I',o['memory'][P.memory_offset(p,0x100d73c):P.memory_offset(p,0x100d73c)+56]);self.assertEqual(presentation,(0,0,0,0,0,0,1,0x10001,1,0,0,0,0,0x80000000))
      powers=[r for r in o['cpp_services']if r[0]==0xfe000840];self.assertEqual(len(powers),768)
      for row in powers:self.assertEqual(row[7],row[1]+4);self.assertEqual(row[6],0)
      ramp=struct.unpack('<768H',o['memory'][P.memory_offset(p,0x100e1b8):P.memory_offset(p,0x100e1b8)+1536]);expected=tuple(int((n/256)*65535)for n in range(256));self.assertEqual(ramp,expected*3)
  events=[r for r in self.host.events if r['op']=='texture'];self.assertTrue(events);self.assertTrue(all(r['operation']==11 and r['width_or_handle']==640 and r['height']==480 for r in events));self.assertIsNone(self.host.error)
