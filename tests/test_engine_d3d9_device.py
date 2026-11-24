"""Original conservative FFP caps and virtual mode reach guarded CreateDevice."""
import json,os,unittest
import test_engine_dinput as D
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V
from tools.contracts.startup_fixture import get
from tools.graphics.window_host import WindowHost
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable')
class OriginalEngineD3D9Device(unittest.TestCase):
 sample=D.OriginalEngineDirectInput.sample
 @classmethod
 def setUpClass(cls):
  p=json.loads((V.ROOT/'manifests/profiles/engine_d3d9_device_profile.json').read_text());cls.profile=p;cls.expected=p['expected_execution'];cls.oracles={}
  cls.budgets=dict(p['budgets'],timing_profile=p['timing_profile'],continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,directory_services=True,userdata_services=True,tls_services=True,path_services=True,dinput_services=True,com_services=True,d3d9_services=True,d3d9_identity=True,d3d9_caps=True,d3d9_device=True,crt_config_services=True,dxdiag_profile=p['dxdiag_profile'],guest_ui_language=p['guest_ui_language'],guest_keyboard_layout=p['guest_keyboard_layout'],extra_roots=tuple(int(a,0)for a in p['extra_roots']),indirect_edges=p['indirect_edges'])
  cls.targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
  t,plan,path,_,_=get(1648,cls.budgets);cls.geometry=t.volume_geometry
  for target in cls.targets:W.build(M.load(path),plan['group'],target=target)
 def test_original_device_creation_reaches_occlusion_query_all_modes(self):
  from tools.contracts import guest_process as P
  for target in self.targets:
   for opt in('O0','O2'):
    for flat in(False,True):
     with self.subTest(target=target,opt=opt,flat=flat):
      t,o,files=self.sample(target,opt,flat);s=t.execution_summary;b=s['blocker'];e=self.expected
      self.assertEqual((len(t.addresses),s['executed'],s['returned'],s['instructions_executed']),(e['compiled_ranges'],e['starts'],e['rets'],e['instructions']))
      self.assertEqual({k:b[k]for k in('name','site','return_address')},e['blocker']);self.assertEqual(b['target'],'0xfd1801d8');self.assertEqual(b['arguments'][1],'0x9')
      rows=[r for r in o['cpp_services']if r[0]==0xfd170040];self.assertEqual(len(rows),1);row=rows[0];self.assertEqual(row[6],0);self.assertEqual(row[7],row[1]+32)
      p=t.process();device=P.read32(p,o['memory'],0x10044424);self.assertTrue(device);vt=P.read32(p,o['memory'],device);self.assertEqual(P.read32(p,o['memory'],vt+118*4),0xfd1801d8);self.assertEqual(P.read32(p,o['memory'],0x10044568+12),1)
      self.assertEqual(s['device_calls'],[dict(name='CreateQuery',slot=118,site='0x67d704',return_address='0x67d706',arguments=[hex(device),'0x9','0x100e7bc'],provenance=True,status='blocked')])
      self.assertEqual(set(files),{'migrated.txt'});self.assertEqual(files['migrated.txt']['size'],55)
