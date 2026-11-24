"""Original startup through reached DxDiag metadata to guarded CRT stream I/O."""
import json,os,unittest
import test_engine_dinput as D
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V
from tools.contracts.startup_fixture import get
from tools.graphics.window_host import WindowHost
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable')
class OriginalEngineDxDiag(unittest.TestCase):
 sample=D.OriginalEngineDirectInput.sample
 @classmethod
 def setUpClass(cls):
  p=json.loads((V.ROOT/'manifests/profiles/engine_dxdiag_profile.json').read_text());cls.profile=p;cls.expected=p['expected_execution'];cls.oracles={}
  cls.budgets=dict(p['budgets'],timing_profile=p['timing_profile'],continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,directory_services=True,userdata_services=True,tls_services=True,path_services=True,dinput_services=True,com_services=True,dxdiag_profile=p['dxdiag_profile'],guest_ui_language=p['guest_ui_language'],guest_keyboard_layout=p['guest_keyboard_layout'],extra_roots=tuple(int(a,0)for a in p['extra_roots']),indirect_edges=p['indirect_edges'])
  cls.targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
  t,plan,path,_,_=get(1648,cls.budgets);cls.geometry=t.volume_geometry
  for target in cls.targets:W.build(M.load(path),plan['group'],target=target)
 def test_original_DxDiag_native_arm64_optimization_dispatch_matrix(self):
  for target in self.targets:
   for opt in('O0','O2'):
    for flat in(False,True):
     with self.subTest(target=target,opt=opt,flat=flat):
      t,o,files=self.sample(target,opt,flat);s=t.execution_summary;b=s['blocker']
      self.assertEqual((len(t.addresses),s['executed'],s['returned'],s['instructions_executed']),(1875,1856,1842,375608))
      self.assertEqual({k:b[k]for k in('name','site','return_address')},self.expected['blocker']);self.assertEqual(b['stack_arguments'],2)
      names=[r['name']for r in o['service_owners']]
      for name in('IDxDiagProvider.Initialize','IDxDiagProvider.GetRootContainer','IDxDiagContainer.GetChildContainer','VariantInit','VariantClear','SysStringLen','WideCharToMultiByte','CoUninitialize','_mbctoupper'):self.assertIn(name,names)
      self.assertEqual(names.count('IDxDiagContainer.GetProp'),3);self.assertEqual(names.count('VariantClear'),3)
      rows={name:[r for r in o['cpp_services']if r[0]==int(t.imports[name]['token'],16)]for name in('SysStringLen','WideCharToMultiByte','_mbctoupper')}
      self.assertEqual(rows['SysStringLen'][0][6],1);self.assertEqual(rows['WideCharToMultiByte'][0][6],2);self.assertEqual(rows['_mbctoupper'][0][3],ord('c'));self.assertEqual(rows['_mbctoupper'][0][6],ord('C'))
      self.assertEqual(rows['WideCharToMultiByte'][0][7],rows['WideCharToMultiByte'][0][1]+36);self.assertEqual(rows['_mbctoupper'][0][7],rows['_mbctoupper'][0][1]+4)
      self.assertEqual(files['migrated.txt']['size'],55);self.assertFalse(any('Direct3D'in n for n in names))
 def test_stop_before_VariantInit_has_no_OLE_effects(self):
  for target in self.targets:
   t,o,files=self.sample(target,stop='VariantInit');s=t.execution_summary
   self.assertEqual(s['blocker']['site'],'0x406a2b');self.assertEqual(o['cpp_services'][-1][7],0)
   self.assertFalse(any(r['name']=='VariantClear'for r in o['service_owners']));self.assertEqual(files['migrated.txt']['size'],55)
