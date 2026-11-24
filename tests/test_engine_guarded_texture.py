"""Hash-pinned opaque island admission plus genuine original L8 uploads."""
import copy,json,os,re,unittest
from tools.validation import validate_manifest as W;from tools.contracts import cpp_startup_contract as C
from tools.pipeline.arm64_audit import target_settings,binary_name
from tools.contracts.startup_fixture import get
import test_engine_d3d9_managed_texture as B
class OriginalGuardedTexture(B.OriginalManagedTexture):
 PROFILE_PATH='manifests/profiles/engine_guarded_texture_profile.json'
 def test_original_l8_creation_and_descriptors_all_architectures_modes(self):
  for target in self.targets:
   for opt in ('O0','O2'):
    for flat in (False,True):
     with self.subTest(target=target,opt=opt,flat=flat):
      t,o,files=self.sample(target,opt,flat);s=t.execution_summary;e=self.expected
      self.assertEqual((len(t.addresses),s['executed'],s['returned'],s['instructions_executed']),(e['compiled_ranges'],e['starts'],e['rets'],e['instructions']))
      self.assertEqual(s['blocker'],e['blocker']);self.assertEqual(s['fp_top'],0)
      rows=s['device_calls'];self.assertEqual([r['name']for r in rows].count('LockRect'),3);self.assertEqual([r['name']for r in rows].count('UnlockRect'),3)
      self.assertTrue(all(r['status']=='implemented'and r['result']==0 for r in rows if r['name']in ('LockRect','UnlockRect')))
      self.assertEqual(rows[-1]['arguments'][1:],['0x1','0x1','0x1','0x0','0x15','0x1','0x100e7fc','0x0']);self.assertEqual(rows[-1]['status'],'blocked')
      self.assertFalse(any(r['name']in ('Clear','Present')for r in rows));self.assertEqual(files['migrated.txt']['size'],55)
  uploads=[r for r in self.host.events if r['op']=='texture'and r['operation']==14];self.assertTrue(uploads);self.assertEqual({r['height']for r in uploads},{0,127,255});self.assertIsNone(self.host.error)
 def test_missing_runtime_guard_is_rejected_and_all_native_stops_emitted(self):
  t,plan,path,_,_=get(1648,self.budgets);guards={a for a,k in t.instruction_stops.items()if k=='quarantined_layout'};self.assertEqual(len(guards),28)
  body=(path.parent/'function-00684e50.c').read_text();emitted={int(a,16)for a in re.findall(r'psychonauts_instruction_stop\(0x([0-9a-f]+)u\)',body)};self.assertEqual(emitted,guards)
  bad=copy.deepcopy(plan)
  for f in bad['functions']:
   f['instruction_frontiers']=[i for i in f['instruction_frontiers']if i['address']!=min(guards)]
  with self.assertRaisesRegex(ValueError,'Quarantine runtime guards'):C.CppStartup(bad,t.manifest,t.base)
 def test_native_dispatch_rejects_quarantined_interior_entries(self):
  t,plan,path,_,_=get(1648,self.budgets);t.config();case=t.make_case(0);case['volume_geometry']=self.geometry;v=t.make_vector(case,0)
  guards=sorted(a for a,k in t.instruction_stops.items()if k=='quarantined_layout')
  for target in self.targets:
   for opt in ('O0','O2'):
    for flat in (False,True):
     env=dict(os.environ);env.pop('PSYCHONAUTS_TEST_FLAT',None)
     if flat:env['PSYCHONAUTS_TEST_FLAT']='1'
     for address in (guards[0],guards[-1]):
      n=W.S.native(path.parent/binary_name(opt,target),v,address,extra_words=t.EXTRA_WORDS,input_words=t.services(case,0),runner=target_settings(target)[3],env=env)
      self.assertEqual(n,dict(error='native_execution_or_protocol',exit_code=85,stderr=''))
