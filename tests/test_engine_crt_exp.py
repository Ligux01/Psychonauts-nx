"""Original procedural texture generation through the next guarded cube request."""
import test_engine_d3d9_managed_texture as B
class OriginalExpTexture(B.OriginalManagedTexture):
 PROFILE_PATH='manifests/profiles/engine_crt_exp_profile.json'
 def test_original_l8_creation_and_descriptors_all_architectures_modes(self):
  for target in self.targets:
   for opt in ('O0','O2'):
    for flat in (False,True):
     with self.subTest(target=target,opt=opt,flat=flat):
      t,o,files=self.sample(target,opt,flat);s=t.execution_summary;e=self.expected
      self.assertEqual((len(t.addresses),s['executed'],s['returned'],s['instructions_executed']),(e['compiled_ranges'],e['starts'],e['rets'],e['instructions']))
      self.assertEqual(s['blocker'],e['blocker']);self.assertEqual(t.service_capacity,70000)
      token=int(t.imports['_CIexp']['token'],0);calls=[r for r in o['cpp_services']if r[0]==token]
      self.assertEqual(len(calls),65792);self.assertTrue(all(r[7]==r[1]+4 for r in calls))
      rows=s['device_calls'];self.assertEqual(rows[-1]['name'],'CreateCubeTexture');self.assertEqual(rows[-1]['status'],'blocked')
      self.assertEqual(rows[-1]['arguments'][1:],['0x100','0x1','0x0','0x16','0x1','0x100e7d4','0x0'])
      self.assertFalse(any(r['name']in ('Clear','Present','DrawPrimitive','DrawIndexedPrimitive')for r in rows));self.assertEqual(files['migrated.txt']['size'],55)
  uploads=[r for r in self.host.events if r['op']=='texture_upload'];self.assertTrue(any(r['bytes']==65536 for r in uploads));self.assertTrue(all(r['readback_verified']for r in uploads));self.assertIsNone(self.host.error)
