"""Original resource initialization through the next guarded x87 CRT boundary."""
import test_engine_d3d9_managed_texture as B
class OriginalNativeResources(B.OriginalManagedTexture):
 PROFILE_PATH='manifests/profiles/engine_native_resources_profile.json'
 def test_original_l8_creation_and_descriptors_all_architectures_modes(self):
  for target in self.targets:
   for opt in ('O0','O2'):
    for flat in (False,True):
     with self.subTest(target=target,opt=opt,flat=flat):
      t,o,files=self.sample(target,opt,flat);s=t.execution_summary;e=self.expected
      self.assertEqual((len(t.addresses),s['executed'],s['returned'],s['instructions_executed']),(e['compiled_ranges'],e['starts'],e['rets'],e['instructions']))
      self.assertEqual(s['blocker'],e['blocker']);self.assertEqual(s['fp_top'],7)
      rows=s['device_calls'];creates=[r for r in rows if r['name']=='CreateTexture'and r['status']=='implemented']
      self.assertEqual(len([r for r in creates if r['arguments'][1:3]==['0x1','0x1']and r['arguments'][5]=='0x15']),2)
      self.assertTrue(any(r['arguments'][1:3]==['0x40','0x40']for r in creates));self.assertTrue(any(r['arguments'][1:3]==['0x100','0x100']for r in creates))
      self.assertEqual(rows[-1]['name'],'LockRect');self.assertEqual(rows[-1]['result'],0)
      self.assertFalse(any(r['name']in ('Clear','Present','DrawPrimitive','DrawIndexedPrimitive')for r in rows));self.assertEqual(files['migrated.txt']['size'],55)
  self.assertIsNone(self.host.error)
  uploads=[r for r in self.host.events if r['op']=='texture_upload']
  self.assertTrue(uploads);self.assertTrue(all(r['readback_verified']for r in uploads))
  self.assertTrue({4096,1024,256,64,16,4,1}.issubset({r['bytes']for r in uploads}))
