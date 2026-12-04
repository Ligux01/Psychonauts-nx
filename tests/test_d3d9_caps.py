import json,os,struct,subprocess,time,unittest
from pathlib import Path
from tools.graphics.d3d9_caps import SPEC,SIZE,caps_bytes,c_config
from tools.pipeline.arm64_audit import target_settings
ROOT=Path(__file__).resolve().parents[1]
class ConservativeD3D9Caps(unittest.TestCase):
 def test_only_read_backend_supported_fields_advertised(self):
  layout=json.loads((ROOT/'manifests/windows/d3d9_caps_windows_reference.json').read_text())['layout']
  self.assertEqual((layout['caps_bytes'],layout['present_bytes'],layout['mode_bytes']),(304,56,16))
  for name,key in(('MaxTextureBlendStages','caps_stages_offset'),('MaxSimultaneousTextures','caps_textures_offset'),('NumSimultaneousRTs','caps_rt_offset')):self.assertEqual(SPEC[name][0],layout[key])
  words=struct.unpack('<76I',caps_bytes());self.assertEqual(SIZE,304)
  self.assertEqual({i*4:v for i,v in enumerate(words)if v},{o:v for o,v,pc,why in SPEC.values()})
  self.assertEqual(words[196//4],0);self.assertEqual(words[204//4],0);self.assertEqual(words[240//4],1)
  self.assertTrue(all(why and pc for o,v,pc,why in SPEC.values()))
 def test_desktop_core2_profile_is_explicit_and_horizon_guarded(self):
  from tools.graphics.d3d9_caps import CORE2,CORE2_SPEC
  base=caps_bytes(True);core=caps_bytes(True,CORE2)
  self.assertEqual(len(core),304)
  expected=bytearray(base)
  for offset,value in CORE2_SPEC.values():struct.pack_into('<I',expected,offset,value)
  self.assertEqual(core,bytes(expected));self.assertEqual(struct.unpack_from('<I',base,0xcc)[0],0)
  self.assertEqual(struct.unpack_from('<I',core,0xcc)[0],0xffff0200)
  self.assertIn('#error SM2 core diagnostic profile has no Horizon graphics validation',c_config(True,CORE2))
  with self.assertRaises(ValueError):caps_bytes(True,'unverified')
 def test_caps_native_arm64_abi_and_negative_paths(self):
  out=ROOT/'build/fixtures/phase33/contracts';out.mkdir(parents=True,exist_ok=True);config=out/'caps_config.h';config.write_text('\n'.join(c_config())+'\n');start=time.monotonic();rows=[]
  for target in(('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in('O0','O2'):
    binary=out/(target+'-'+opt);cmd=[cc,*flags,'-'+opt,'-std=c11','-pthread','-fno-strict-aliasing','-include',str(config),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/d3d9_caps_probe.c'),*ld,'-o',str(binary)]
    subprocess.run(cmd,check=True,capture_output=True);result=subprocess.run([*runner,str(binary)],check=True,capture_output=True,text=True);self.assertIn('no MSAA passed',result.stdout);rows.append(dict(target=target,opt=opt,command=cmd))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=rows),indent=2)+'\n')
