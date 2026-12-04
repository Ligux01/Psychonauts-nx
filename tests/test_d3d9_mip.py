import json,os,subprocess,sys,time,unittest
from pathlib import Path
from tools.pipeline.arm64_audit import target_settings
from tools.graphics.d3d9_caps import c_config
ROOT=Path(__file__).resolve().parents[1]
class ReachedMipTexture(unittest.TestCase):
 def test_native_windows_layout_and_real_native_gl_chain(self):
  r=json.loads((ROOT/'manifests/windows/d3d9_mip_managed_windows_reference.json').read_text())['capture'];self.assertEqual(r['mip_levels'],'00000007')
  self.assertEqual([int(r['mip%d_pitch'%n],16)for n in range(7)],[64,32,16,8,4,4,4])
  p=subprocess.run([sys.executable,str(ROOT/'tests/recomp/mip_resource_probe.py')],cwd=ROOT,capture_output=True,text=True,timeout=30);self.assertEqual(p.returncode,0,p.stdout+p.stderr);self.assertTrue(json.loads(p.stdout)['passed'])
 def test_native_arm64_row_padding_mip_abi_and_lifetime(self):
  out=ROOT/'build/fixtures/phase47/mip-abi';out.mkdir(parents=True,exist_ok=True);config=out/'caps.h';config.write_text(chr(10).join(c_config(True))+chr(10));rows=[];start=time.monotonic()
  for target in (('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in ('O0','O2'):
    binary=out/(target+'-'+opt);cmd=[cc,*flags,'-'+opt,'-DTEST_TEXTURE','-DTEST_MANAGED_TEXTURE','-DTEST_MANAGED_ARGB','-DSH2_D3D9_MANAGED_TEXTURES','-DSH2_D3D9_MANAGED_ARGB','-DCPP_DI_LIMIT=64','-std=c11','-pthread','-fno-strict-aliasing','-include',str(config),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/d3d9_device_probe.c'),*ld,'-o',str(binary)]
    p=subprocess.run(cmd,capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr);p=subprocess.run([*runner,str(binary)],capture_output=True,text=True,timeout=20);self.assertEqual(p.returncode,0,p.stderr);rows.append(dict(target=target,opt=opt,command=cmd,scope='ABI/padding/lifetime; GPU validated independently'))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=rows),indent=2)+chr(10))
