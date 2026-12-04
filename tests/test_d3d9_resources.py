import json,os,subprocess,time,unittest,sys
from pathlib import Path
from tools.pipeline.arm64_audit import target_settings
ROOT=Path(__file__).resolve().parents[1]
class NativeResourceCore(unittest.TestCase):
 def test_host_api_native_arm64_owner_resolver_and_before_effect_guards(self):
  out=ROOT/'build/fixtures/phase47/core-abi';out.mkdir(parents=True,exist_ok=True);rows=[];start=time.monotonic()
  for target in (('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in ('O0','O2'):
    binary=out/(target+'-'+opt);cmd=[cc,*flags,'-'+opt,'-std=c11','-Wall','-Wextra','-Werror','-I',str(ROOT/'runtime/d3d9'),str(ROOT/'tests/recomp/d3d9_resources_probe.c'),str(ROOT/'runtime/d3d9/d3d9_resources.c'),*ld,'-o',str(binary)]
    p=subprocess.run(cmd,capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr);p=subprocess.run([*runner,str(binary)],capture_output=True,text=True,timeout=15);self.assertEqual(p.returncode,0,p.stderr);self.assertIn('before-effect guards passed',p.stdout);rows.append(dict(target=target,opt=opt,command=cmd,scope='Host C ABI and fail-before-GL controls, not ARM64 GPU evidence'))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=rows),indent=2)+'\n')
 def test_real_gl_native_argb_roundtrip_and_owner_lifetime(self):
  script=ROOT/'tests/recomp/argb_resource_probe.py';p=subprocess.run([sys.executable,str(script)],cwd=ROOT,capture_output=True,text=True,timeout=30)
  self.assertEqual(p.returncode,0,p.stdout+p.stderr);self.assertTrue(json.loads(p.stdout)['passed'])

 def test_real_gl_dxt1_compressed_roundtrip_and_guards(self):
  script=ROOT/'tests/recomp/dxt1_resource_probe.py';p=subprocess.run([sys.executable,str(script)],cwd=ROOT,capture_output=True,text=True,timeout=30,env=dict(os.environ,PYTHONPATH=str(ROOT)+os.pathsep+os.environ.get('PYTHONPATH','')))
  self.assertEqual(p.returncode,0,p.stdout+p.stderr);self.assertTrue(json.loads(p.stdout)['passed'])

 def test_expanded_com_ledger_limit_is_exact(self):
  from tools.contracts.dinput_contract import Factory
  for limit in (0,17,128,4095,4097):
   with self.assertRaisesRegex(ValueError,'limit'):Factory(limit)
  registry=Factory(4096);memory=bytearray(4*1024*1024);cursor=[64]
  def allocate(n):
   a=cursor[0];cursor[0]+=(n+31)&~31;return a
  def write(a,b):memory[a:a+len(b)]=b
  for _ in range(4096):registry.issue('IDirect3DTexture9',write,allocate)
  with self.assertRaisesRegex(ValueError,'COM object budget'):registry.issue('IDirect3DTexture9',write,allocate)

 def test_com_ledger_budget_is_aligned_and_has_no_failure_effects(self):
  from tools.contracts.dinput_contract import Factory
  for limit in (16,64):
   registry=Factory(limit);memory=bytearray(65536);cursor=64;writes=[]
   def allocate(n):
    nonlocal cursor
    a=cursor;cursor+=(n+31)&~31;return a
   def write(a,b):memory[a:a+len(b)]=b;writes.append((a,len(b)))
   for _ in range(limit):registry.issue('IDirect3DTexture9',write,allocate)
   before=(cursor,len(writes),bytes(memory))
   with self.assertRaisesRegex(ValueError,'COM object budget'):registry.issue('IDirect3DTexture9',write,allocate)
   self.assertEqual((cursor,len(writes),bytes(memory)),before)
