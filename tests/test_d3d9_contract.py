import json,os,struct,subprocess,time,unittest
from pathlib import Path
from tools.graphics.d3d9_contract import factory,IID,identifier,identifier_bytes
from tools.contracts.dinput_contract import Factory,IID_UNKNOWN
from tools.pipeline.arm64_audit import target_settings
ROOT=Path(__file__).resolve().parents[1]
class D3D9FactoryContracts(unittest.TestCase):
 def test_windows_sdk_and_issued_identity_lifetime(self):
  r=json.loads((ROOT/'manifests/windows/d3d9_windows_reference.json').read_text())['capture'];self.assertEqual(r['sdk31_nonnull'],'00000001');self.assertEqual(r['sdk33_nonnull'],'00000000')
  m=bytearray(8192);heap=4096
  def allocate(n):
   nonlocal heap
   a=heap;heap+=(n+31)&~31;return a
  def read(a,n):return bytes(m[a:a+n])
  def write(a,b):m[a:a+len(b)]=b
  access=lambda a,n,f:0<a and a+n<=len(m)
  reg=Factory();a=factory(reg,32,write,allocate);self.assertEqual(reg.issued[a]['unknown'],a);self.assertEqual(factory(reg,0,write,allocate),0);self.assertEqual(factory(reg,33,write,allocate),0)
  write(16,IID);write(32,IID_UNKNOWN)
  for guid in(16,32):
   self.assertEqual(reg.iunknown([a,guid,64],0xfd170000,read,write,access),0);self.assertEqual(struct.unpack('<I',read(64,4))[0],a);self.assertEqual(reg.iunknown([a],0xfd170008,read,write,access),1)
  self.assertEqual(identifier(reg,[a,0,0,128],0xfd170014,read,write,access),0);self.assertEqual(read(128,1100),identifier_bytes());write(128,b'\xa5'*1100);self.assertEqual(identifier(reg,[a,0xffffffff,0,128],0xfd170014,read,write,access),0x8876086c);self.assertEqual(read(128,1100),b'\xa5'*1100)
  self.assertEqual(reg.iunknown([a],0xfd170008,read,write,access),0)
  with self.assertRaises(ValueError):reg.iunknown([a],0xfd170004,read,write,access)
  with self.assertRaises(ValueError):factory(reg,2,write,allocate)
 def test_native_arm64_factory_and_guards(self):
  out=ROOT/'build/fixtures/phase32/contracts';out.mkdir(exist_ok=True);started=time.monotonic();cases=[]
  for target in(('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in('O0','O2'):
    binary=out/(target+'-'+opt);cmd=[cc,*flags,'-'+opt,'-std=c11','-pthread','-fno-strict-aliasing','-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/d3d9_probe.c'),*ld,'-o',str(binary)];subprocess.run(cmd,check=True,capture_output=True);r=subprocess.run([*runner,str(binary)],check=True,capture_output=True,text=True);self.assertIn('D3D9 issued identity/lifetime',r.stdout);cases.append(dict(target=target,opt=opt,command=cmd))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-started,cases=cases),indent=2)+'\n')
