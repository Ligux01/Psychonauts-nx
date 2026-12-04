"""Reached COM apartment/activation contracts; native Windows reference evidence."""
import json,os,shutil,struct,subprocess,time,unittest
from pathlib import Path
from tools.contracts.com_contract import Apartments,activate,CLSID_DXDIAG,IID_DXDIAG
from tools.contracts.dinput_contract import Factory,IID_UNKNOWN
ROOT=Path(__file__).resolve().parents[1]
REFERENCE=json.loads((ROOT/'manifests/windows/com_windows_reference.json').read_text())['capture']
class ApartmentsAndActivation(unittest.TestCase):
 def test_native_reference_after_actual_input_sequence_and_cleanup(self):
  r=REFERENCE;self.assertEqual(r['after_directinput_type'],'00000001');self.assertEqual(r['after_directinput_qualifier'],'00000001')
  a=Apartments();self.assertEqual(a.initialize(1),int(r['coinitialize_first'],16));self.assertEqual(a.initialize(1),int(r['coinitialize_repeat'],16));self.assertEqual(a.initialize(1,0),int(r['incompatible_mta'],16));a.uninitialize(1)
  self.assertEqual(a.initialize(1,0),0x80010106);a.uninitialize(1);self.assertNotIn(1,a.threads);self.assertEqual(a.initialize(1),int(r['reinitialize_sta'],16));a.uninitialize(1)
  self.assertEqual(a.initialize(1,0),int(r['first_mta'],16));self.assertEqual(a.initialize(1),int(r['sta_while_mta'],16));a.uninitialize(1);a.uninitialize(1);self.assertEqual(a.threads,{})
 def test_guest_thread_isolation_and_invalid_requests(self):
  a=Apartments();self.assertEqual(a.initialize(1,0),0);self.assertEqual(a.initialize(2,2),0);self.assertEqual(a.initialize(1,2),0x80010106);a.uninitialize(2);self.assertEqual(a.threads,{1:(0,1)})
  for tib,mode in((0,2),(1,99)):
   before=dict(a.threads)
   with self.assertRaises(ValueError):a.initialize(tib,mode)
   self.assertEqual(a.threads,before)
  b=Apartments()
  for tib in range(1,17):self.assertEqual(b.initialize(tib),0)
  with self.assertRaises(ValueError):b.initialize(17)
  self.assertEqual(len(b.threads),16);b.uninitialize(1);self.assertEqual(b.initialize(17),0)
 def test_dxdiag_activation_provenance_and_canonical_identity(self):
  mem=bytearray(8192);heap=4096
  def allocate(n):
   nonlocal heap
   address=heap;heap+=(n+31)&~31;return address
  def read(a,n):return bytes(mem[a:a+n])
  def write(a,b):mem[a:a+len(b)]=b
  access=lambda a,n,f:0<a and a+n<=len(mem)
  write(16,CLSID_DXDIAG);write(32,IID_DXDIAG);write(48,IID_UNKNOWN);write(64,b'KEEP');a=Apartments();registry=Factory();args=[16,0,1,32,64]
  with self.assertRaises(ValueError):activate(a,1,args,registry,read,write,access,allocate)
  self.assertEqual(read(64,4),b'KEEP');a.initialize(1)
  self.assertEqual(activate(a,1,args,registry,read,write,access,allocate),int(REFERENCE['dxdiag_activation'],16));obj=struct.unpack('<I',read(64,4))[0]
  self.assertEqual(registry.issued[obj]['kind'],'DxDiagProvider');self.assertEqual(registry.issued[obj]['unknown'],obj)
  self.assertEqual(registry.iunknown([obj],0xfd140004,read,write,access),2);self.assertEqual(registry.iunknown([obj],0xfd140008,read,write,access),1)
  self.assertEqual(registry.iunknown([obj,48,64],0xfd140000,read,write,access),0);self.assertEqual(struct.unpack('<I',read(64,4))[0],obj)
  self.assertEqual(registry.iunknown([obj],0xfd140008,read,write,access),1);self.assertEqual(registry.iunknown([obj],0xfd140008,read,write,access),0)
  with self.assertRaises(ValueError):registry.iunknown([obj],0xfd140004,read,write,access)
 def test_native_arm64_apartment_lifecycle_and_activation(self):
  out=ROOT/'build/fixtures/phase29/contracts';out.mkdir(exist_ok=True);start=time.monotonic();results=[]
  for target in(('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc='gcc'if target=='native'else'aarch64-linux-gnu-gcc';runner=[]if target=='native'else[shutil.which('qemu-aarch64')or shutil.which('qemu-aarch64-static')]
   for opt in('O0','O2'):
    binary=out/(target+'-'+opt);cmd=[cc,'-'+opt,'-std=c11','-fno-strict-aliasing','-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/com_probe.c'),'-o',str(binary)]+(['-static']if runner else[])
    subprocess.run(cmd,capture_output=True,check=True);p=subprocess.run([*runner,str(binary)],capture_output=True,text=True,check=True);self.assertIn('COM apartments and issued DxDiag identity passed',p.stdout);results.append(dict(target=target,opt=opt,command=cmd,result=p.stdout))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=results),indent=2)+'\n')
