"""Reached DirectInput factory and required COM identity/lifetime contracts."""
import hashlib,json,os,shutil,struct,subprocess,time,unittest
from pathlib import Path
from tools.contracts.dinput_contract import Factory,IID,IID_UNKNOWN,TOKEN_BASE
ROOT=Path(__file__).resolve().parents[1]
REFERENCE=json.loads((ROOT/'manifests/windows/phase28_windows_reference.json').read_text())
class Memory:
 def __init__(self):self.data=bytearray(0x800000);self.heap=0x100000
 def read(self,a,n):return bytes(self.data[a:a+n])
 def write(self,a,b):self.data[a:a+len(b)]=b
 def access(self,a,n,flags):return 0<a and a+n<=len(self.data)
 def allocate(self,n):a=self.heap;self.heap+=(n+31)&~31;return a
 def word(self,a):return struct.unpack('<I',self.read(a,4))[0]
class DirectInputContracts(unittest.TestCase):
 def setUp(self):
  self.m=Memory();self.f=Factory();self.m.write(0x20000,IID);self.m.write(0x20100,struct.pack('<I',0x12345678))
 def create(self,version=0x800,iid=0x20000,out=0x20100,outer=0):
  m=self.m;return self.f.create([0x400000,version,iid,out,outer],m.read,m.write,m.access,m.allocate)
 def invoke(self,obj,slot,*args):
  m=self.m;token=m.word(m.word(obj)+slot*4);return self.f.iunknown([obj,*args],token,m.read,m.write,m.access)
 def test_factory_observed_call_and_four_reference_negatives(self):
  m=self.m;rows={r['case']:r for r in REFERENCE['captures']['factory']['rows']}
  before=m.read(0x20100,4);self.assertEqual(self.create(out=0),int(rows['null_output']['hresult'],16));self.assertEqual(m.read(0x20100,4),before)
  self.assertEqual(self.create(version=0x700),int(rows['unsupported_version']['hresult'],16));self.assertEqual(m.word(0x20100),0)
  m.write(0x20020,bytes(16));self.assertEqual(self.create(iid=0x20020),int(rows['unsupported_iid']['hresult'],16));self.assertEqual(m.word(0x20100),0)
  self.assertEqual(self.create(),REFERENCE['captures']['keyboard']['factory']);obj=m.word(0x20100)
  self.assertEqual(self.create(outer=obj),REFERENCE['captures']['keyboard']['aggregation_hr']);self.assertEqual(m.word(0x20100),0);self.assertEqual(self.f.issued[obj]['references'],1)
  for outer in(0x33333,0xfffffffc):
   m.write(0x20100,b'KEEP');heap=m.heap
   with self.assertRaises(ValueError):self.create(outer=outer)
   self.assertEqual(m.read(0x20100,4),b'KEEP');self.assertEqual(m.heap,heap)
 def test_canonical_identity_reference_counts_and_stale_interfaces(self):
  self.create();m=self.m;obj=m.word(0x20100);r=REFERENCE['captures']['keyboard'];m.write(0x20020,IID_UNKNOWN);m.write(0x20040,bytes(16))
  self.assertEqual(self.invoke(obj,1),r['addref']);self.assertEqual(self.invoke(obj,2),r['extra_release'])
  self.assertEqual(self.invoke(obj,0,0x20000,0x20100),r['query']);self.assertEqual(m.word(0x20100),obj);self.assertEqual(self.invoke(obj,2),1)
  self.assertEqual(self.invoke(obj,0,0x20020,0x20100),r['iunknown_query']);unknown=m.word(0x20100);self.assertNotEqual(obj,unknown)
  self.assertEqual(self.invoke(unknown,0,0x20020,0x20100),0);self.assertEqual(m.word(0x20100),unknown)
  self.assertEqual(self.invoke(unknown,0,0x20000,0x20100),0);self.assertEqual(m.word(0x20100),obj)
  self.assertEqual([self.invoke(o,2)for o in(obj,unknown,unknown)],[3,2,1])
  self.assertEqual(self.invoke(obj,0,0x20040,0x20100),int(r['unsupported_query'],16));self.assertEqual(m.word(0x20100),0);self.assertEqual(self.f.issued[obj]['references'],1)
  self.assertEqual(self.invoke(obj,2),0)
  for o in(obj,unknown):
   with self.assertRaises(ValueError):self.invoke(o,1)
 def test_copied_or_tampered_vtables_never_confer_provenance(self):
  self.create();m=self.m;obj=m.word(0x20100);m.write(0x20300,m.read(obj,4))
  with self.assertRaises(ValueError):self.f.iunknown([0x20300],TOKEN_BASE+4,m.read,m.write,m.access)
  vt=m.word(obj);m.write(vt+4,struct.pack('<I',TOKEN_BASE+8))
  with self.assertRaises(ValueError):self.f.iunknown([obj],TOKEN_BASE+4,m.read,m.write,m.access)
  self.assertEqual(self.f.issued[obj]['references'],1)
 def test_native_and_arm64_factory_lifetime_and_negative_contracts(self):
  out=ROOT/'build/fixtures/phase28/contracts';out.mkdir(parents=True,exist_ok=True);results=[];start=time.monotonic()
  targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  for target in targets:
   compiler='gcc'if target=='native'else'aarch64-linux-gnu-gcc';runner=[]if target=='native'else[shutil.which('qemu-aarch64')or shutil.which('qemu-aarch64-static')]
   self.assertTrue(shutil.which(compiler));self.assertTrue(target=='native'or runner[0])
   for opt in('O0','O2'):
    binary=out/('dinput-'+target+'-'+opt);cmd=[compiler,'-'+opt,'-std=c11','-Werror=implicit-function-declaration','-fno-strict-aliasing','-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/dinput_probe.c'),'-o',str(binary)]
    if target=='aarch64':cmd+=['-static']
    subprocess.run(cmd,check=True,capture_output=True);p=subprocess.run([*runner,str(binary)],check=True,capture_output=True,text=True);r=json.loads(p.stdout)
    rows={r['case']:r for r in REFERENCE['captures']['factory']['rows']}
    for key in('null_output','unsupported_iid','unsupported_version'):self.assertEqual(r[key],int(rows[key]['hresult'],16))
    self.assertEqual(r['aggregation'],REFERENCE['captures']['keyboard']['aggregation_hr']);self.assertTrue(r['canonical_identity']);self.assertTrue(r['stale_and_forged_rejected'])
    results.append(dict(target=target,opt=opt,command=cmd,binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),result=r))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=results),indent=2)+'\n')
