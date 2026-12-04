"""Reached diagnostic metadata/OLE ownership; native Windows captures are separate."""
import struct,unittest,json,os,subprocess,shutil,time
from pathlib import Path
from tools.contracts.dinput_contract import Factory
from tools.contracts.dxdiag_contract import invoke
from tools.contracts.ole_contract import Ole
class DiagnosticContracts(unittest.TestCase):
 def setUp(self):
  self.memory=bytearray(32768);self.heap=4096;self.registry=Factory();self.ole=Ole();self.freed=[]
  self.provider=self.registry.issue('DxDiagProvider',self.write,self.allocate)
 def allocate(self,n):
  a=self.heap;self.heap+=(n+31)&~31;return a
 def read(self,a,n):return bytes(self.memory[a:a+n])
 def write(self,a,b):self.memory[a:a+len(b)]=b
 def access(self,a,n,f):return 0<a and n>0 and a+n<=len(self.memory)
 def call(self,site,args,kind,slot):return invoke(self.registry,site,args,0xfd100000+kind*65536+slot*4,self.read,self.write,self.access,self.allocate,self.ole)
 def initialize(self):
  self.write(32,struct.pack('<4I',16,111,0,0));return self.call(0x4069c7,[self.provider,32],4,3)
 def test_windows_capture_types_state_and_cleanup(self):
  r=json.loads((Path(__file__).resolve().parents[1]/'manifests/windows/dxdiag_windows_reference.json').read_text())['capture']
  for key in('dxdiag_initialize','initialize_repeat','root','root_repeat','system','system_repeat','letter_clear'):self.assertEqual(int(r[key],16),0)
  self.assertEqual(int(r['root_before_init'],16),0x800401f0);self.assertEqual(r['root_before_init_null'],'00000000')
  for key in('initialize_bad_header','initialize_bad_size'):self.assertEqual(int(r[key],16),0x80070057)
  self.assertEqual(r['root_same'],'00000000');self.assertEqual(r['system_same'],'00000000');self.assertEqual(int(r['major_variant_0'],16),19);self.assertEqual(int(r['letter_vt'],16),8)
  self.assertEqual(int(r['letter_chars'],16),1);self.assertEqual(int(r['letter_bytes'],16),2);self.assertEqual(int(r['ascii_conversion'],16),2);self.assertEqual(int(r['ascii_conversion_tail'],16),0xa5)
 def test_initialization_state_repeat_and_rejected_parameters(self):
  self.write(64,b'KEEP');self.assertEqual(self.call(0x4069f4,[self.provider,64],4,4),0x800401f0);self.assertEqual(self.read(64,4),b'KEEP')
  self.assertEqual(self.initialize(),0);self.assertEqual(self.initialize(),0)
  for size,header in((12,111),(16,110)):
   self.write(32,struct.pack('<4I',size,header,0,0));self.assertEqual(self.call(0x4069c7,[self.provider,32],4,3),0x80070057)
  self.write(32,struct.pack('<4I',16,111,1,0))
  with self.assertRaises(ValueError):self.call(0x4069c7,[self.provider,32],4,3)
 def test_fresh_containers_properties_and_bstr_cleanup(self):
  self.initialize();roots=[]
  for _ in range(2):
   self.assertEqual(self.call(0x4069f4,[self.provider,64],4,4),0);roots.append(struct.unpack('<I',self.read(64,4))[0])
  self.assertNotEqual(*roots);self.write(128,'DxDiag_SystemInfo\0'.encode('utf-16le'))
  self.assertEqual(self.call(0x406a18,[roots[0],128,64],5,5),0);system=struct.unpack('<I',self.read(64,4))[0]
  for name,kind,value in(('dwDirectXVersionMajor',19,9),('dwDirectXVersionMinor',19,0),('szDirectXVersionLetter',8,None)):
   self.write(256,(name+'\0').encode('utf-16le'));self.write(512,b'\xa5'*16);self.ole.invoke('VariantInit',[512],self.read,self.write,self.access,self.freed.append)
   self.assertEqual(self.read(512,16),bytes(16));self.assertEqual(self.call(0x406a46,[system,256,512],6,8),0)
   words=struct.unpack('<4I',self.read(512,16));self.assertEqual(words[:2],(kind,0))
   if value is not None:self.assertEqual(words[2],value)
   else:
    pointer=words[2];self.assertEqual(self.read(pointer-4,8),b'\x02\0\0\0c\0\0\0');self.assertEqual(self.ole.invoke('SysStringLen',[pointer],self.read,self.write,self.access,self.freed.append),1)
   self.assertEqual(self.ole.invoke('VariantClear',[512],self.read,self.write,self.access,self.freed.append),0);self.assertEqual(self.read(520,8),struct.pack('<2I',words[2],0))
  self.assertEqual(self.freed,[pointer-4])
  with self.assertRaises(ValueError):self.ole.invoke('SysStringLen',[pointer],self.read,self.write,self.access,self.freed.append)
  self.assertEqual(self.registry.iunknown([system],0xfd160008,self.read,self.write,self.access),0)
  with self.assertRaises(ValueError):self.call(0x406a46,[system,256,512],6,8)
 def test_ascii_conversion_preserves_tail_and_guards_unadmitted_input(self):
  self.write(32,b'c\0\0\0');self.write(64,b'\xa5'*10);args=[0,0,32,0xffffffff,64,10,0,0]
  self.assertEqual(self.ole.invoke('WideCharToMultiByte',args,self.read,self.write,self.access,self.freed.append),2);self.assertEqual(self.read(64,10),b'c\0'+b'\xa5'*8)
  self.write(32,b'\x80\0');before=bytes(self.memory)
  with self.assertRaises(ValueError):self.ole.invoke('WideCharToMultiByte',args,self.read,self.write,self.access,self.freed.append)
  self.assertEqual(bytes(self.memory),before)

 def test_native_arm64_reached_contract_negative_paths(self):
  root=Path(__file__).resolve().parents[1];out=root/'build/fixtures/phase30/contracts';out.mkdir(exist_ok=True);started=time.monotonic();cases=[]
  for target in(('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   for opt in('O0','O2'):
    binary=out/(target+'-'+opt);runner=[]if target=='native'else[shutil.which('qemu-aarch64')or shutil.which('qemu-aarch64-static')]
    cmd=['gcc'if target=='native'else'aarch64-linux-gnu-gcc','-'+opt,'-std=c11','-fno-strict-aliasing','-I',str(root/'tests/recomp'),str(root/'tests/recomp/dxdiag_probe.c'),'-o',str(binary)]+(['-static']if runner else[])
    subprocess.run(cmd,check=True,capture_output=True);p=subprocess.run([*runner,str(binary)],check=True,capture_output=True,text=True);self.assertIn('DxDiag state/provenance and OLE ownership passed',p.stdout);cases.append(dict(target=target,opt=opt,command=cmd,result=p.stdout))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-started,cases=cases),indent=2)+'\n')
