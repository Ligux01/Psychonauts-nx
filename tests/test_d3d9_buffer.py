import json,struct,subprocess,sys,unittest,os,time
from tools.pipeline.arm64_audit import target_settings
from tools.graphics.d3d9_caps import c_config
from pathlib import Path
from tools.contracts.dinput_contract import Factory
from tools.graphics.d3d9_buffer import create,method
ROOT=Path(__file__).resolve().parents[1]
class ReachedVertexBuffer(unittest.TestCase):
 def test_native_windows_contract_and_real_gl(self):
  r=json.loads((ROOT/'manifests/windows/d3d9_buffer_windows_reference.json').read_text())['capture'];self.assertEqual((r['vb_create_hr'],r['vb_size'],r['vb_fvf']),('00000000','00000048','00000142'));self.assertEqual(r['vb_lock0_hr'],'00000000');self.assertEqual(r['vb_desc_bytes'],'00000018');self.assertEqual(r['vb_zero_hr'],'8876086C');self.assertEqual((r['vb144_create_hr'],r['vb144_size'],r['vb144_fvf']),('00000000','00000090','00000012'))
  self.assertEqual((r['vb196608_create_hr'],r['vb196608_size'],r['vb196608_fvf'],r['vb196608_unlock_hr']),('00000000','00030000','00000000','00000000'))
  self.assertEqual((r['vb65536_create_hr'],r['vb65536_size'],r['vb65536_fvf'],r['vb65536_unlock_hr']),('00000000','00010000','00000000','00000000'))
  self.assertEqual((r['vb56000_create_hr'],r['vb56000_size'],r['vb56000_fvf'],r['vb56000_unlock_hr']),('00000000','0000DAC0','00000042','00000000'))
  p=subprocess.run([sys.executable,str(ROOT/'tests/recomp/buffer_resource_probe.py')],cwd=ROOT,capture_output=True,text=True,timeout=30);self.assertEqual(p.returncode,0,p.stdout+p.stderr);self.assertTrue(json.loads(p.stdout)['passed'])
 def test_shadow_lock_lifetime_and_guarded_failures(self):
  memory=bytearray(4096);cursor=64;registry=Factory(64);events=[]
  def allocate(n):
   nonlocal cursor
   a=cursor;cursor+=(n+31)&~31;return a
  def read(a,n):return bytes(memory[a:a+n])
  def write(a,b):memory[a:a+len(b)]=b
  def access(a,n,f):return 0<a<=len(memory)-n
  class Host:
   def request(self,*a):events.append(a);return 4 if a[0]==21 else 1
   def upload_buffer(self,h,o,data):events.append((h,o,data));return 1
  host=Host();device=registry.issue('IDirect3DDevice9',write,allocate);out=allocate(32)
  self.assertEqual(create(registry,[device,72,0,0x142,1,out,0],0xfd180068,read,write,access,allocate,host),0);obj=struct.unpack('<I',read(out,4))[0]
  self.assertEqual(method(registry,[obj,0,72,out+4,0],0xfd1d002c,read,write,access,host),0);storage=struct.unpack('<I',read(out+4,4))[0];write(storage,bytes(range(72)))
  before=(bytes(memory),list(events))
  with self.assertRaises(ValueError):method(registry,[obj,0,72,out+4,0],0xfd1d002c,read,write,access,host)
  self.assertEqual((bytes(memory),events),before)
  self.assertEqual(method(registry,[obj],0xfd1d0030,read,write,access,host),0);self.assertEqual(events[-1],(4,0,bytes(range(72))))
  with self.assertRaises(ValueError):method(registry,[obj],0xfd1d0030,read,write,access,host)
  self.assertEqual(registry.iunknown([obj],0xfd1d0008,read,write,access),0);self.assertEqual(registry.issued[device]['references'],1)
  with self.assertRaises(ValueError):method(registry,[obj,0,0,out+4,0],0xfd1d002c,read,write,access,host)

 def test_reached_normal_layouts_are_guarded_by_size_and_fvf(self):
  for size,fvf,usage,pool in ((144,0x12,0,1),(864,0x12,0,1),(196608,0,0,1),(65536,0,0,1),(56000,0x42,0,1),(393216,0x142,0x208,0),(194208,0x12,0x208,0),(64736,0x100,0x208,0),(98304,0x12,0x208,0)):
   registry=Factory(64);memory=bytearray(1048576);cursor=64;events=[]
   def allocate(n):
    nonlocal cursor
    a=cursor;cursor+=(n+31)&~31;return a
   def read(a,n):return bytes(memory[a:a+n])
   def write(a,b):memory[a:a+len(b)]=b
   def access(a,n,f):return 0<a<=len(memory)-n
   class Host:
    def request(self,*a):events.append(a);return 4
    def upload_buffer(self,h,o,b):self.data=b;return 1
   host=Host();device=registry.issue('IDirect3DDevice9',write,allocate);out=allocate(32)
   with self.assertRaises(ValueError):create(registry,[device,72,0,0x12,1,out,0],0xfd180068,read,write,access,allocate,host)
   self.assertFalse(events);self.assertEqual(create(registry,[device,size,usage,fvf,pool,out,0],0xfd180068,read,write,access,allocate,host),0);obj=struct.unpack('<I',read(out,4))[0]
   self.assertEqual(method(registry,[obj,0,0,out+4,0],0xfd1d002c,read,write,access,host),0);ptr=struct.unpack('<I',read(out+4,4))[0];write(ptr,bytes(n&255 for n in range(size)));self.assertEqual(method(registry,[obj],0xfd1d0030,read,write,access,host),0);self.assertEqual(host.data,bytes(n&255 for n in range(size)))
   self.assertEqual(method(registry,[obj,out+8],0xfd1d0034,read,write,access,host),0);self.assertEqual(struct.unpack('<6I',read(out+8,24)),(100,6,usage,pool,size,fvf))

 def test_reached_dynamic_factory_capture(self):
  r=json.loads((ROOT/'manifests/windows/d3d9_dynamic_buffer_windows_reference.json').read_text())['capture']
  self.assertEqual(tuple(r[k]for k in ('dvb_create_hr','dvb_size','dvb_usage','dvb_pool','dvb_fvf','dvb_lock_hr','dvb_unlock_hr','dvb_release')),('00000000','00060000','00000208','00000000','00000142','00000000','00000000','00000000'))
  self.assertEqual(tuple(r[k]for k in ('dvbn_create_hr','dvbn_size','dvbn_usage','dvbn_pool','dvbn_fvf','dvbn_unlock_hr')),('00000000','0002F6A0','00000208','00000000','00000012','00000000'))
  self.assertEqual(tuple(r[k]for k in ('dvbt_create_hr','dvbt_size','dvbt_usage','dvbt_pool','dvbt_fvf','dvbt_unlock_hr')),('00000000','0000FCE0','00000208','00000000','00000100','00000000'))
 def test_dynamic_byte_bounds_match_reference_and_guard_before_effects(self):
  r=json.loads((ROOT/'manifests/windows/d3d9_dynamic_buffer_windows_reference.json').read_text())['capture']
  self.assertEqual((r['dvb_one_hr'],r['dvb_zero_hr'],r['dvb_zero_output']),('8876086C','8876086C','00000000'))
  self.assertEqual((r['dvb_edge_hr_000'],r['dvb_edge_hr_002']),('00000000','00000000'))
  self.assertEqual((r['dvbs_create_hr'],r['dvbs_size'],r['dvbs_fvf'],r['dvbs_unlock_hr']),('00000000','00018000','00000012','00000000'))
  # Invalid dynamic combinations stop before host allocation or guest writes.
  registry=Factory(64);memory=bytearray(4096);cursor=64;events=[]
  def alloc(n):
   nonlocal cursor
   a=cursor;cursor+=(n+31)&~31;return a
  def read(a,n):return bytes(memory[a:a+n])
  def write(a,b):memory[a:a+len(b)]=b
  def access(a,n,f):return 0<a<=len(memory)-n
  class Host:
   def request(self,*a):events.append(a);return 1
  device=registry.issue('IDirect3DDevice9',write,alloc);out=alloc(4);write(out,b'ABCD')
  for size,usage,fvf,pool,shared in ((1,0x208,0x12,0,0),(25,0x208,0x12,0,0),(393217,0x208,0x12,0,0),(98304,0x208,0x12,1,0),(98304,0x208,0x42,0,0),(98304,0x208,0x12,0,1)):
   with self.assertRaises(ValueError):create(registry,[device,size,usage,fvf,pool,out,shared],0xfd180068,read,write,access,alloc,Host())
   self.assertFalse(events);self.assertEqual(read(out,4),b'ABCD')
 def test_dynamic_native_arm64_abi_and_fpu(self):
  out=ROOT/'build/fixtures/phase49/dynamic-abi';out.mkdir(exist_ok=True);conf=out/'caps.h';conf.write_text('\n'.join(c_config(True))+'\n');rows=[];start=time.monotonic()
  for target in (('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for variant in ('uv','normal','tex'):
    for opt in ('O0','O2'):
     binary=out/(target+'-'+opt+'-'+variant);cmd=[cc,*flags,'-'+opt,'-std=c11','-DTEST_DYNAMIC_BUFFER',*(['-DTEST_DYNAMIC_NORMAL']if variant=='normal'else['-DTEST_DYNAMIC_TEX']if variant=='tex'else[]),'-fno-strict-aliasing','-include',str(conf),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/d3d9_device_probe.c'),*ld,'-pthread','-lm','-o',str(binary)]
     v=subprocess.run(cmd,capture_output=True,text=True);self.assertEqual(v.returncode,0,v.stderr);v=subprocess.run([*runner,str(binary)],capture_output=True,text=True,timeout=15);self.assertEqual(v.returncode,0,v.stdout+v.stderr);rows.append(dict(target=target,opt=opt,variant=variant,command=cmd))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=rows),indent=2)+'\n')
