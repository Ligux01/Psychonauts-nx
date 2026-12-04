"""Only the reached WRITEONLY/INDEX16/MANAGED index-buffer contract."""
import json,struct,subprocess,sys,unittest,os,time
from tools.pipeline.arm64_audit import target_settings
from tools.graphics.d3d9_caps import c_config
from pathlib import Path
from tools.contracts.dinput_contract import Factory
from tools.graphics.d3d9_buffer import create,method
ROOT=Path(__file__).resolve().parents[1]
class ReachedIndexBuffer(unittest.TestCase):
 def test_windows_factory_description_and_failure(self):
  r=json.loads((ROOT/'manifests/windows/d3d9_index_windows_reference.json').read_text())['capture']
  self.assertEqual(tuple(r[k]for k in ('ib_create_hr','ib_desc_bytes','ib_format','ib_type','ib_usage','ib_pool','ib_size','ib_lock_hr','ib_unlock_hr','ib_release')),('00000000','00000014','00000065','00000007','00000008','00000001','00006660','00000000','00000000','00000000'))
  self.assertEqual((r['ib_zero_hr'],r['ib_zero_output']),('8876086C','00000000'))
 def test_real_gl_storage_upload_readback_and_cleanup(self):
  v=subprocess.run([sys.executable,str(ROOT/'tests/recomp/index_resource_probe.py')],cwd=ROOT,capture_output=True,text=True,timeout=30);self.assertEqual(v.returncode,0,v.stdout+v.stderr);self.assertTrue(json.loads(v.stdout)['passed'])
 def test_native_arm64_com_abi_fpu_and_negative_controls(self):
  out=ROOT/'build/fixtures/phase49/index-abi-unit';out.mkdir(exist_ok=True);conf=out/'caps.h';conf.write_text('\n'.join(c_config(True))+'\n');rows=[];start=time.monotonic()
  for target in (('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in ('O0','O2'):
    binary=out/(target+'-'+opt);cmd=[cc,*flags,'-'+opt,'-std=c11','-DTEST_INDEX_BUFFER','-fno-strict-aliasing','-include',str(conf),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/d3d9_device_probe.c'),*ld,'-pthread','-lm','-o',str(binary)]
    v=subprocess.run(cmd,capture_output=True,text=True);self.assertEqual(v.returncode,0,v.stderr);v=subprocess.run([*runner,str(binary)],capture_output=True,text=True,timeout=15);self.assertEqual(v.returncode,0,v.stdout+v.stderr);rows.append(dict(target=target,opt=opt,command=cmd))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=rows),indent=2)+'\n')
 def test_guest_identity_lock_descriptor_lifetime_and_guards(self):
  memory=bytearray(131072);cursor=64;registry=Factory(64);events=[]
  def allocate(n):
   nonlocal cursor
   a=cursor;cursor+=(n+31)&~31;return a
  def read(a,n):return bytes(memory[a:a+n])
  def write(a,b):memory[a:a+len(b)]=b
  def access(a,n,f):return 0<a<=len(memory)-n
  class Host:
   def request(self,*a):events.append(a);return 4 if a[0]==21 else 1
   def upload_buffer(self,h,o,b):events.append((h,o,b));return 1
  host=Host();device=registry.issue('IDirect3DDevice9',write,allocate);out=allocate(32);write(out,bytes([0xa5])*32)
  args=[device,26208,8,101,1,out,0]
  with self.assertRaises(ValueError):create(registry,args[:3]+[102]+args[4:],0xfd18006c,read,write,access,allocate,host)
  self.assertEqual(read(out,32),bytes([0xa5])*32);self.assertFalse(events)
  self.assertEqual(create(registry,[device,0,8,101,1,out,0],0xfd18006c,read,write,access,allocate,host),0x8876086c);self.assertEqual(read(out,4),bytes(4));self.assertFalse(events)
  self.assertEqual(create(registry,args,0xfd18006c,read,write,access,allocate,host),0);obj=struct.unpack('<I',read(out,4))[0];self.assertEqual(events,[(21,26208,1)]);self.assertEqual(registry.issued[device]['references'],2)
  self.assertEqual(method(registry,[obj,out+4],0xfd1e0034,read,write,access,host),0);self.assertEqual(struct.unpack('<5I',read(out+4,20)),(101,7,8,1,26208));self.assertEqual(read(out+24,8),bytes([0xa5])*8)
  self.assertEqual(method(registry,[obj,0,0,out+4,0],0xfd1e002c,read,write,access,host),0);storage=struct.unpack('<I',read(out+4,4))[0];data=bytes(n&255 for n in range(26208));write(storage,data)
  with self.assertRaises(ValueError):method(registry,[obj,0,0,out+4,0],0xfd1e002c,read,write,access,host)
  self.assertEqual(method(registry,[obj],0xfd1e0030,read,write,access,host),0);self.assertEqual(events[-1],(4,0,data))
  with self.assertRaises(ValueError):method(registry,[obj],0xfd1e0030,read,write,access,host)
  self.assertEqual(registry.iunknown([obj],0xfd1e0008,read,write,access),0);self.assertEqual(registry.issued[device]['references'],1)
  with self.assertRaises(ValueError):method(registry,[obj,out],0xfd1e0034,read,write,access,host)

  registry.issued[device]['on_final_release']=lambda:events.append('device_destroy')
  self.assertEqual(create(registry,args,0xfd18006c,read,write,access,allocate,host),0);retained=struct.unpack('<I',read(out,4))[0]
  self.assertEqual(registry.iunknown([device],0xfd180008,read,write,access),1)
  self.assertNotIn('device_destroy',events)
  self.assertEqual(registry.iunknown([retained],0xfd1e0008,read,write,access),0);self.assertEqual(events[-1],'device_destroy')
