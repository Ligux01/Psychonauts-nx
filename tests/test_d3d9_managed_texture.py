"""Reached L8 MANAGED contracts, distinct from RGBA8 render targets."""
import json,struct,unittest,os,subprocess,time,sys
from pathlib import Path
from tools.graphics.d3d9_texture import create,managed_method
from tools.contracts.dinput_contract import Factory
from tools.pipeline.arm64_audit import target_settings
from tools.graphics.d3d9_caps import c_config
ROOT=Path(__file__).resolve().parents[1]
class ManagedTextureContracts(unittest.TestCase):
 def test_exact_native_contract_provenance_parent_and_before_effects_guards(self):
  r=json.loads((ROOT/'manifests/windows/d3d9_managed_texture_windows_reference.json').read_text())['capture']
  self.assertEqual((r['l8_create_hr'],r['l8_pitch'],r['l8_read_value']),('00000000','00000004','00000037'))
  mem=bytearray(8192);cursor=512
  def allocate(n):
   nonlocal cursor
   a=cursor;cursor+=(n+31)&~31;return a
  read=lambda a,n:bytes(mem[a:a+n])
  def write(a,b):mem[a:a+len(b)]=b
  access=lambda a,n,f:0<a and a+n<=len(mem)
  class Host:
   def __init__(self):self.calls=[];self.fail=False
   def request(self,*args):
    self.calls.append(args)
    if self.fail:raise ValueError('GL allocation failure')
    return 23 if args[0]==13 else 1
  reg=Factory();device=reg.issue('IDirect3DDevice9',write,allocate);host=Host();args=[device,1,1,1,0,50,1,128,0]
  for index,value in ((1,2),(3,2),(4,1),(5,21),(6,0),(7,0),(8,1)):
   bad=list(args);bad[index]=value;write(128,b'\xa5'*4)
   with self.assertRaises(ValueError):create(reg,bad,0xfd18005c,read,write,access,allocate,host,managed=True)
   self.assertFalse(host.calls);self.assertEqual(read(128,4),b'\xa5'*4)
  with self.assertRaises(ValueError):create(reg,args,0xfd18005c,read,write,access,allocate,host)
  host.fail=True
  with self.assertRaisesRegex(ValueError,'GL allocation'):create(reg,args,0xfd18005c,read,write,access,allocate,host,managed=True)
  self.assertEqual(len(reg.issued),1);self.assertEqual(reg.issued[device]['references'],1)
  host.fail=False;self.assertEqual(create(reg,args,0xfd18005c,read,write,access,allocate,host,managed=True),0)
  texture=struct.unpack('<I',read(128,4))[0];record=reg.issued[texture]
  self.assertEqual(managed_method(reg,[texture],0xfd1a0034,read,write,access,host),1)
  write(256,b'\xa5'*36);self.assertEqual(managed_method(reg,[texture,0,256],0xfd1a0044,read,write,access,host),0)
  self.assertEqual(read(256,32),struct.pack('<8I',50,1,0,1,0,0,1,1));self.assertEqual(read(288,4),b'\xa5'*4)
  write(256,b'\xa5'*32);self.assertEqual(managed_method(reg,[texture,1,256],0xfd1a0044,read,write,access,host),0x8876086c);self.assertEqual(read(256,32),b'\xa5'*32)
  with self.assertRaises(ValueError):managed_method(reg,[texture,0,0],0xfd1a0044,read,write,access,host)
  self.assertEqual(managed_method(reg,[texture,0,320,0,0],0xfd1a004c,read,write,access,host),0)
  self.assertEqual(read(320,8),struct.pack('<2I',4,record['storage']));self.assertTrue(record['locked'])
  with self.assertRaises(ValueError):managed_method(reg,[texture,0,320,0,0],0xfd1a004c,read,write,access,host)
  write(record['storage'],b'\x37\xaa\xbb\xcc');self.assertEqual(managed_method(reg,[texture,0],0xfd1a0050,read,write,access,host),0)
  self.assertEqual(host.calls[-1],(14,23,0x37));self.assertFalse(record['locked']);self.assertEqual(read(record['storage'],4),b'\x37\xaa\xbb\xcc')
  self.assertTrue(record['managed_l8']);self.assertEqual(record['pitch'],4);self.assertTrue(access(record['storage'],4,3));self.assertEqual(reg.issued[device]['references'],2)
  self.assertEqual(reg.iunknown([texture],0xfd1a0008,read,write,access),0);self.assertEqual(reg.issued[device]['references'],1);self.assertEqual(host.calls[-1],(12,23))
  with self.assertRaises(ValueError):reg.iunknown([texture],0xfd1a0004,read,write,access)
 def test_real_gl_l8_allocation_swizzle_and_owned_teardown(self):
  from tools.graphics.window_host import WindowHost,Client
  with WindowHost()as host:
   c=Client();c.request(1,640,480,b'L8 resource probe');c.request(6,640,480);t=c.request(13,1,1);self.assertTrue(t);self.assertEqual(c.request(14,t,0x37),1);self.assertEqual(c.request(12,t),1);self.assertTrue(c.request(13,1,1));c.request(7);c.request(3);c.close()
  self.assertIsNone(host.error);events=[r for r in host.events if r['op']=='texture'and r['operation']==13];self.assertEqual(len(events),2)
  for e in events:self.assertIn('texture_1x1_R8_L8_swizzle_RGB_R_alpha_one',e['events']);self.assertIn('texture_bindings_restored',e['events'])

 def test_native_arm64_managed_abi_lifetime_and_fpu(self):
  out=ROOT/'build/fixtures/phase45/contracts';out.mkdir(parents=True,exist_ok=True);config=out/'caps.h';config.write_text('\n'.join(c_config(True))+'\n');rows=[];start=time.monotonic()
  for target in (('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in ('O0','O2'):
    binary=out/(target+'-'+opt);cmd=[cc,*flags,'-'+opt,'-DTEST_TEXTURE','-DTEST_MANAGED_TEXTURE','-DSH2_D3D9_MANAGED_TEXTURES','-std=c11','-pthread','-fno-strict-aliasing','-include',str(config),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/d3d9_device_probe.c'),*ld,'-o',str(binary)]
    p=subprocess.run(cmd,capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr)
    p=subprocess.run([*runner,str(binary)],capture_output=True,text=True,timeout=20);self.assertEqual(p.returncode,0,p.stderr);rows.append(dict(target=target,opt=opt,command=cmd,unit_stub=True))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=rows),indent=2)+'\n')

 def test_gl_upload_readback_restores_pack_buffers_and_row_state(self):
  p=subprocess.run([sys.executable,str(ROOT/'tests/recomp/l8_upload_state_probe.py')],cwd=ROOT,capture_output=True,text=True,timeout=30)
  self.assertEqual(p.returncode,0,p.stdout+p.stderr);self.assertTrue(json.loads(p.stdout)['passed'])
