import json,os,struct,subprocess,time,unittest
from pathlib import Path
from tools.graphics.d3d9_texture import create
from tools.contracts.dinput_contract import Factory,KINDS
from tools.pipeline.arm64_audit import target_settings
from tools.graphics.d3d9_caps import c_config
ROOT=Path(__file__).resolve().parents[1]
class TextureContracts(unittest.TestCase):
 def test_windows_contract_and_transactional_guest_lifetime(self):
  c=json.loads((ROOT/'manifests/windows/d3d9_texture_windows_reference.json').read_text())['capture'];self.assertEqual(c['texture_vtable_bytes'],'00000058');self.assertEqual(c['texture_bad_pool_hr'],'8876086C');self.assertEqual(c['texture_bad_pool_out'],'00000000');self.assertEqual(c['texture_device_during'],'00000003')
  mem=bytearray(8192);heap=512
  def alloc(n):
   nonlocal heap
   a=heap;heap+=(n+31)&~31;return a
  read=lambda a,n:bytes(mem[a:a+n])
  def write(a,b):mem[a:a+len(b)]=b
  access=lambda a,n,f:0<a and a+n<=len(mem)
  class Host:
   def __init__(s):s.calls=[];s.fail=False
   def request(s,*args):
    s.calls.append(args)
    if s.fail:raise ValueError('GL allocation failed')
    return 23 if args[0]==11 else 1
  host=Host();reg=Factory();device=reg.issue('IDirect3DDevice9',write,alloc);destroyed=[];reg.issued[device]['on_final_release']=lambda:destroyed.append(device);args=[device,640,480,1,1,21,0,128,0]
  for index,value in((1,0),(5,0),(6,2)):
   bad=list(args);bad[index]=value;write(128,b'\xa5'*4);self.assertEqual(create(reg,bad,0xfd18005c,read,write,access,alloc,host),0x8876086c);self.assertEqual(read(128,4),bytes(4));self.assertFalse(host.calls)
  for out in(0,8191):
   bad=list(args);bad[7]=out
   with self.assertRaises(ValueError):create(reg,bad,0xfd18005c,read,write,access,alloc,host)
  host.fail=True;write(128,b'\xa5'*4)
  with self.assertRaisesRegex(ValueError,'GL allocation'):create(reg,args,0xfd18005c,read,write,access,alloc,host)
  self.assertEqual(read(128,4),b'\xa5'*4);self.assertEqual(len(reg.issued),1)
  host.fail=False;self.assertEqual(create(reg,args,0xfd18005c,read,write,access,alloc,host),0);texture=struct.unpack('<I',read(128,4))[0];self.assertEqual(reg.issued[device]['references'],2)
  write(160,KINDS['IDirect3DTexture9'][2]);self.assertEqual(reg.iunknown([texture,160,192],0xfd1a0000,read,write,access),0);self.assertEqual(struct.unpack('<I',read(192,4))[0],texture);self.assertEqual(reg.iunknown([texture],0xfd1a0008,read,write,access),1)
  self.assertEqual(reg.iunknown([device],0xfd180008,read,write,access),1);self.assertFalse(destroyed);self.assertEqual(reg.iunknown([texture],0xfd1a0008,read,write,access),0);self.assertEqual(destroyed,[device]);self.assertEqual(host.calls[-1],(12,23))
  with self.assertRaises(ValueError):reg.iunknown([texture],0xfd1a0004,read,write,access)
 def test_real_gl_rgba8_fbo_and_owned_teardown(self):
  from tools.graphics.window_host import WindowHost,Client
  with WindowHost()as host:
   c=Client();c.request(1,640,480,b'Render-target texture');c.request(6,640,480);texture=c.request(11,640,480);self.assertTrue(texture);self.assertEqual(c.request(12,texture),1);self.assertTrue(c.request(11,640,480));c.request(7);c.request(3);c.close()
  self.assertIsNone(host.error);events=[e for e in host.events if e['op']=='texture'];self.assertIn('texture_640x480_RGBA8_level0_FBO_complete',events[0]['events']);self.assertIn('texture_bindings_restored',events[0]['events'])
 def test_native_arm64_texture_abi_fpu_guards_and_parent_retention(self):
  out=ROOT/'build/fixtures/phase36/contracts';out.mkdir(parents=True,exist_ok=True);conf=out/'caps.h';conf.write_text('\n'.join(c_config(True))+'\n');rows=[];start=time.monotonic()
  for target in(('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in('O0','O2'):
    binary=out/(target+'-'+opt);cmd=[cc,*flags,'-'+opt,'-DTEST_TEXTURE','-std=c11','-pthread','-fno-strict-aliasing','-include',str(conf),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/d3d9_device_probe.c'),*ld,'-o',str(binary)];p=subprocess.run(cmd,capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr);p=subprocess.run([*runner,str(binary)],capture_output=True,text=True,timeout=15);self.assertEqual(p.returncode,0,p.stderr);rows.append(dict(target=target,opt=opt,unit_stub=True))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=rows),indent=2)+'\n')
