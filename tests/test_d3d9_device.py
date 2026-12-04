import json,os,struct,subprocess,time,unittest
from pathlib import Path
from tools.graphics.d3d9_device import create,PRESENT
from tools.graphics.d3d9_caps import c_config,caps_bytes
from tools.contracts.dinput_contract import Factory
from tools.pipeline.arm64_audit import target_settings
ROOT=Path(__file__).resolve().parents[1]
class DeviceContracts(unittest.TestCase):
 def test_windows_contract_caps_provenance_and_lifetime(self):
  c=json.loads((ROOT/'manifests/windows/d3d9_device_windows_reference.json').read_text())['capture'];self.assertEqual(c['device_exact_hr'],'00000000');self.assertEqual(c['device_vtable_bytes'],'000001DC');self.assertEqual(c['device_cw_before'],c['device_cw_after'])
  base=struct.unpack('<76I',caps_bytes());hw=struct.unpack('<76I',caps_bytes(True));self.assertEqual([(n,b)for n,(a,b)in enumerate(zip(base,hw))if a!=b],[(7,0x10000)])
  mem=bytearray(8192);heap=4096
  def alloc(n):
   nonlocal heap
   a=heap;heap+=(n+31)&~31;return a
  read=lambda a,n:bytes(mem[a:a+n])
  def write(a,b):mem[a:a+len(b)]=b
  access=lambda a,n,f:0<a and a+n<=len(mem)
  class Host:
   def __init__(s):s.calls=[]
   def request(s,*a):s.calls.append(a);return 1
  host=Host();reg=Factory();root=reg.issue('IDirect3D9',write,alloc);args=[root,0,1,0x10001,0x46,128,256];write(128,struct.pack('<14I',*PRESENT));write(256,b'\xa5'*4)
  with self.assertRaisesRegex(ValueError,'contradicts caps'):create(reg,args,0xfd170040,read,write,access,alloc,host,caps_bytes())
  self.assertEqual(host.calls,[]);self.assertEqual(read(256,4),b'\xa5'*4)
  for adapter,flags in((0xffffffff,0x46),(0,0),(0,0x66)):
   a=list(args);a[1]=adapter;a[4]=flags;self.assertEqual(create(reg,a,0xfd170040,read,write,access,alloc,host,caps_bytes(True)),0x8876086c);self.assertEqual(read(256,4),bytes(4))
  self.assertEqual(create(reg,args,0xfd170040,read,write,access,alloc,host,caps_bytes(True)),0);obj=struct.unpack('<I',read(256,4))[0];self.assertEqual(reg.issued[root]['references'],2);self.assertEqual(read(140,4),b'\x01\0\0\0');self.assertEqual(host.calls,[(6,640,480)])
  self.assertEqual(reg.iunknown([obj],0xfd180008,read,write,access),0);self.assertEqual(reg.issued[root]['references'],1);self.assertEqual(host.calls[-1],(7,))
  with self.assertRaises(ValueError):reg.iunknown([obj],0xfd180004,read,write,access)
 def test_native_arm64_device_abi_guards_and_fpu(self):
  out=ROOT/'build/fixtures/phase34/contracts';out.mkdir(parents=True,exist_ok=True);conf=out/'device_config.h';conf.write_text('\n'.join(c_config(True))+'\n');rows=[];start=time.monotonic()
  for target in(('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in('O0','O2'):
    binary=out/(target+'-'+opt);cmd=[cc,*flags,'-'+opt,'-std=c11','-pthread','-fno-strict-aliasing','-include',str(conf),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/d3d9_device_probe.c'),*ld,'-o',str(binary)];p=subprocess.run(cmd,capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr);p=subprocess.run([*runner,str(binary)],capture_output=True,text=True,timeout=10);self.assertEqual(p.returncode,0,p.stderr);self.assertIn('unit backend stub only',p.stdout);rows.append(dict(target=target,opt=opt))
   badconf=out/'no_hw_caps.h';badconf.write_text('\n'.join(c_config(False))+'\n');bad=out/(target+'-bad-caps');cmd=[cc,*flags,'-O2','-DTEST_CAPS_MISMATCH','-std=c11','-pthread','-fno-strict-aliasing','-include',str(badconf),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/d3d9_device_probe.c'),*ld,'-o',str(bad)]
   p=subprocess.run(cmd,capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr);p=subprocess.run([*runner,str(bad)],capture_output=True,text=True,timeout=10);self.assertEqual(p.returncode,0,p.stderr);self.assertIn('caps-consistency guard passed',p.stdout);rows.append(dict(target=target,caps_mismatch=True))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=rows),indent=2)+'\n')
 def test_real_gl_owner_formats_ffp_and_teardown(self):
  from tools.graphics.window_host import WindowHost,Client
  with WindowHost()as host:
   c=Client();c.request(1,640,480,b'Owned GL contract');self.assertTrue(c.request(6,640,480));self.assertTrue(c.request(7));c.request(3);c.close();events=host.events
  self.assertIsNone(host.error);made=next(e for e in events if e['op']=='device_create');released=next(e for e in events if e['op']=='device_release');self.assertIn('SH2_FFP_transform_verified',made['events']);self.assertIn('SH2_FFP_directional_lighting_verified',made['events']);self.assertEqual(released['events'][-1],'context_deleted_before_window')
