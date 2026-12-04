import json,os,struct,subprocess,time,unittest
from pathlib import Path
from tools.graphics.d3d9_query import create
from tools.contracts.dinput_contract import Factory,KINDS
from tools.pipeline.arm64_audit import target_settings
from tools.graphics.d3d9_caps import c_config
ROOT=Path(__file__).resolve().parents[1]
class QueryContracts(unittest.TestCase):
 def test_captured_contract_provenance_and_parent_lifetime(self):
  capture=json.loads((ROOT/'manifests/windows/d3d9_query_windows_reference.json').read_text())['capture']
  self.assertEqual(capture['query_vtable_bytes'],'00000020');self.assertEqual(capture['query_invalid_hr'],'8876086A');self.assertEqual(capture['query_invalid_out'],'12345678')
  self.assertEqual((capture['query_parent_before'],capture['query_parent_during']),('00000002','00000003'))
  mem=bytearray(8192);heap=512
  def alloc(n):
   nonlocal heap
   a=heap;heap+=(n+31)&~31;return a
  read=lambda a,n:bytes(mem[a:a+n])
  def write(a,b):mem[a:a+len(b)]=b
  access=lambda a,n,f:0<a and a+n<=len(mem)
  class Host:
   def __init__(s):s.calls=[];s.support=True
   def request(s,op,*args):s.calls.append((op,*args));return (2 if s.support else 1)if op==10 else 17 if op==8 else 1
  host=Host();reg=Factory();device=reg.issue('IDirect3DDevice9',write,alloc);destroyed=[];reg.issued[device]['on_final_release']=lambda:destroyed.append(device)
  sentinel=b'\x78\x56\x34\x12';write(128,sentinel)
  for kind in(0,0xffffffff):self.assertEqual(create(reg,[device,kind,128],0xfd1801d8,read,write,access,alloc,host),0x8876086a);self.assertEqual(read(128,4),sentinel)
  self.assertEqual(host.calls,[])
  with self.assertRaises(ValueError):create(reg,[device,9,8191],0xfd1801d8,read,write,access,alloc,host)
  self.assertEqual(host.calls,[])
  self.assertEqual(create(reg,[device,9,0],0xfd1801d8,read,write,access,alloc,host),0);self.assertEqual(len(reg.issued),1)
  host.support=False;self.assertEqual(create(reg,[device,9,128],0xfd1801d8,read,write,access,alloc,host),0x8876086a);self.assertEqual(read(128,4),sentinel)
  host.support=True;self.assertEqual(create(reg,[device,9,128],0xfd1801d8,read,write,access,alloc,host),0);query=struct.unpack('<I',read(128,4))[0];self.assertEqual(reg.issued[device]['references'],2)
  write(160,KINDS['IDirect3DQuery9'][2]);self.assertEqual(reg.iunknown([query,160,192],0xfd190000,read,write,access),0);self.assertEqual(struct.unpack('<I',read(192,4))[0],query)
  self.assertEqual(reg.iunknown([query],0xfd190008,read,write,access),1)
  self.assertEqual(reg.iunknown([device],0xfd180008,read,write,access),1);self.assertFalse(destroyed)
  self.assertEqual(reg.iunknown([query],0xfd190008,read,write,access),0);self.assertEqual(destroyed,[device]);self.assertEqual(host.calls[-1],(9,17))
  with self.assertRaises(ValueError):reg.iunknown([query],0xfd190004,read,write,access)
 def test_real_gl_counter_allocation_and_owner_cleanup(self):
  from tools.graphics.window_host import WindowHost,Client
  with WindowHost()as host:
   c=Client();c.request(1,640,480,b'Query contract');c.request(6,640,480)
   self.assertEqual(c.request(10),2);query=c.request(8);self.assertTrue(query);self.assertEqual(c.request(9,query),1)
   # An unreleased query must also be destroyed before the device context.
   self.assertTrue(c.request(8));c.request(7);c.request(3);c.close()
  self.assertIsNone(host.error)
 def test_native_arm64_query_abi_fpu_and_lifetime(self):
  out=ROOT/'build/fixtures/phase35/contracts';out.mkdir(parents=True,exist_ok=True);conf=out/'caps.h';conf.write_text('\n'.join(c_config(True))+'\n');rows=[];start=time.monotonic()
  for target in(('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in('O0','O2'):
    binary=out/(target+'-'+opt);cmd=[cc,*flags,'-'+opt,'-DSH2_D3D9_QUERIES','-DTEST_QUERY','-std=c11','-pthread','-fno-strict-aliasing','-include',str(conf),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/d3d9_device_probe.c'),*ld,'-o',str(binary)]
    p=subprocess.run(cmd,capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr);p=subprocess.run([*runner,str(binary)],capture_output=True,text=True,timeout=15);self.assertEqual(p.returncode,0,p.stderr);rows.append(dict(target=target,opt=opt,unit_stub=True))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=rows),indent=2)+'\n')
