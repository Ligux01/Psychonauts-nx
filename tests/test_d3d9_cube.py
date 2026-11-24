"""Reached cube contract, real host GL storage, COM ownership and negatives."""
import json,struct,subprocess,sys,unittest
from pathlib import Path
from tools.contracts.dinput_contract import Factory,KINDS
from tools.graphics.d3d9_cube import create,method,surface_method
ROOT=Path(__file__).resolve().parents[1]
class ReachedCube(unittest.TestCase):
 def test_windows_layout_and_real_six_face_gl_roundtrip(self):
  r=json.loads((ROOT/'manifests/windows/d3d9_cube_windows_reference.json').read_text())['capture']
  self.assertEqual((r['cube_create_hr'],r['cube_levels'],r['cube_pitch']),('00000000','00000001','00000400'))
  self.assertEqual(r['cube_bad_level_hr'],'8876086C');self.assertEqual(r['cube_bad_level_effect'],'A5A5A5A5')
  p=subprocess.run([sys.executable,str(ROOT/'tests/recomp/cube_resource_probe.py')],cwd=ROOT,capture_output=True,text=True,timeout=30);self.assertEqual(p.returncode,0,p.stdout+p.stderr);self.assertEqual(json.loads(p.stdout)['faces'],6)
 def test_com_lifetime_locked_faces_and_failure_effects(self):
  memory=bytearray(2*1024*1024);cursor=64;registry=Factory(64);events=[]
  def allocate(n):
   nonlocal cursor
   a=cursor;cursor+=(n+31)&~31
   if cursor>len(memory):raise ValueError('probe budget')
   return a
  def read(a,n):return bytes(memory[a:a+n])
  def write(a,b):memory[a:a+len(b)]=b
  def access(a,n,f):return 0<a<=len(memory)-n
  class Host:
   def request(self,*args):events.append(args);return 123 if args[0]==19 else 1
   def upload_cube(self,h,f,data):events.append(('upload',h,f,len(data)));return 1
  host=Host();device=registry.issue('IDirect3DDevice9',write,allocate);out=allocate(32)
  args=[device,256,1,0,22,1,out,0]
  self.assertEqual(create(registry,args,0xfd180064,read,write,access,allocate,host),0);obj=struct.unpack('<I',read(out,4))[0];self.assertEqual(registry.issued[device]['references'],2)
  self.assertEqual(method(registry,[obj,0,0,out+4],0xfd1b0048,read,write,access,host,allocate),0);surface=struct.unpack('<I',read(out+4,4))[0]
  self.assertEqual(registry.iunknown([obj],0xfd1b0004,read,write,access),3);self.assertEqual(registry.iunknown([obj],0xfd1b0008,read,write,access),2)
  self.assertEqual(method(registry,[obj,0,0,out+4],0xfd1b0048,read,write,access,host,allocate),0);self.assertEqual(struct.unpack('<I',read(out+4,4))[0],surface)
  desc=allocate(32);self.assertEqual(surface_method(registry,[surface,desc],0xfd1c0030,read,write,access),0);self.assertEqual(struct.unpack('<8I',read(desc,32)),(22,1,0,1,0,0,256,256))
  self.assertEqual(registry.iunknown([surface],0xfd1c0008,read,write,access),2);self.assertEqual(registry.iunknown([surface],0xfd1c0008,read,write,access),1);self.assertEqual(registry.issued[obj]['references'],1)
  with self.assertRaises(ValueError):surface_method(registry,[surface,desc],0xfd1c0030,read,write,access)
  lock=out+8;self.assertEqual(method(registry,[obj,0,0,lock,0,0],0xfd1b004c,read,write,access,host),0);self.assertEqual(struct.unpack('<I',read(lock,4))[0],1024)
  before=(bytes(memory),len(events))
  for bad in ([obj,0,0,lock,0,0],[obj,6,0,lock,0,0],[obj,1,1,lock,0,0]):
   with self.assertRaises(ValueError):method(registry,bad,0xfd1b004c,read,write,access,host)
   self.assertEqual((bytes(memory),len(events)),before)
  self.assertEqual(method(registry,[obj,0,0],0xfd1b0050,read,write,access,host),0)
  self.assertEqual(registry.iunknown([obj],0xfd1b0008,read,write,access),0);self.assertEqual(registry.issued[device]['references'],1)
  with self.assertRaises(ValueError):method(registry,[obj],0xfd1b0034,read,write,access,host)
  write(out,b'xxxx');self.assertEqual(create(registry,[device,0,1,0,22,1,out,0],0xfd180064,read,write,access,allocate,host),0x8876086c);self.assertEqual(read(out,4),bytes(4))

class WindowPacketWaiting(unittest.TestCase):
 def test_idle_wait_partial_packet_and_shutdown(self):
  import threading
  from tools.graphics.window_host import receive_packet
  class Connection:
   def __init__(self,items):self.items=iter(items)
   def recv(self,n):
    item=next(self.items)
    if isinstance(item,Exception):raise item
    return item
  stop=threading.Event();packet=bytes(256)
  self.assertEqual(receive_packet(Connection([TimeoutError(),packet]),stop),packet)
  with self.assertRaises(TimeoutError):receive_packet(Connection([b'x',TimeoutError()]),stop)
  self.assertEqual(receive_packet(Connection([b'']),stop),b'')
  stop.set();self.assertEqual(receive_packet(Connection([]),stop),b'')

class IssuedSlotBounds(unittest.TestCase):
 def test_unknown_slots_guard_before_guest_reads(self):
  registry=Factory(64)
  for kind in ('IDirect3DDevice9','IDirect3DTexture9','IDirect3DCubeTexture9','IDirect3DSurface9','IDirect3DVertexBuffer9'):
   def forbidden_read(*args):raise AssertionError('Read past issued vtable')
   for slot in (-1,KINDS[kind][1],16383):
    with self.assertRaises(ValueError):registry.validate(1,kind,slot,0,forbidden_read)
