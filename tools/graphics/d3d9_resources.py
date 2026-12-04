"""Thin owner-thread wrapper for the shared native resource core. No GL implementation."""
import ctypes as C,hashlib,json,shlex,subprocess,threading
from functools import lru_cache
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
GETPROC=C.CFUNCTYPE(C.c_void_p,C.c_void_p,C.c_char_p)
ISOWNER=C.CFUNCTYPE(C.c_int,C.c_void_p)
@lru_cache(maxsize=1)
def library():
 source=ROOT/'runtime/d3d9/d3d9_resources.c';flags=['-std=c11','-O2','-fPIC','-shared','-Wall','-Wextra','-Werror']
 deps=shlex.split(subprocess.check_output(['cc',*flags,'-M','-MT','resource',str(source)],text=True).replace('\\\n',' '))[1:]
 key=hashlib.sha256(b'psynx-native-resources-v1'+subprocess.check_output(['cc','--version'])+json.dumps(flags).encode()+b''.join(str(n).encode()+Path(n).read_bytes()for n in sorted(set(deps)))).hexdigest()
 out=ROOT/'build/cache/resource-cache';out.mkdir(parents=True,exist_ok=True);binary=out/(key+'.so');meta=out/(key+'.json')
 if not binary.exists():
  p=subprocess.run(['cc',*flags,str(source),'-o',str(binary)],capture_output=True,text=True);(out/(key+'.log')).write_text(p.stdout+p.stderr)
  if p.returncode:raise ValueError('Native resource build failed: '+str(out/(key+'.log')))
  meta.write_text(json.dumps(dict(binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),dependencies={n:hashlib.sha256(Path(n).read_bytes()).hexdigest()for n in sorted(set(deps))}),indent=2)+'\n')
 if not meta.exists()or hashlib.sha256(binary.read_bytes()).hexdigest()!=json.loads(meta.read_text())['binary_sha256']:raise ValueError('Native resource cache integrity mismatch')
 lib=C.CDLL(str(binary))
 for name,result,args in (
  ('psych_d9_resources_open',C.c_void_p,[GETPROC,ISOWNER,C.c_void_p]),
  ('psych_d9_resource_create',C.c_int,[C.c_void_p,C.c_uint32,C.c_uint32,C.c_uint32,C.POINTER(C.c_uint32)]),
  ('psych_d9_resource_upload',C.c_int,[C.c_void_p,C.c_uint32,C.c_void_p,C.c_size_t,C.c_int]),
  ('psych_d9_resource_upload_level',C.c_int,[C.c_void_p,C.c_uint32,C.c_uint32,C.c_void_p,C.c_size_t,C.c_int]),
  ('psych_d9_resource_upload_cube',C.c_int,[C.c_void_p,C.c_uint32,C.c_uint32,C.c_void_p,C.c_size_t,C.c_int]),
  ('psych_d9_resource_create_dynamic_buffer',C.c_int,[C.c_void_p,C.c_uint32,C.POINTER(C.c_uint32)]),
  ('psych_d9_resource_create_index_buffer',C.c_int,[C.c_void_p,C.c_uint32,C.POINTER(C.c_uint32)]),
  ('psych_d9_resource_create_managed_buffer',C.c_int,[C.c_void_p,C.c_uint32,C.POINTER(C.c_uint32)]),
  ('psych_d9_resource_create_managed_index_buffer',C.c_int,[C.c_void_p,C.c_uint32,C.POINTER(C.c_uint32)]),
  ('psych_d9_resource_create_buffer',C.c_int,[C.c_void_p,C.c_uint32,C.POINTER(C.c_uint32)]),
  ('psych_d9_resource_upload_buffer',C.c_int,[C.c_void_p,C.c_uint32,C.c_uint32,C.c_void_p,C.c_size_t,C.c_int]),
  ('psych_d9_resource_release',C.c_int,[C.c_void_p,C.c_uint32]),
  ('psych_d9_resources_close',C.c_int,[C.c_void_p]),
  ('psych_d9_resources_error',C.c_char_p,[C.c_void_p])):
  f=getattr(lib,name);f.restype=result;f.argtypes=args
 return lib
class ResourceBackend:
 def __init__(self,context):
  self.context=context;self.lib=library();self.handle=None
  self.resolver=GETPROC(lambda _,name:context.sdl.SDL_GL_GetProcAddress(name))
  self.owner=ISOWNER(lambda _:int(not context.closed and threading.get_native_id()==context.owner))
  self.handle=self.lib.psych_d9_resources_open(self.resolver,self.owner,None)
  if not self.handle:raise ValueError('Native resource resolver/owner initialization failed')
 def check(self,result):
  if result:raise ValueError(self.lib.psych_d9_resources_error(self.handle).decode())
 def request(self,op,width,height=0):
  if not self.handle:raise ValueError('Closed native resource backend')
  if op==21:
   if height not in(0,1,2,3,4):raise ValueError('Unsupported buffer kind')
   handle=C.c_uint32();fn=self.lib.psych_d9_resource_create_managed_index_buffer if height==4 else self.lib.psych_d9_resource_create_managed_buffer if height==3 else self.lib.psych_d9_resource_create_dynamic_buffer if height==2 else self.lib.psych_d9_resource_create_index_buffer if height==1 else self.lib.psych_d9_resource_create_buffer;self.check(fn(self.handle,width,C.byref(handle)));return handle.value
  if op in (11,13,15,17,19,23,24,25,26,27,28,29):
   handle=C.c_uint32();self.check(self.lib.psych_d9_resource_create(self.handle,1 if op==11 else 2 if op==13 else 3 if op==15 else 4 if op==17 else 8 if op==23 else 9 if op==24 else 10 if op==25 else 11 if op==26 else 12 if op==27 else 13 if op==28 else 14 if op==29 else 5,width,height,C.byref(handle)));return handle.value
  if op==12:self.check(self.lib.psych_d9_resource_release(self.handle,width));return 1
  if op in (14,16):
   if not 0<=height<=(255 if op==14 else 0xffffffff):raise ValueError('Invalid managed upload value')
   value=C.c_ubyte(height)if op==14 else C.c_uint32(height);self.check(self.lib.psych_d9_resource_upload(self.handle,width,C.byref(value),C.sizeof(value),1));return 1
  raise ValueError('Unknown native resource operation')
 def upload(self,handle,level,data):
  if not self.handle or not isinstance(data,bytes)or not 0<len(data)<=1048576:raise ValueError('Invalid bounded resource upload')
  source=C.create_string_buffer(data,len(data));self.check(self.lib.psych_d9_resource_upload_level(self.handle,handle,level,source,len(data),1));return 1
 def upload_cube(self,handle,face,data):
  if not self.handle or not isinstance(data,bytes)or not 0<len(data)<=262144:raise ValueError('Invalid cube face upload')
  source=C.create_string_buffer(data,len(data));self.check(self.lib.psych_d9_resource_upload_cube(self.handle,handle,face,source,len(data),1));return 1
 def upload_buffer(self,handle,offset,data):
  if not self.handle or not isinstance(data,bytes)or not 0<len(data)<=393216:raise ValueError('Invalid buffer payload')
  source=C.create_string_buffer(data,len(data));self.check(self.lib.psych_d9_resource_upload_buffer(self.handle,handle,offset,source,len(data),1));return 1
 def close(self):
  if self.handle:
   result=self.lib.psych_d9_resources_close(self.handle)
   if result!=2:self.handle=None
   if result:raise ValueError('Native resource teardown failed')
