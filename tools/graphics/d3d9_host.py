"""Owned desktop GL context/attachments, using the existing isolated SDL owner.

No guest addresses, renderer, draws or presentation protocol are exposed here.
"""
import ctypes as C,threading,json,hashlib,subprocess,shlex
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
def ffp_source():
 p=ROOT/'build/fixtures/phase34/ffp';p.mkdir(parents=True,exist_ok=True)
 ref=ROOT/'references/sh2-nx';files=[ref/'src/d3d8'/n for n in('d3d8_shader.c','d3d8.h','gl.h')]+[ref/'src/runtime/rt.h',ref/'third_party/xboxrecomp/templates/runtime/recomp_types.h']
 emit='#include "'+str(files[0])+'"\nint main(void){Key k={0};k.normal=1;k.lighting=1;k.light[0]=3;Str b={0};ffp_vs(&b,&k);puts(b.s);free(b.s);return 0;}\n'
 source=p/(hashlib.sha256(emit.encode()).hexdigest()+'.c')
 if not source.exists():source.write_text(emit)
 flags=['-O2','-ffunction-sections','-fdata-sections','-Wl,--gc-sections','-I',str(ref/'third_party/xboxrecomp/templates/runtime'),*subprocess.check_output(['sdl2-config','--cflags'],text=True).split()]
 deps=shlex.split(subprocess.check_output(['cc',*flags,'-M',str(source)],text=True).replace('\\\n',' '))[1:]
 version=subprocess.check_output(['cc','--version'])
 key=hashlib.sha256(b'ffp-proof-verified-v2'+version+json.dumps(flags).encode()+b''.join(str(n).encode()+Path(n).read_bytes()for n in deps)).hexdigest();out=p/(key+'.glsl')
 if not out.exists():
  binary=p/key;cmd=['cc',*flags,str(source),'-o',str(binary)]
  c=subprocess.run(cmd,capture_output=True,text=True);(p/(key+'.log')).write_text(c.stdout+c.stderr)
  if c.returncode:raise RuntimeError('SH2 FFP emission failed')
  out.write_bytes(subprocess.check_output([str(binary)]));out.with_suffix('.json').write_text(json.dumps(dict(sha256=hashlib.sha256(out.read_bytes()).hexdigest(),command=cmd,dependency_files=deps),indent=2)+'\n')
 if hashlib.sha256(out.read_bytes()).hexdigest()!=json.loads(out.with_suffix('.json').read_text())['sha256']:raise ValueError('SH2 FFP proof cache corrupted')
 return '#version 430 core\n'+out.read_text()+'''\nout vec4 proof;out vec4 color_proof;
void main(){vec4 p,d,s,t0,t1,t2,t3,t4,t5,t6,t7;float fog,pts;
vs_main(p,d,s,t0,t1,t2,t3,t4,t5,t6,t7,fog,pts);proof=p;color_proof=d;gl_Position=p;}
'''
class DeviceContext:
 def __init__(self,identifier):
  self.owner=threading.get_native_id();self.lock=threading.RLock();self.context=None;self.objects=[];self.queries=set();self.events=[];self.closed=False
  self.sdl=C.CDLL('libSDL2-2.0.so.0');s=self.sdl
  for name,restype,args in(('SDL_GetWindowFromID',C.c_void_p,[C.c_uint32]),('SDL_GL_CreateContext',C.c_void_p,[C.c_void_p]),('SDL_GL_DeleteContext',None,[C.c_void_p]),('SDL_GL_MakeCurrent',C.c_int,[C.c_void_p,C.c_void_p]),('SDL_GL_GetProcAddress',C.c_void_p,[C.c_char_p])):
   f=getattr(s,name);f.restype=restype;f.argtypes=args
  self.window=s.SDL_GetWindowFromID(identifier)
  if not self.window:raise ValueError('GL owner has no live SDL window')
  try:
   for major,minor in((4,6),(4,5),(4,3)):
    s.SDL_GL_SetAttribute(17,major);s.SDL_GL_SetAttribute(18,minor);s.SDL_GL_SetAttribute(21,1)
    self.context=s.SDL_GL_CreateContext(self.window)
    if self.context:break
   if not self.context:raise ValueError('SH2 GL4.3+ core context unavailable')
   s.SDL_GL_SetSwapInterval(1);self.events.append('context_created')
   self.allocate_targets();self.verify_ffp();self.check()
  except BaseException:self.close();raise
 def fn(self,name,result,*args):
  if threading.get_native_id()!=self.owner:raise ValueError('GL owner thread mismatch')
  a=self.sdl.SDL_GL_GetProcAddress(name.encode())
  if not a:raise ValueError('Missing SH2 GL entry '+name)
  return C.CFUNCTYPE(result,*args)(a)
 def check(self):
  e=self.fn('glGetError',C.c_uint)()
  if e:raise ValueError('GL error '+hex(e))
 def obj(self,kind):
  a=C.c_uint();self.fn('glGen'+kind,None,C.c_int,C.POINTER(C.c_uint))(1,C.byref(a));self.objects.append((kind,a));return a.value
 def allocate_targets(self):
  tex=self.obj('Textures');self.fn('glBindTexture',None,C.c_uint,C.c_uint)(0xde1,tex)
  self.fn('glTexImage2D',None,C.c_uint,C.c_int,C.c_int,C.c_int,C.c_int,C.c_int,C.c_uint,C.c_uint,C.c_void_p)(0xde1,0,0x8058,640,480,0,0x80e1,0x1401,None)
  rb=self.obj('Renderbuffers');self.fn('glBindRenderbuffer',None,C.c_uint,C.c_uint)(0x8d41,rb);self.fn('glRenderbufferStorage',None,C.c_uint,C.c_uint,C.c_int,C.c_int)(0x8d41,0x88f0,640,480)
  fb=self.obj('Framebuffers');self.fn('glBindFramebuffer',None,C.c_uint,C.c_uint)(0x8d40,fb)
  self.fn('glFramebufferTexture2D',None,C.c_uint,C.c_uint,C.c_uint,C.c_uint,C.c_int)(0x8d40,0x8ce0,0xde1,tex,0)
  self.fn('glFramebufferRenderbuffer',None,C.c_uint,C.c_uint,C.c_uint,C.c_uint)(0x8d40,0x821a,0x8d41,rb)
  status=self.fn('glCheckFramebufferStatus',C.c_uint,C.c_uint)(0x8d40)
  if status!=0x8cd5:raise ValueError('Incomplete RGBA8/D24S8 FBO '+hex(status))
  self.events.append('640x480_RGBA8_D24S8_complete')
 def verify_ffp(self):
  # Execute the unmodified SH2 fixed-function vertex generator's output.
  src=ffp_source().encode();shader=self.fn('glCreateShader',C.c_uint,C.c_uint)(0x8b31);program=0
  try:
   strings=(C.c_char_p*1)(src);self.fn('glShaderSource',None,C.c_uint,C.c_int,C.POINTER(C.c_char_p),C.c_void_p)(shader,1,strings,None);self.fn('glCompileShader',None,C.c_uint)(shader);ok=C.c_int();self.fn('glGetShaderiv',None,C.c_uint,C.c_uint,C.POINTER(C.c_int))(shader,0x8b81,C.byref(ok))
   if not ok.value:raise ValueError('SH2 FFP vertex compile failed')
   program=self.fn('glCreateProgram',C.c_uint)();self.fn('glAttachShader',None,C.c_uint,C.c_uint)(program,shader)
   vary=(C.c_char_p*2)(b'proof',b'color_proof');self.fn('glTransformFeedbackVaryings',None,C.c_uint,C.c_int,C.POINTER(C.c_char_p),C.c_uint)(program,2,vary,0x8c8c);self.fn('glLinkProgram',None,C.c_uint)(program);self.fn('glGetProgramiv',None,C.c_uint,C.c_uint,C.POINTER(C.c_int))(program,0x8b82,C.byref(ok))
   if not ok.value:raise ValueError('SH2 FFP link failed')
   self.fn('glUseProgram',None,C.c_uint)(program);loc=self.fn('glGetUniformLocation',C.c_int,C.c_uint,C.c_char_p)(program,b'uWVP');matrix=(C.c_float*16)(2,0,0,0,0,3,0,0,0,0,4,0,0,0,0,1);self.fn('glUniformMatrix4fv',None,C.c_int,C.c_int,C.c_ubyte,C.POINTER(C.c_float))(loc,1,0,matrix)
   normal=self.fn('glGetUniformLocation',C.c_int,C.c_uint,C.c_char_p)(program,b'uNormalM');m3=(C.c_float*9)(1,0,0,0,1,0,0,0,1);self.fn('glUniformMatrix3fv',None,C.c_int,C.c_int,C.c_ubyte,C.POINTER(C.c_float))(normal,1,0,m3)
   for name,value in((b'uMat[0]',(1,1,1,1)),(b'uLtDir[0]',(0,0,-1,0)),(b'uLtDiffuse[0]',(.5,.25,.75,1))):
    location=self.fn('glGetUniformLocation',C.c_int,C.c_uint,C.c_char_p)(program,name);self.fn('glUniform4f',None,C.c_int,C.c_float,C.c_float,C.c_float,C.c_float)(location,*value)
   self.fn('glVertexAttrib3f',None,C.c_uint,C.c_float,C.c_float,C.c_float)(3,0,0,1)
   vao=self.obj('VertexArrays');self.fn('glBindVertexArray',None,C.c_uint)(vao);self.fn('glVertexAttrib4f',None,C.c_uint,C.c_float,C.c_float,C.c_float,C.c_float)(0,2,3,4,1)
   buf=self.obj('Buffers');self.fn('glBindBuffer',None,C.c_uint,C.c_uint)(0x8c8e,buf);self.fn('glBufferData',None,C.c_uint,C.c_ssize_t,C.c_void_p,C.c_uint)(0x8c8e,32,None,0x88e5);self.fn('glBindBufferBase',None,C.c_uint,C.c_uint,C.c_uint)(0x8c8e,0,buf)
   self.fn('glEnable',None,C.c_uint)(0x8c89);self.fn('glBeginTransformFeedback',None,C.c_uint)(0);self.fn('glDrawArrays',None,C.c_uint,C.c_int,C.c_int)(0,0,1);self.fn('glEndTransformFeedback',None)();self.fn('glDisable',None,C.c_uint)(0x8c89)
   values=(C.c_float*8)();self.fn('glGetBufferSubData',None,C.c_uint,C.c_ssize_t,C.c_ssize_t,C.c_void_p)(0x8c8e,0,32,values)
   if list(values)!=[4.,9.,16.,1.,.5,.25,.75,1.]:raise ValueError('SH2 FFP transform mismatch '+str(list(values)))
   self.events.extend(('SH2_FFP_transform_verified','SH2_FFP_directional_lighting_verified'));self.check()
  finally:
   self.fn('glUseProgram',None,C.c_uint)(0)
   if program:self.fn('glDeleteProgram',None,C.c_uint)(program)
   self.fn('glDeleteShader',None,C.c_uint)(shader)
 def query_request(self,op,handle=0):
  with self.lock:
   if self.closed or threading.get_native_id()!=self.owner:raise ValueError('Query owner/lifetime mismatch')
   if op in(8,10):
    bits=C.c_int();self.fn('glGetQueryiv',None,C.c_uint,C.c_uint,C.POINTER(C.c_int))(0x8914,0x8864,C.byref(bits));self.check()
    if op==10:return 2 if bits.value>0 else 1
    if not bits.value:raise ValueError('GL occlusion counter unavailable')
    obj=C.c_uint();self.fn('glGenQueries',None,C.c_int,C.POINTER(C.c_uint))(1,C.byref(obj));self.check()
    if not obj.value:raise ValueError('GL query allocation failed')
    self.queries.add(obj.value);return obj.value
   if op==9 and handle in self.queries:
    obj=C.c_uint(handle);self.fn('glDeleteQueries',None,C.c_int,C.POINTER(C.c_uint))(1,C.byref(obj));self.check();self.queries.remove(handle);return 1
   raise ValueError('Unknown or stale GL query')
 def texture_request(self,op,width=0,height=0):
  with self.lock:
   if self.closed or threading.get_native_id()!=self.owner:raise ValueError('Texture owner/lifetime mismatch')
   if not hasattr(self,'_resources'):
    from tools.graphics.d3d9_resources import ResourceBackend
    self._resources=ResourceBackend(self)
   result=self._resources.request(op,width,height)
   if op==11:self.events.extend(['texture_640x480_RGBA8_level0_FBO_complete','texture_bindings_restored'])
   if op==13:self.events.extend(['texture_1x1_R8_L8_swizzle_RGB_R_alpha_one','texture_bindings_restored'])
   if op==14:self.events.append('managed_L8_byte_uploaded_and_readback_verified')
   if op==15:self.events.extend(['texture_1x1_RGBA8_managed','texture_bindings_restored'])
   if op==16:self.events.append('managed_ARGB_uploaded_and_readback_verified')
   if op in(27,28,29):self.events.extend(['cube_%d_%s_managed'%(width,{27:'DXT1',28:'DXT3',29:'DXT5'}[op]),'texture_bindings_restored'])
   if op in(23,24,25,26):self.events.extend(['texture_%dx%d_%s_managed_levels_%d'%(width,height&65535,{23:'DXT1',24:'DXT5',25:'ARGB',26:'DXT3'}[op],height>>16),'texture_bindings_restored'])
   if op==17:self.events.extend(['texture_%dx%d_L8_full_mip_chain'%(width,height),'texture_bindings_restored'])
   return result
 def texture_upload(self,handle,level,data):
  with self.lock:
   if self.closed or threading.get_native_id()!=self.owner or not hasattr(self,'_resources'):raise ValueError('Resource upload owner/lifetime mismatch')
   result=self._resources.upload(handle,level,data);self.events.append('managed_mip_uploaded_and_readback_verified');return result
 def cube_upload(self,handle,face,data):
  with self.lock:
   if self.closed or threading.get_native_id()!=self.owner or not hasattr(self,'_resources'):raise ValueError('Cube upload owner/lifetime mismatch')
   return self._resources.upload_cube(handle,face,data)
 def buffer_upload(self,handle,offset,data):
  with self.lock:
   if self.closed or threading.get_native_id()!=self.owner or not hasattr(self,'_resources'):raise ValueError('Buffer upload owner/lifetime mismatch')
   return self._resources.upload_buffer(handle,offset,data)
 def shader_backend(self):
  with self.lock:
   if self.closed or threading.get_native_id()!=self.owner:raise ValueError('Shader owner/lifetime mismatch')
   if not hasattr(self,'_shaders'):
    from tools.graphics.d3d9_shader import ShaderBackend
    self._shaders=ShaderBackend(self)
   return self._shaders
 def close(self):
  with self.lock:
   if self.closed:return
   if threading.get_native_id()!=self.owner:raise ValueError('GL teardown owner mismatch')
   if self.context:
    if hasattr(self,'_shaders'):self._shaders.close()
    if hasattr(self,'_resources'):self._resources.close()
    for query in list(self.queries):self.query_request(9,query)
    for kind,obj in reversed(self.objects):self.fn('glDelete'+kind,None,C.c_int,C.POINTER(C.c_uint))(1,C.byref(obj))
    self.objects=[];self.events.append('GL_objects_deleted')
    if self.sdl.SDL_GL_MakeCurrent(self.window,None):raise ValueError('GL detach failed')
    self.sdl.SDL_GL_DeleteContext(self.context);self.context=None;self.events.append('context_deleted_before_window')
   self.closed=True
