"""Bounded SM2 subset and existing owner-thread GL integration; caps remain guarded.

Shader objects here are host-only resources. Guest shader methods remain unsupported
until the minimum capability contract is established. No guest pointers enter GL.
"""
import ctypes as C
from dataclasses import dataclass
from functools import lru_cache
import hashlib,json,re,shlex,struct,subprocess,threading
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
class ShaderError(ValueError):pass
class _Info(C.Structure):
    _fields_=[('pixel',C.c_uint32),('constants',C.c_uint32),('relative',C.c_uint32),('samplers',C.c_uint32),('defs',C.c_float*1024),('defined',C.c_uint32*256),('idefs',C.c_int32*64),('idefined',C.c_uint32*16),('bdefs',C.c_uint32*16),('bdefined',C.c_uint32*16),('loop_int_mask',C.c_uint32),('loop_register_mask',C.c_uint32)]
@lru_cache(maxsize=1)
def frontend():
    src=ROOT/'tools/graphics/shaders';sources=[src/'frontend.cpp',src/'vendor/d3d9_shader.cpp',src/'vendor/d3d9_shadergen.cpp']
    flags=['-std=c++17','-O2','-fPIC','-shared','-fno-fast-math','-ffp-contract=off']
    deps=set()
    for source in sources:
        raw=subprocess.check_output(['g++',*flags,'-M','-MT','shader',str(source)],text=True)
        deps.update(Path(n)for n in shlex.split(raw.replace('\\\n',' '))[1:])
    fingerprint=hashlib.sha256(b'psynx-sm2-cache-v2'+subprocess.check_output(['g++','--version'])+json.dumps(flags).encode()+b''.join(str(p).encode()+p.read_bytes()for p in sorted(deps))).hexdigest()
    out=ROOT/'build/cache/shader-cache';out.mkdir(parents=True,exist_ok=True);lib=out/(fingerprint+'.so')
    if not lib.exists():
        result=subprocess.run(['g++',*flags,*map(str,sources),'-o',str(lib)],capture_output=True,text=True)
        (out/(fingerprint+'.log')).write_text(result.stdout+result.stderr)
        if result.returncode:raise ShaderError('Frontend build failed: '+str(out/(fingerprint+'.log')))
        (out/(fingerprint+'.json')).write_text(json.dumps(dict(binary_sha256=hashlib.sha256(lib.read_bytes()).hexdigest(),flags=flags,dependency_sha256={str(p):hashlib.sha256(p.read_bytes()).hexdigest()for p in sorted(deps)}),indent=2)+'\n')
    meta=out/(fingerprint+'.json')
    if not meta.is_file()or hashlib.sha256(lib.read_bytes()).hexdigest()!=json.loads(meta.read_text())['binary_sha256']:raise ShaderError('Frontend cache integrity mismatch')
    dll=C.CDLL(str(lib));fn=dll.psynx_shader_translate_v2
    fn.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.POINTER(_Info),C.c_size_t,C.c_void_p,C.c_size_t];fn.restype=C.c_int
    return dll
@dataclass(frozen=True)
class Translation:
    pixel:bool
    source:bytes
    constants:int
    relative:bool
    samplers:int
    overrides:tuple
    bytecode_sha256:str
    int_overrides:tuple
    bool_overrides:tuple
    loop_int_mask:int
    loop_register_mask:int

def translate(bytecode):
    if not isinstance(bytecode,bytes)or len(bytecode)>65536:raise ShaderError('bounded immutable bytecode required')
    info=_Info();out=C.create_string_buffer(1024*1024);why=C.create_string_buffer(1024)
    if not frontend().psynx_shader_translate_v2(bytecode,len(bytecode),out,len(out),C.byref(info),C.sizeof(info),why,len(why)):raise ShaderError(why.value.decode(errors='replace'))
    text=out.value.decode().replace('#version 450','#version 430 core')
    text=re.sub(r'\bset\s*=\s*0\s*,\s*','',text)
    def sampler_binding(match):
        binding,kind,index=match.groups();index=int(index)
        if int(binding)!=4+index:raise ShaderError('Sampler layout drift')
        return 'layout(binding = '+str(index)+') uniform '+kind+' tx'+str(index)
    # OpenGL UBO bindings and texture units have separate namespaces. Do not
    # waste four fragment texture units on Vulkan's descriptor numbering.
    text=re.sub(r'layout\(binding\s*=\s*(\d+)\) uniform (sampler\w+) tx(\d+)',sampler_binding,text)
    prefix='ps'if info.pixel else'vs'
    for name in('c','P','F'):text=re.sub(r'\b'+name+r'\b',prefix+'_'+name,text)
    overrides=tuple((i,struct.pack('<4f',*info.defs[i*4:i*4+4]))for i in range(256)if info.defined[i])
    integers=tuple((i,struct.pack('<4i',*info.idefs[i*4:i*4+4]))for i in range(16)if info.idefined[i])
    booleans=tuple((i,struct.pack('<I',info.bdefs[i]))for i in range(16)if info.bdefined[i])
    return Translation(bool(info.pixel),text.encode(),info.constants,bool(info.relative),info.samplers,overrides,hashlib.sha256(bytecode).hexdigest(),integers,booleans,info.loop_int_mask,info.loop_register_mask)

class ShaderBackend:
    """Real GL stages/programs on DeviceContext; no draw entry point or cap claim."""
    def __init__(self,context):
        self.context=context;self.stages={};self.programs={};self.next_id=1;self.closed=False
        self.constants={'vs':bytearray(256*16),'ps':bytearray(32*16)};self.buffers={}
        self.integers={s:bytearray(256)for s in('vs','ps')};self.booleans={s:bytearray(64)for s in('vs','ps')}
    def _check(self):
        c=self.context
        if self.closed or c.closed or threading.get_native_id()!=c.owner:raise ShaderError('shader owner/lifetime mismatch')
    def _log(self,obj,program=False):
        out=C.create_string_buffer(4096);self.context.fn('glGetProgramInfoLog'if program else'glGetShaderInfoLog',None,C.c_uint,C.c_int,C.c_void_p,C.c_void_p)(obj,len(out),None,out)
        return out.value.decode(errors='replace')
    def create(self,bytecode):
        with self.context.lock:
            self._check()
            if len(self.stages)>=getattr(self,'stage_limit',128):raise ShaderError('shader resource budget')
            translation=translate(bytecode) # Validate/translate before any GL allocation.
            c=self.context;s=c.fn('glCreateShader',C.c_uint,C.c_uint)(0x8b30 if translation.pixel else 0x8b31)
            try:
                if not s:raise ShaderError('GL shader allocation failed')
                strings=(C.c_char_p*1)(translation.source)
                c.fn('glShaderSource',None,C.c_uint,C.c_int,C.POINTER(C.c_char_p),C.c_void_p)(s,1,strings,None);c.fn('glCompileShader',None,C.c_uint)(s)
                ok=C.c_int();c.fn('glGetShaderiv',None,C.c_uint,C.c_uint,C.POINTER(C.c_int))(s,0x8b81,C.byref(ok));c.check()
                if not ok.value:raise ShaderError('GL shader compile: '+self._log(s))
                handle=self.next_id;self.next_id+=1;self.stages[handle]=(s,translation);return handle
            except BaseException:
                if s:c.fn('glDeleteShader',None,C.c_uint)(s)
                raise
    def release(self,handle):
        with self.context.lock:
            self._check()
            if handle not in self.stages:raise ShaderError('Unknown or stale shader handle')
            stage,_=self.stages.pop(handle);c=self.context
            c.fn('glDeleteShader',None,C.c_uint)(stage);c.check();return 1
    def link(self,vertex,pixel):
        with self.context.lock:
            self._check()
            if vertex not in self.stages or pixel not in self.stages:raise ShaderError('unknown/stale shader')
            vs,vt=self.stages[vertex];ps,pt=self.stages[pixel]
            if vt.pixel or not pt.pixel:raise ShaderError('shader stage mismatch')
            pair=(vertex,pixel)
            if pair in self.programs:return self.programs[pair]
            if len(self.programs)>=128:raise ShaderError('program resource budget')
            c=self.context;p=c.fn('glCreateProgram',C.c_uint)()
            try:
                if not p:raise ShaderError('GL program allocation failed')
                for s in(vs,ps):c.fn('glAttachShader',None,C.c_uint,C.c_uint)(p,s)
                c.fn('glLinkProgram',None,C.c_uint)(p);ok=C.c_int();c.fn('glGetProgramiv',None,C.c_uint,C.c_uint,C.POINTER(C.c_int))(p,0x8b82,C.byref(ok));c.check()
                if not ok.value:raise ShaderError('GL program link: '+self._log(p,True))
                self.programs[pair]=p;return p
            except BaseException:
                if p:c.fn('glDeleteProgram',None,C.c_uint)(p)
                raise
    def set_constants(self,stage,start,data):
        with self.context.lock:
            self._check()
            if stage not in self.constants or not isinstance(start,int)or start<0 or not isinstance(data,bytes)or len(data)%16 or start*16+len(data)>len(self.constants.get(stage,b'')):raise ShaderError('constant bank bounds')
            self.constants[stage][start*16:start*16+len(data)]=data
    def set_flow_constants(self,stage,kind,start,data):
        with self.context.lock:
            self._check()
            bank=self.integers if kind=='int'else self.booleans if kind=='bool'else {}
            stride=16 if kind=='int'else 4
            if stage not in bank or not isinstance(start,int)or start<0 or not isinstance(data,bytes)or len(data)%stride or start*stride+len(data)>len(bank.get(stage,b'')):raise ShaderError('integer/bool bank bounds')
            bank[stage][start*stride:start*stride+len(data)]=data
    def get_flow_constants(self,stage,kind,start,count):
        with self.context.lock:
            self._check()
            bank=self.integers if kind=='int'else self.booleans if kind=='bool'else {}
            stride=16 if kind=='int'else 4
            if stage not in bank or not isinstance(start,int)or not isinstance(count,int)or start<0 or count<0 or start+count>16:raise ShaderError('integer/bool bank bounds')
            return bytes(bank[stage][start*stride:(start+count)*stride])
    def effective_flow(self,handle):
        self._check()
        if handle not in self.stages:raise ShaderError('unknown/stale shader')
        t=self.stages[handle][1];stage='ps'if t.pixel else'vs';integers=bytearray(self.integers[stage]);booleans=bytearray(self.booleans[stage])
        for i,value in t.int_overrides:integers[i*16:i*16+16]=value
        for i,value in t.bool_overrides:booleans[i*4:i*4+4]=value
        for i in range(16):
            if t.loop_int_mask>>i&1 and not 0<=struct.unpack_from('<i',integers,i*16)[0]<=255:raise ShaderError('LOOP/REP API count outside admitted 0..255')
        for i in range(16):
            if t.loop_register_mask>>i&1:
                count,start,step,_=struct.unpack_from('<4i',integers,i*16)
                if not -0x80000000<=start+count*step<=0x7fffffff:raise ShaderError('LOOP API register overflow')
        return bytes(integers+booleans)
    def effective_constants(self,handle):
        self._check()
        if handle not in self.stages:raise ShaderError('unknown/stale shader')
        t=self.stages[handle][1];bank=bytearray(self.constants['ps'if t.pixel else'vs'])
        for i,value in t.overrides:bank[i*16:i*16+16]=value
        return bytes(bank)
    def upload_constants(self,vertex,pixel):
        with self.context.lock:
            self._check()
            if vertex not in self.stages or pixel not in self.stages or self.stages[vertex][1].pixel or not self.stages[pixel][1].pixel:raise ShaderError('invalid constant stage pair')
            # Preflight both banks before changing GL bindings.
            banks=[self.effective_constants(h)for h in(vertex,pixel)]+[self.effective_flow(h)for h in(vertex,pixel)]
            c=self.context;old=C.c_int();c.fn('glGetIntegerv',None,C.c_uint,C.POINTER(C.c_int))(0x8a28,C.byref(old))
            try:
                for binding,data in zip((0,2,4,5),banks):
                    if binding not in self.buffers:
                        b=C.c_uint();c.fn('glGenBuffers',None,C.c_int,C.POINTER(C.c_uint))(1,C.byref(b))
                        if not b.value:raise ShaderError('constant UBO allocation failed')
                        self.buffers[binding]=b.value
                    c.fn('glBindBuffer',None,C.c_uint,C.c_uint)(0x8a11,self.buffers[binding]);raw=C.create_string_buffer(data)
                    c.fn('glBufferData',None,C.c_uint,C.c_ssize_t,C.c_void_p,C.c_uint)(0x8a11,len(data),raw,0x88e8)
                    c.fn('glBindBufferBase',None,C.c_uint,C.c_uint,C.c_uint)(0x8a11,binding,self.buffers[binding])
                c.check()
            finally:c.fn('glBindBuffer',None,C.c_uint,C.c_uint)(0x8a11,old.value)
    def bind_float4(self,vertex,pixel,width,height):
        """Narrow float4 declaration path. State/draw admission remains outside this API.

        Uses the reference-tested subpixel bias, disabled fog/alpha test and unit
        attribute scaling. Broader raster coverage and integer declarations guard.
        """
        with self.context.lock:
            self._check()
            if not isinstance(width,int)or not isinstance(height,int)or not 0<width<=16384 or not 0<height<=16384:raise ShaderError('viewport bounds')
            self.effective_flow(vertex);self.effective_flow(pixel) # Counter bounds before any GL mutation.
            program=self.link(vertex,pixel);self.upload_constants(vertex,pixel);c=self.context
            blocks={1:struct.pack('<68f4i',(63/64)/width,-(63/64)/height,0,0,*([1.]*64),0,0,0,0),3:struct.pack('<fiii8f',0,8,0,0,*([0.]*8))}
            old=C.c_int();c.fn('glGetIntegerv',None,C.c_uint,C.POINTER(C.c_int))(0x8a28,C.byref(old))
            try:
                for binding,data in blocks.items():
                    if binding not in self.buffers:
                        obj=C.c_uint();c.fn('glGenBuffers',None,C.c_int,C.POINTER(C.c_uint))(1,C.byref(obj))
                        if not obj.value:raise ShaderError('parameter UBO allocation failed')
                        self.buffers[binding]=obj.value
                    c.fn('glBindBuffer',None,C.c_uint,C.c_uint)(0x8a11,self.buffers[binding]);raw=C.create_string_buffer(data)
                    c.fn('glBufferData',None,C.c_uint,C.c_ssize_t,C.c_void_p,C.c_uint)(0x8a11,len(data),raw,0x88e8)
                    c.fn('glBindBufferBase',None,C.c_uint,C.c_uint,C.c_uint)(0x8a11,binding,self.buffers[binding])
                c.fn('glClipControl',None,C.c_uint,C.c_uint)(0x8ca2,0x935f)
                c.fn('glUseProgram',None,C.c_uint)(program);c.check()
                return program
            finally:c.fn('glBindBuffer',None,C.c_uint,C.c_uint)(0x8a11,old.value)
    def release(self,handle):
        with self.context.lock:
            self._check()
            if handle not in self.stages:raise ShaderError('unknown/stale shader')
            c=self.context
            for pair in list(self.programs):
                if handle in pair:
                    program=self.programs.pop(pair);current=C.c_int();c.fn('glGetIntegerv',None,C.c_uint,C.POINTER(C.c_int))(0x8b8d,C.byref(current))
                    if current.value==program:c.fn('glUseProgram',None,C.c_uint)(0)
                    c.fn('glDeleteProgram',None,C.c_uint)(program)
            s,_=self.stages.pop(handle);c.fn('glDeleteShader',None,C.c_uint)(s);c.check()
    def close(self):
        with self.context.lock:
            if self.closed:return
            self._check()
            for handle in list(self.stages):self.release(handle)
            for obj in self.buffers.values():
                b=C.c_uint(obj);self.context.fn('glDeleteBuffers',None,C.c_int,C.POINTER(C.c_uint))(1,C.byref(b))
            self.buffers.clear();self.closed=True
