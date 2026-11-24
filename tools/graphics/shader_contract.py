"""Authored SM2 GL/Windows numeric comparison on the existing SDL GL owner.

No original game draw, renderer capability claim, Present or physical evidence.
"""
import ctypes as C,json,struct,time,os,re
from pathlib import Path
from tools.graphics.d3d9_shader import ShaderError
ROOT=Path(__file__).resolve().parents[2]
CONSTANTS=[.125,.25,.5,1, .5,.25,.75,1, 1.4,.1,.2,.3, 2,.125,0,1, 300,0,0,0]+[0.]*12+[1.,0,0,0,0,1.,0,0,0,0,1.,0,0,0,0,1.]
def bytecode(words):return struct.pack('<%dI'%len(words),*(int(w,16)for w in words))
def compare(out=None,negative_exp=False,negative_kill_w=False,negative_loop_precision=False):
 from tools.graphics.window_host import library
 from tools.graphics.d3d9_host import DeviceContext
 start=time.monotonic();reference=json.loads((ROOT/'manifests/windows/sm2_windows_reference.json').read_text());rows=[]
 window=C.CDLL(str(library()));window.sh2_window_create.argtypes=[C.c_char_p,C.c_uint32,C.c_uint32];window.sh2_window_create.restype=C.c_uint32;window.sh2_window_destroy.argtypes=[C.c_uint32]
 identifier=window.sh2_window_create(b'Authored SM2 reference comparison; not game rendering',640,480)
 if not identifier:raise ShaderError('SDL window unavailable')
 context=None
 try:
  context=DeviceContext(identifier);c=context;b=c.shader_backend();c.fn('glClipControl',None,C.c_uint,C.c_uint)(0x8ca2,0x935f) # UPPER_LEFT/ZERO_TO_ONE; validated below against native pixels.
  def ubo(binding,data):
   obj=c.obj('Buffers');c.fn('glBindBuffer',None,C.c_uint,C.c_uint)(0x8a11,obj);raw=C.create_string_buffer(data);c.fn('glBufferData',None,C.c_uint,C.c_ssize_t,C.c_void_p,C.c_uint)(0x8a11,len(data),raw,0x88e8);c.fn('glBindBufferBase',None,C.c_uint,C.c_uint,C.c_uint)(0x8a11,binding,obj)
  # Candidate upstream subpixel bias: avoids exact GL edge ties.
  # Compared against native pixels here; broader coverage conformance remains open.
  ubo(1,struct.pack('<68f4i',(63/64)/2,-(63/64)/2,0,0,*([1.]*64),0,0,0,0));ubo(3,struct.pack('<fiii8f',0,8,0,0,*([0.]*8)))
  c.fn('glActiveTexture',None,C.c_uint)(0x84c0);target=c.obj('Textures');c.fn('glBindTexture',None,C.c_uint,C.c_uint)(0xde1,target);c.fn('glTexImage2D',None,C.c_uint,C.c_int,C.c_int,C.c_int,C.c_int,C.c_int,C.c_uint,C.c_uint,C.c_void_p)(0xde1,0,0x8058,2,2,0,0x1908,0x1401,None)
  rb=c.obj('Renderbuffers');c.fn('glBindRenderbuffer',None,C.c_uint,C.c_uint)(0x8d41,rb);c.fn('glRenderbufferStorage',None,C.c_uint,C.c_uint,C.c_int,C.c_int)(0x8d41,0x88f0,2,2)
  fb=c.obj('Framebuffers');c.fn('glBindFramebuffer',None,C.c_uint,C.c_uint)(0x8d40,fb);c.fn('glFramebufferTexture2D',None,C.c_uint,C.c_uint,C.c_uint,C.c_uint,C.c_int)(0x8d40,0x8ce0,0xde1,target,0);c.fn('glFramebufferRenderbuffer',None,C.c_uint,C.c_uint,C.c_uint,C.c_uint)(0x8d40,0x821a,0x8d41,rb)
  if c.fn('glCheckFramebufferStatus',C.c_uint,C.c_uint)(0x8d40)!=0x8cd5:raise ShaderError('numeric target incomplete')
  texture=c.obj('Textures');c.fn('glActiveTexture',None,C.c_uint)(0x84c0);c.fn('glBindTexture',None,C.c_uint,C.c_uint)(0xde1,texture)
  raw=C.create_string_buffer(bytes([255,0,0,255,0,255,0,255,0,0,255,255,255,255,255,255]));c.fn('glTexImage2D',None,C.c_uint,C.c_int,C.c_int,C.c_int,C.c_int,C.c_int,C.c_uint,C.c_uint,C.c_void_p)(0xde1,0,0x8058,2,2,0,0x1908,0x1401,raw)
  for pname,value in((0x2801,0x2600),(0x2800,0x2600),(0x2802,0x812f),(0x2803,0x812f)):c.fn('glTexParameteri',None,C.c_uint,C.c_uint,C.c_int)(0xde1,pname,value)
  vertices=[]
  for x,y,u,v in[(-1,1,0,0),(1,1,1,0),(1,-1,1,1),(-1,1,0,0),(1,-1,1,1),(-1,-1,0,1)]:vertices.extend([x,y,.5,1,u,v,0,1])
  vao=c.obj('VertexArrays');c.fn('glBindVertexArray',None,C.c_uint)(vao);vbo=c.obj('Buffers');c.fn('glBindBuffer',None,C.c_uint,C.c_uint)(0x8892,vbo);data=(C.c_float*len(vertices))(*vertices);c.fn('glBufferData',None,C.c_uint,C.c_ssize_t,C.c_void_p,C.c_uint)(0x8892,C.sizeof(data),data,0x88e4)
  for index in(0,1):c.fn('glEnableVertexAttribArray',None,C.c_uint)(index);c.fn('glVertexAttribPointer',None,C.c_uint,C.c_int,C.c_uint,C.c_ubyte,C.c_int,C.c_void_p)(index,4,0x1406,0,32,C.c_void_p(index*16))
  for flag in(0xb71,0xb90,0xbe2,0xb44,0xc11,0x8c89,0xbd0,0x809d,0x8db9):c.fn('glDisable',None,C.c_uint)(flag)
  c.fn('glViewport',None,C.c_int,C.c_int,C.c_int,C.c_int)(0,0,2,2)
  constants=struct.pack('<48f',*CONSTANTS)
  for case in reference['cases']:
   vertex=b.create(bytecode(case['vs']));pixel=b.create(bytecode(case['ps']))
   try:
    # Deliberate loss of the low integer bit models the precision risk; a float/int
    # roundtrip alone can be optimized away by the GL compiler.
    if negative_loop_precision and case['name']=='loop_integer_precision':
     obj,t=b.stages[vertex];fault=t.source.replace(b'aL = vs_F.integers[0].y;',b'aL = (vs_F.integers[0].y & ~1);')
     if fault==t.source:raise ShaderError('Loop negative control did not change source')
     text=(C.c_char_p*1)(fault);c.fn('glShaderSource',None,C.c_uint,C.c_int,C.POINTER(C.c_char_p),C.c_void_p)(obj,1,text,None);c.fn('glCompileShader',None,C.c_uint)(obj)
    if (negative_exp and case['name']=='EXP_base_two')or(negative_kill_w and case['name']=='texkill_negative_w'):
     # Diagnostic negative control reproduces the upstream EXP bug in a disposable stage.
     obj,translation=b.stages[pixel]
     if negative_exp:fault=translation.source.replace(b'exp2(',b'exp(')
     else:
      fault,n=re.subn(rb'lessThan\(([^,]+), vec4\(0\.0\)\)',rb'lessThan((\1).xyz, vec3(0.0))',translation.source)
      if n!=1:raise ShaderError('TEXKILL negative control did not replace exactly one comparison')
     text=(C.c_char_p*1)(fault);c.fn('glShaderSource',None,C.c_uint,C.c_int,C.POINTER(C.c_char_p),C.c_void_p)(obj,1,text,None);c.fn('glCompileShader',None,C.c_uint)(obj)
    program=b.link(vertex,pixel)
    for stage in('vs','ps'):b.set_constants(stage,0,constants)
    for stage in('vs','ps'):
     b.set_flow_constants(stage,'int',0,struct.pack('<64I',*reference['api_int_words']))
     b.set_flow_constants(stage,'bool',0,struct.pack('<16I',*reference['api_bool_words']))
    if 'vs_int0'in case:b.set_flow_constants('vs','int',0,struct.pack('<4i',case['vs_int0'],0,0,0))
    if 'vs_int4'in case:b.set_flow_constants('vs','int',0,struct.pack('<4i',*case['vs_int4']))
    b.set_constants('vs',255,struct.pack('<4f',*reference['vs_last_float']))
    before_flow={s:(b.get_flow_constants(s,'int',0,16),b.get_flow_constants(s,'bool',0,16))for s in('vs','ps')}
    before={s:bytes(bank)for s,bank in b.constants.items()};b.bind_float4(vertex,pixel,2,2)
    if before_flow!={s:(b.get_flow_constants(s,'int',0,16),b.get_flow_constants(s,'bool',0,16))for s in('vs','ps')}:raise ShaderError('DEFI/DEFB changed API bank')
    if before!={s:bytes(bank)for s,bank in b.constants.items()}:raise ShaderError('DEF changed application constants')
    if case['name']=='depth_output':
     c.fn('glEnable',None,C.c_uint)(0xb71);c.fn('glDepthFunc',None,C.c_uint)(0x201);c.fn('glDepthMask',None,C.c_ubyte)(1)
    else:c.fn('glDisable',None,C.c_uint)(0xb71)
    c.fn('glUseProgram',None,C.c_uint)(program);c.fn('glClearColor',None,C.c_float,C.c_float,C.c_float,C.c_float)(0,0,0,0);c.fn('glClear',None,C.c_uint)(0x4000|0x100);c.fn('glDrawArrays',None,C.c_uint,C.c_int,C.c_int)(4,0,6);depth=None
    if 'followup_ps' in case:
     depth_values=(C.c_float*4)();c.fn('glReadPixels',None,C.c_int,C.c_int,C.c_int,C.c_int,C.c_uint,C.c_uint,C.c_void_p)(0,0,2,2,0x1902,0x1406,depth_values);depth=list(depth_values)
     follow=b.create(bytecode(case['followup_ps']))
     try:
      b.bind_float4(vertex,follow,2,2);c.fn('glDrawArrays',None,C.c_uint,C.c_int,C.c_int)(4,0,6)
     finally:b.release(follow)
    output=(C.c_ubyte*16)();c.fn('glReadPixels',None,C.c_int,C.c_int,C.c_int,C.c_int,C.c_uint,C.c_uint,C.c_void_p)(0,0,2,2,0x1908,0x1401,output);c.check()
    expected=[]
    for value in case['argb']:
     argb=int(value,16);expected.extend([argb>>16&255,argb>>8&255,argb&255,argb>>24])
    error=max(abs(a-e)for a,e in zip(output,expected));rows.append(dict(name=case['name'],passed=error<=reference['rgba8_tolerance'],max_channel_error=error,actual=list(output),windows_expected=expected,depth_after_first_draw=depth))
   finally:b.release(pixel);b.release(vertex)
  result=dict(scope='Authored desktop GL vs native Windows/x86 HAL pixels only; no original rendering.',passed=all(r['passed']for r in rows),negative_exp_control=negative_exp,negative_kill_w_control=negative_kill_w,negative_loop_precision_control=negative_loop_precision,cases=rows,seconds=time.monotonic()-start)
  if out:
   out=Path(out);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2)+'\n')
  return result
 finally:
  if context:context.close()
  window.sh2_window_destroy(identifier)
if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser();p.add_argument('--out',required=True);p.add_argument('--negative-exp',action='store_true');p.add_argument('--negative-kill-w',action='store_true');p.add_argument('--negative-loop-precision',action='store_true');a=p.parse_args();r=compare(a.out,a.negative_exp,a.negative_kill_w,a.negative_loop_precision);print(json.dumps(r,indent=2));raise SystemExit(0 if r['passed']else 1)
