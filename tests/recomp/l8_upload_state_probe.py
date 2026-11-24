"""Authored GL upload/readback under hostile pack/unpack state; no original draw."""
import ctypes as C,json
from tools.graphics.window_host import library
from tools.graphics.d3d9_host import DeviceContext
w=C.CDLL(str(library()));w.sh2_window_create.argtypes=[C.c_char_p,C.c_uint32,C.c_uint32];w.sh2_window_create.restype=C.c_uint32;w.sh2_window_destroy.argtypes=[C.c_uint32]
identifier=w.sh2_window_create(b'L8 pixel-transfer preservation probe',640,480);assert identifier
context=None
try:
 context=DeviceContext(identifier);texture=context.texture_request(13,1,1)
 for target in (0x88ec,0x88eb):
  buffer=context.obj('Buffers');context.fn('glBindBuffer',None,C.c_uint,C.c_uint)(target,buffer);context.fn('glBufferData',None,C.c_uint,C.c_ssize_t,C.c_void_p,C.c_uint)(target,128,None,0x88e4)
 for name,value in ((0xcf5,8),(0xcf2,7),(0xcf3,2),(0xcf4,3),(0xd05,8),(0xd02,9),(0xd03,4),(0xd04,5)):
  context.fn('glPixelStorei',None,C.c_uint,C.c_int)(name,value)
 def state():
  out={}
  for name in (0x8069,0x88ef,0x88ed,0xcf5,0xcf2,0xcf3,0xcf4,0xd05,0xd02,0xd03,0xd04):
   value=C.c_int();context.fn('glGetIntegerv',None,C.c_uint,C.POINTER(C.c_int))(name,C.byref(value));out[name]=value.value
  context.check();return out
 before=state()
 for value in (0,0x37,127,255):
  assert context.texture_request(14,texture,value)==1
  assert state()==before,'GL pixel-transfer/binding state changed'
 context.texture_request(12,texture)
 try:context.texture_request(14,texture,37)
 except ValueError:pass
 else:raise AssertionError('Stale host texture accepted')
 assert state()==before
 print(json.dumps(dict(passed=True,values=[0,55,127,255],state_preserved=True)))
finally:
 if context:context.close()
 assert w.sh2_window_destroy(identifier)
