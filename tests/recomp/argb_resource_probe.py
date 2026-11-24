"""Authored shared-native ARGB resource probe, no original frame."""
import ctypes as C,json,threading
from tools.graphics.window_host import library
from tools.graphics.d3d9_host import DeviceContext
w=C.CDLL(str(library()));w.sh2_window_create.argtypes=[C.c_char_p,C.c_uint32,C.c_uint32];w.sh2_window_create.restype=C.c_uint32;w.sh2_window_destroy.argtypes=[C.c_uint32]
identifier=w.sh2_window_create(b'Native ARGB resource probe',640,480);assert identifier
context=None
try:
 context=DeviceContext(identifier);texture=context.texture_request(15,1,1)
 for value in (0x80402010,0,0xffffffff,0xff8080ff):assert context.texture_request(16,texture,value)==1
 backend=context._resources;errors=[]
 def wrong_owner():
  for f in (lambda:backend.request(13,1,1),backend.close):
   try:f()
   except ValueError as e:errors.append(str(e))
 t=threading.Thread(target=wrong_owner);t.start();t.join();assert len(errors)==2 and backend.handle
 context.texture_request(12,texture);replacement=context.texture_request(15,1,1);assert replacement!=texture
 try:context.texture_request(16,texture,0)
 except ValueError:pass
 else:raise AssertionError('Recycled resource accepted stale handle')
 # Explicit non-diagnostic mode uploads real bytes without a forced readback.
 value=C.c_uint32(0x80402010);assert backend.lib.psych_d9_resource_upload(backend.handle,replacement,C.byref(value),4,0)==0
 assert context.texture_request(16,replacement,0x80402010)==1
 context.close();assert not backend.handle
 try:backend.request(15,1,1)
 except ValueError:pass
 else:raise AssertionError('Closed native backend accepted a request')
 print(json.dumps(dict(passed=True,values=['80402010','00000000','FFFFFFFF','FF8080FF'],owner_guard=True,stale_reuse_guard=True)))
finally:
 if context:context.close()
 assert w.sh2_window_destroy(identifier)
