"""Authored DXT1/DXT5 resource probe with synthetic blocks, no original frame or asset data."""
import ctypes as C,json
from tools.graphics.window_host import library
from tools.graphics.d3d9_host import DeviceContext
w=C.CDLL(str(library()));w.sh2_window_create.argtypes=[C.c_char_p,C.c_uint32,C.c_uint32];w.sh2_window_create.restype=C.c_uint32;w.sh2_window_destroy.argtypes=[C.c_uint32]
identifier=w.sh2_window_create(b'Native DXT1 resource probe',640,480);assert identifier
context=None
def refused(f):
 try:f()
 except ValueError:return True
 return False
try:
 context=DeviceContext(identifier)
 for op,block,label in((23,8,'DXT1'),(26,16,'DXT3'),(24,16,'DXT5')):
  texture=context.texture_request(op,64,64|(1<<16))
  size=16*16*block;blocks=bytes((i*37+11)&255 for i in range(size))
  assert context.texture_upload(texture,0,blocks)==1
  assert context.texture_upload(texture,0,bytes(reversed(blocks)))==1
  assert refused(lambda:context.texture_upload(texture,0,blocks[:-block]))
  assert refused(lambda:context.texture_upload(texture,0,blocks+bytes(block)))
  assert refused(lambda:context.texture_upload(texture,1,blocks))
  context.texture_request(12,texture)
  assert refused(lambda:context.texture_upload(texture,0,blocks))
  chain=context.texture_request(op,8,4|(4<<16))
  for level,count in enumerate((2*1,1,1,1)):
   data=bytes((level*17+i)&255 for i in range(count*block));assert context.texture_upload(chain,level,data)==1
  assert refused(lambda:context.texture_upload(chain,4,bytes(block)))
  context.texture_request(12,chain)
  for bad in((63,64|(1<<16)),(64,64),(4096,2048|(1<<16)),(8,8|(5<<16)),(1024,1024|(12<<16))):
   assert refused(lambda:context.texture_request(op,*bad)),bad
 large=context.texture_request(23,1024,2048|(12<<16))
 assert context.texture_upload(large,0,bytes(1024*1024))==1
 assert context.texture_upload(large,11,bytes(8))==1
 assert refused(lambda:context.texture_upload(large,12,bytes(8)))
 context.texture_request(12,large)
 for op,block in((27,8),(28,16),(29,16)):
  cube=context.texture_request(op,128,128);face=bytes((i*29+op)&255 for i in range(32*32*block))
  for index in range(6):assert context.cube_upload(cube,index,face)==1
  assert refused(lambda:context.cube_upload(cube,0,face[:-block]))
  assert refused(lambda:context.cube_upload(cube,6,face))
  assert refused(lambda:context.texture_upload(cube,0,face))
  context.texture_request(12,cube)
  for bad in((128,64),(127,127),(1024,1024),(0,0)):
   assert refused(lambda:context.texture_request(op,*bad)),bad
 image=context.texture_request(25,8,4|(1<<16));pixels=bytes(i&255 for i in range(8*4*4))
 assert context.texture_upload(image,0,pixels)==1
 assert refused(lambda:context.texture_upload(image,0,pixels[:-4]))
 context.texture_request(12,image)
 # Managed ARGB images go up to 2048 on a side since the game created a 640x480 one.
 assert refused(lambda:context.texture_request(25,4096,1024|(1<<16)))
 assert refused(lambda:context.texture_request(25,1024,512))
 managed=context.texture_request(21,24,3);assert context.buffer_upload(managed,0,bytes(range(24)))==1
 assert refused(lambda:context.buffer_upload(managed,0,bytes(23)))
 context.texture_request(12,managed)
 assert refused(lambda:context.texture_request(21,393217,3))
 assert refused(lambda:context.texture_request(21,0,3))
 indices=context.texture_request(21,6,4);assert context.buffer_upload(indices,0,bytes(range(6)))==1
 assert refused(lambda:context.buffer_upload(indices,0,bytes(4)))
 context.texture_request(12,indices)
 assert refused(lambda:context.texture_request(21,7,4))
 assert refused(lambda:context.texture_request(21,393218,4))
 print(json.dumps(dict(passed=True,formats=['DXT1','DXT3','DXT5','ARGB'],compressed_readback=True,cubes=['DXT1','DXT3','DXT5'],bad_sizes_refused=True,stale_handle_refused=True)))
finally:
 if context:context.close()
 assert w.sh2_window_destroy(identifier)
