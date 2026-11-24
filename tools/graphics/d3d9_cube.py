"""Reached 256-square X8R8G8B8 managed cube; six real GL-backed faces."""
import struct
CUBE_OPS={0x31545844:(27,8),0x33545844:(28,16),0x35545844:(29,16)}
def block_cube(size,levels,usage,fmt,pool,shared):
 return fmt in CUBE_OPS and (levels,usage,pool,shared)==(1,0,1,0) and 0<size<=512 and size&(size-1)==0
def create(registry,args,token,read,write,access,allocate,host,*,allow_block=False):
 device,size,levels,usage,fmt,pool,out,shared=args
 parent=registry.validate(device,'IDirect3DDevice9',25,token,read)
 if not access(out,4,3):raise ValueError('Invalid cube output')
 if (size,levels,usage,fmt,pool,shared)==(0,1,0,22,1,0):write(out,bytes(4));return 0x8876086c
 block=allow_block and block_cube(size,levels,usage,fmt,pool,shared)
 if not block and(size,levels,usage,fmt,pool,shared)!=(256,1,0,22,1,0):raise ValueError('Unadmitted cube parameters')
 if len(registry.issued)>=registry.limit or parent['references']==0xffffffff:raise ValueError('Cube COM budget/reference overflow')
 pitch=((size+3)//4)*CUBE_OPS[fmt][1] if block else 1024;total=pitch*((size+3)//4) if block else 262144
 handle=host.request(CUBE_OPS[fmt][0] if block else 19,size,size);obj=None
 try:
  obj=registry.issue('IDirect3DCubeTexture9',write,allocate);buffers=[allocate(total)for _ in range(6)]
 except BaseException:
  if obj is not None:registry.issued.pop(obj,None)
  host.request(12,handle);raise
 parent['references']+=1
 def release():
  registry.validate(device,'IDirect3DDevice9',2,0xfd180008,read);host.request(12,handle);registry.iunknown([device],0xfd180008,read,write,access)
 registry.issued[obj].update(size=size,format=fmt,pitch=pitch,total=total,parent=device,host_texture=handle,buffers=buffers,locked_faces=set(),surfaces={},on_final_release=release)
 write(out,struct.pack('<I',obj));return 0
def method(registry,args,token,read,write,access,host,allocate=None):
 slot=(token&0xffff)//4;record=registry.validate(args[0],'IDirect3DCubeTexture9',slot,token,read)
 if slot==13 and len(args)==1:return 1
 if slot==17 and len(args)==3:
  if not access(args[2],32,3):raise ValueError('Invalid cube descriptor')
  if args[1]:return 0x8876086c
  write(args[2],struct.pack('<8I',record['format'],1,0,1,0,0,record['size'],record['size']));return 0
 if slot==18 and len(args)==4:
  _,face,level,out=args
  if face>=6 or level or not access(out,4,3):raise ValueError('Unadmitted cube surface parameters')
  if face in record['surfaces']:
   obj=record['surfaces'][face];surface=registry.issued[obj]
   if surface['references']>=0xfffffffe or(surface['references']==0 and record['references']==0xffffffff):raise ValueError('Surface reference overflow')
   if surface['references']==0:record['references']+=1
   surface['references']+=1
  else:
   if record['references']==0xffffffff:raise ValueError('Cube reference overflow')
   if allocate is None:raise ValueError('Missing surface allocator')
   obj=registry.issue('IDirect3DSurface9',write,allocate);record['references']+=1
   def release():registry.iunknown([args[0]],0xfd1b0008,read,write,access)
   registry.issued[obj].update(parent=args[0],face=face,implicit_bias=1,on_final_release=release)
   record['surfaces'][face]=obj
  write(out,struct.pack('<I',obj));return 0
 if slot==19 and len(args)==6:
  _,face,level,out,rect,flags=args
  if face>=6 or level or rect or flags or face in record['locked_faces']:raise ValueError('Unadmitted cube lock state')
  storage=record['buffers'][face]
  if not access(out,8,3)or not access(storage,record['total'],3)or max(out,storage)<min(out+8,storage+record['total']):raise ValueError('Invalid cube lock memory')
  write(out,struct.pack('<2I',record['pitch'],storage));record['locked_faces'].add(face);return 0
 if slot==20 and len(args)==3:
  _,face,level=args
  if face>=6 or level or face not in record['locked_faces']:raise ValueError('Unadmitted cube unlock state')
  storage=record['buffers'][face]
  if not access(storage,record['total'],1):raise ValueError('Invalid cube storage')
  host.upload_cube(record['host_texture'],face,read(storage,record['total']));record['locked_faces'].remove(face);return 0
 raise ValueError('Unsupported cube method')

def surface_method(registry,args,token,read,write,access):
 record=registry.validate(args[0],'IDirect3DSurface9',12,token,read)
 if len(args)!=2 or not access(args[1],32,3):raise ValueError('Invalid cube surface descriptor')
 registry.interface(record['parent'],read);cube=registry.issued[record['parent']]
 write(args[1],struct.pack('<8I',cube['format'],1,0,1,0,0,cube['size'],cube['size']));return 0
