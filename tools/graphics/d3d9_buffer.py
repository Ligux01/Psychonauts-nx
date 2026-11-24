"""Reached managed/default vertex and managed16-bit index buffers."""
import struct
def managed_fvf(fvf):
 # Stored and reported only; draw calls guard the declaration they actually consume.
 return 0<=fvf<=0xfff and not fvf&1 and fvf>>8<=8
def create(registry,args,token,read,write,access,allocate,host,*,allow_managed=False):
 device,size,usage,fvf,pool,out,shared=args
 if token not in(0xfd180068,0xfd18006c):raise ValueError('Unsupported buffer factory token')
 index=token==0xfd18006c;dynamic=not index and usage==0x208 and pool==0;parent=registry.validate(device,'IDirect3DDevice9',27 if index else 26,token,read)
 if not access(out,4,3):raise ValueError('Invalid buffer output')
 if (size,usage,fvf,pool,shared)==((0,8,101,1,0)if index else(0,0,0x142,1,0))or(size,usage,fvf,pool,shared)==(0,0x208,0x12,0,0):write(out,bytes(4));return 0x8876086c
 general_index=allow_managed and index and(usage,fvf,pool,shared)==(8,101,1,0)and size!=26208 and 0<size<=393216 and size%2==0
 if index and not general_index and(size,usage,fvf,pool,shared)!=(26208,8,101,1,0):raise ValueError('Unadmitted index buffer parameters')
 if dynamic and(not 0<size<=393216 or fvf not in(0x12,0x142,0x100)or size%(8 if fvf==0x100 else 24)or shared):raise ValueError('Unsupported bounded dynamic vertex buffer')
 general=allow_managed and not index and not dynamic and(size,usage,fvf,pool,shared)not in((72,0,0x142,1,0),(144,0,0x12,1,0),(864,0,0x12,1,0),(196608,0,0,1,0),(65536,0,0,1,0),(56000,0,0x42,1,0))and(usage,pool,shared)==(0,1,0)and 0<size<=393216 and managed_fvf(fvf)
 if not index and not dynamic and not general and(size,usage,fvf,pool,shared)not in((72,0,0x142,1,0),(144,0,0x12,1,0),(864,0,0x12,1,0),(196608,0,0,1,0),(65536,0,0,1,0),(56000,0,0x42,1,0)):raise ValueError('Unadmitted vertex buffer parameters')
 if len(registry.issued)>=registry.limit or parent['references']==0xffffffff:raise ValueError('Buffer COM budget')
 handle=host.request(21,size,4 if general_index else 3 if general else 2 if usage==0x208 else int(index));obj=None
 try:obj=registry.issue('IDirect3DIndexBuffer9'if index else'IDirect3DVertexBuffer9',write,allocate);storage=allocate(size)
 except BaseException:
  if obj is not None:registry.issued.pop(obj,None)
  host.request(12,handle);raise
 parent['references']+=1
 def release():
  registry.validate(device,'IDirect3DDevice9',2,0xfd180008,read);host.request(12,handle);registry.iunknown([device],0xfd180008,read,write,access)
 registry.issued[obj].update(allow_partial=allow_managed,parent=device,host_buffer=handle,size=size,fvf=fvf,index=index,usage=usage,pool=pool,storage=storage,locked=False,on_final_release=release)
 write(out,struct.pack('<I',obj));return 0
def method(registry,args,token,read,write,access,host):
 slot=(token&65535)//4;record=registry.validate(args[0],'IDirect3DIndexBuffer9'if token&0xffff0000==0xfd1e0000 else'IDirect3DVertexBuffer9',slot,token,read)
 if slot==11 and len(args)==5:
  _,offset,size,out,flags=args
  partial=record['allow_partial'] and (record['usage'],record['pool'],flags)==(0x208,0,0x2000) and 0<size<=record['size']
  if offset or record['locked'] or(not partial and(size not in(0,record['size'])or flags)):raise ValueError('Unadmitted vertex lock')
  if not access(out,4,3)or not access(record['storage'],record['size'],3)or max(out,record['storage'])<min(out+4,record['storage']+record['size']):raise ValueError('Invalid vertex lock memory')
  write(out,struct.pack('<I',record['storage']));record['locked']=True;return 0
 if slot==12 and len(args)==1:
  if not record['locked']or not access(record['storage'],record['size'],1):raise ValueError('Invalid vertex unlock state')
  host.upload_buffer(record['host_buffer'],0,read(record['storage'],record['size']));record['locked']=False;return 0
 if slot==13 and len(args)==2:
  if not access(args[1],20 if record['index']else 24,3):raise ValueError('Invalid vertex descriptor')
  fields=(101,7,8,1,record['size'])if record['index']else(100,6,record['usage'],record['pool'],record['size'],record['fvf']);write(args[1],struct.pack('<'+'I'*len(fields),*fields));return 0
 raise ValueError('Unsupported vertex buffer method')
