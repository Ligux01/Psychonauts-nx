"""Reached RGBA8 render target and opt-in L8 managed texture on one GL owner."""
import struct
DXT1=0x31545844;DXT3=0x33545844;DXT5=0x35545844
def block_layout(w,h,levels):
 if not(0<w<=1024 and 0<h<=1024 and w&(w-1)==0 and h&(h-1)==0 and 0<levels<=11):return False
 return levels<=max(w,h).bit_length()
def create(registry,args,token,read,write,access,allocate,host,*,managed=False,formats=None,allow_dxt1=False):
 device,w,h,levels,usage,fmt,pool,out,shared=args
 parent=registry.validate(device,'IDirect3DDevice9',23,token,read)
 if not access(out,4,3):raise ValueError('Unverified or invalid texture output pointer')
 mip=formats==[50,21] and managed and(w,h,levels,usage,fmt,pool)in((64,64,0,0,50,1),(256,256,0,0,50,1))
 argb=formats==[50,21] and managed and(w,h,levels,usage,fmt,pool)==(1,1,1,0,21,1)
 l8=managed and (w,h,levels,usage,fmt,pool)==(1,1,1,0,50,1)
 resolved=levels or max(w,h).bit_length() # D3D9: Levels=0 requests the full chain
 bulk=allow_dxt1 and managed and not argb and fmt in(DXT1,DXT3,DXT5,21) and usage==0 and pool==1 and block_layout(w,h,resolved) and(fmt!=21 or w*h<=262144)
 if shared or(not(l8 or argb or mip or bulk) and (levels,usage)!=(1,1)):raise ValueError('Unadmitted texture flags/levels/shared handle')
 if (w,h,fmt,pool)in((0,480,21,0),(640,480,0,0),(640,480,21,2)):
  write(out,bytes(4));return 0x8876086c
 if not(l8 or argb or mip or bulk) and(w,h,fmt,pool)!=(640,480,21,0):raise ValueError('Unadmitted render-target texture')
 if len(registry.issued)>=registry.limit:raise ValueError('COM texture budget')
 if parent['references']==0xffffffff:raise ValueError('Texture parent overflow')
 handle=host.request(13 if l8 else 15 if argb else 17 if mip else (23 if fmt==DXT1 else 24 if fmt==DXT5 else 26 if fmt==DXT3 else 25) if bulk else 11,w,h|(resolved<<16 if bulk else 0))
 obj=None
 try:
  obj=registry.issue('IDirect3DTexture9',write,allocate)
  count=(7 if w==64 else 9)if mip else resolved if bulk else 1
  pitches=[((max(1,w>>n)+3)//4)*(8 if fmt==DXT1 else 16) if fmt in(DXT1,DXT3,DXT5) else ((max(1,w>>n)*(1 if fmt==50 else 4)+3)//4)*4 for n in range(count)]
  rows=[(max(1,h>>n)+3)//4 if fmt in(DXT1,DXT3,DXT5) else max(1,h>>n) for n in range(count)]
  buffers=[allocate(pitches[n]*rows[n])for n in range(count)]if l8 or argb or mip or bulk else []
  storage=buffers[0]if buffers else 0
 except BaseException:
  if obj is not None:registry.issued.pop(obj,None)
  host.request(12,handle);raise
 parent['references']+=1
 def release():
  registry.validate(device,'IDirect3DDevice9',2,0xfd180008,read)
  host.request(12,handle);registry.iunknown([device],0xfd180008,read,write,access)
 registry.issued[obj].update(parent=device,host_texture=handle,on_final_release=release)
 if l8 or argb or mip or bulk:registry.issued[obj].update(bulk=bulk,rows=rows,managed_l8=l8 or mip,managed_format=fmt,pitch=pitches[0],storage=storage,locked=False,locked_levels=set(),width=w,height=h,levels=count,pitches=pitches,buffers=buffers)
 write(out,struct.pack('<I',obj));return 0

def managed_method(registry,args,token,read,write,access,host):
 slot=(token&0xffff)//4
 record=registry.validate(args[0],'IDirect3DTexture9',slot,token,read)
 if record.get('managed_format')not in(50,21,DXT1,DXT3,DXT5):raise ValueError('Unadmitted texture method/resource')
 if slot==13 and len(args)==1:return record['levels']
 if slot==17 and len(args)==3:
  if not access(args[2],32,3):raise ValueError('Invalid managed texture descriptor output')
  if args[1]>=record['levels']:return 0x8876086c
  write(args[2],struct.pack('<8I',record['managed_format'],1,0,1,0,0,max(1,record['width']>>args[1]),max(1,record['height']>>args[1])));return 0
 if slot==19 and len(args)==5:
  level=args[1]
  if level>=record['levels'] or args[3]!=0 or args[4]!=0:raise ValueError('Unadmitted managed lock level/rectangle/flags')
  if level in record['locked_levels']:raise ValueError('Unverified repeated texture lock')
  storage=record['buffers'][level];size=record['pitches'][level]*record['rows'][level]
  if not access(args[2],8,3)or not access(storage,size,3):raise ValueError('Invalid texture lock output/storage')
  if max(args[2],storage)<min(args[2]+8,storage+size):raise ValueError('Aliased lock output/storage')
  write(args[2],struct.pack('<2I',record['pitches'][level],storage));record['locked_levels'].add(level);record['locked']=bool(record['locked_levels']);return 0
 if slot==20 and len(args)==2:
  level=args[1]
  if level>=record['levels'] or level not in record['locked_levels']:raise ValueError('Unadmitted unlock level/state')
  storage=record['buffers'][level];pitch=record['pitches'][level];height=max(1,record['height']>>level)
  if not access(storage,pitch*record['rows'][level],1):raise ValueError('Invalid managed storage')
  fmt=record['managed_format']
  if record.get('bulk'):host.upload(record['host_texture'],level,read(storage,pitch*record['rows'][level]))
  elif record['levels']==1:
   value=read(storage,1)[0]if fmt==50 else struct.unpack('<I',read(storage,4))[0]
   host.request(14 if fmt==50 else 16,record['host_texture'],value)
  else:
   width=max(1,record['width']>>level);data=b''.join(read(storage+y*pitch,width)for y in range(height));host.upload(record['host_texture'],level,data)
  record['locked_levels'].remove(level);record['locked']=bool(record['locked_levels']);return 0
 raise ValueError('Unadmitted managed texture method')
