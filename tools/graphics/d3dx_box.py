"""Only the reached 64x64/256x256 L8 D3DXFilterTexture BOX contract; not general D3DX."""
def level(source,width,height,pitch,dst_pitch):
 if width!=height or width not in(2,4,8,16,32,64,128,256)or pitch!=(width+3)&~3 or dst_pitch!=((width//2+3)&~3)or len(source)<pitch*height:raise ValueError('Unsupported BOX level layout')
 return [bytes((source[2*y*pitch+2*x]+source[2*y*pitch+2*x+1]+source[(2*y+1)*pitch+2*x]+source[(2*y+1)*pitch+2*x+1]+2)//4 for x in range(width//2))for y in range(height//2)]
def invoke(registry,args,read,write,access,host):
 obj,palette,src,mode=args
 record=registry.validate(obj,'IDirect3DTexture9',13,0xfd1a0034,read)
 if (palette,src,mode)!=(0,0,5)or record.get('managed_format')!=50 or(record.get('width'),record.get('height'),record.get('levels'))not in((64,64,7),(256,256,9))or record['locked_levels']:raise ValueError('Unadmitted D3DX BOX texture/state/arguments')
 for n in range(record['levels']):
  if not access(record['buffers'][n],record['pitches'][n]*max(1,record['width']>>n),3):raise ValueError('Invalid BOX mip storage')
 for n in range(1,record['levels']):
  width=record['width']>>(n-1);source=read(record['buffers'][n-1],record['pitches'][n-1]*width);rows=level(source,width,width,record['pitches'][n-1],record['pitches'][n])
  for y,row in enumerate(rows):write(record['buffers'][n]+y*record['pitches'][n],row)
  host.upload(record['host_texture'],n,b''.join(rows))
 return 0
