"""Observed DirectInput8A factory; guest addresses and issued-object provenance only.

Windows x86 captures supply results. Aggregation returns the observed S_OK/null
only with an issued live outer; arbitrary guest interfaces fail closed.
"""
import struct
IID=bytes.fromhex('308079bf3a48a24daa995d64ed369700')
TOKEN_BASE=0xfd100000
IID_UNKNOWN=bytes.fromhex('0000000000000000c000000000000046')
IID_DEVICE=bytes.fromhex('8010d45415dc3348a41b748f73a38179')
IID_DXDIAG=bytes.fromhex('b04c6b9cf823cc49a3ed45a55000a6d2')
KINDS={'ID3DXConstantTable':(19,27,bytes.fromhex('9031ca9db938c34f92e339c6ddfb358b'),False),'IDirect3DPixelShader9':(18,5,bytes.fromhex('dcdb3b6d025b1544b852ce5e8bccb289'),False),'IDirect3DVertexShader9':(17,5,bytes.fromhex('7e55c5ef6562134 68a94438578 89eb36'.replace(' ','')),False),'IDirect3DVertexDeclaration9':(16,5,bytes.fromhex('9cc513ddfa369840a8fbc7ed39dc8546'),False),'ID3DXBuffer':(15,5,bytes.fromhex('08fba58b9551e240ac580d989c3a0102'),False),'IDirect3DIndexBuffer9':(14,14,bytes.fromhex('5ed69d7cf7d32945acee785830acde35'),False),'IDirect3DVertexBuffer9':(13,14,bytes.fromhex('b5b14bb670fdf64dbf9119d0a12455e3'),False),'IDirect3DSurface9':(12,17,bytes.fromhex('3aaffb0cf69f9a4299b3a2796af8b89b'),False),'IDirect3DCubeTexture9':(11,22,bytes.fromhex('812ff3ff53d93a47922393d652aba93f'),False),'IDirect3DTexture9':(10,22,bytes.fromhex('2712c385e53d004f9b3af11ac38c18b5'),False),'IDirect3DQuery9':(9,8,bytes.fromhex('601477d995a6264fbbd327b840b541cc'),False),'IDirect3DDevice9':(8,119,bytes.fromhex('963b22d07abffd4392bda43b0d82b9eb'),False),'IDirect3D9':(7,17,bytes.fromhex('cacbbd81d4646d42ae8dad0147f4275c'),False),'IDirectInput8A':(0,11,IID,True),'IDirectInputDevice8A.keyboard':(1,32,IID_DEVICE,True),'IDirectInputDevice8A.mouse':(2,32,IID_DEVICE,True),'DxDiagProvider':(4,5,IID_DXDIAG,False),'DxDiagRoot':(5,9,bytes.fromhex('2f460f7d64406248bc7f933e5058c10f'),False),'DxDiagSystem':(6,9,bytes.fromhex('2f460f7d64406248bc7f933e5058c10f'),False)}
# Observed original CALL sites: argc including this, vtable slot, kind,
# target register, descriptive method. Unknown sites retain the existing guard.
CALLS={
 0x402a35:(5,4,0,'eax','IDirectInput8A.EnumDevices'),
 0x402991:(4,3,0,'eax','IDirectInput8A.CreateDevice.keyboard'),
 0x4029b7:(2,11,1,'ecx','IDirectInputDevice8A.SetDataFormat.keyboard'),
 0x4029de:(3,13,1,'eax','IDirectInputDevice8A.SetCooperativeLevel.keyboard'),
 0x402896:(4,3,0,'eax','IDirectInput8A.CreateDevice.mouse'),
 0x4028bf:(2,11,2,'ecx','IDirectInputDevice8A.SetDataFormat.mouse'),
 0x4028e6:(3,13,2,'eax','IDirectInputDevice8A.SetCooperativeLevel.mouse'),
 0x402931:(3,6,2,'edx','IDirectInputDevice8A.SetProperty.buffer_size'),
 0x403bc0:(1,7,2,'eax','IDirectInputDevice8A.Acquire.mouse'),
}
class Factory:
 def __init__(self,limit=16):
  if type(limit)is not int or limit not in(16,64,4096):raise ValueError('Unsupported COM registry limit')
  self.issued={};self.limit=limit
 def create(self,args,read,write,access,allocate):
  module,version,iid,out,outer=args
  if outer:
   self.interface(outer,read)
   if not out or version!=0x800:raise ValueError('unverified combined aggregation arguments')
  if not out:return 0x80004003
  if not access(out,4,3):raise ValueError('factory output pointer')
  if not access(iid,16,1):raise ValueError('factory IID pointer')
  guid=read(iid,16)
  # Only the loaded original module is admitted as a guest HINSTANCE.
  if module!=0x400000:raise ValueError('unverified guest module handle')
  if version not in (0x700,0x800):raise ValueError('unverified DirectInput version')
  if guid not in(IID,bytes(16)):raise ValueError('unverified factory IID')
  if outer and guid!=IID:raise ValueError('unverified aggregation IID')
  result=0x80070481 if version==0x700 else 0x80004002 if guid!=IID else 0
  if result or outer:write(out,bytes(4));return result
  obj=self.issue('IDirectInput8A',write,allocate)
  write(out,struct.pack('<I',obj));return 0
 def issue(self,kind,write,allocate):
  if len(self.issued)>=self.limit:raise ValueError('COM object budget')
  if kind not in KINDS:raise ValueError('unknown COM class')
  code,slots,_,separate=KINDS[kind];base=TOKEN_BASE+code*0x10000
  vt=allocate(4*slots);obj=allocate(4);uvt=allocate(12)if separate else vt;unknown=allocate(4)if separate else obj
  write(vt,struct.pack('<'+'I'*slots,*(base+4*i for i in range(slots))))
  if separate:write(uvt,struct.pack('<3I',0xfd130000,0xfd130004,0xfd130008))
  write(obj,struct.pack('<I',vt));write(unknown,struct.pack('<I',uvt))
  self.issued[obj]=dict(vtable=vt,references=1,kind=kind,formatted=False,owner=obj,unknown=unknown)
  if separate:self.issued[unknown]=dict(vtable=uvt,kind='IUnknown',owner=obj)
  return obj
 def interface(self,obj,read):
  entry=self.issued.get(obj)
  if not entry:raise ValueError('unissued COM interface')
  owner=self.issued[entry['owner']]
  if not owner['references']or read(obj,4)!=struct.pack('<I',entry['vtable']):raise ValueError('invalid or stale COM interface')
  return entry,owner
 def iunknown(self,args,token,read,write,access):
  obj=args[0];entry,owner=self.interface(obj,read)
  base=0xfd130000 if entry['kind']=='IUnknown'else TOKEN_BASE+KINDS[entry['kind']][0]*0x10000
  slot=(token-base)//4
  if token!=base+4*slot or slot not in(0,1,2)or read(entry['vtable']+4*slot,4)!=struct.pack('<I',token):raise ValueError('IUnknown provenance mismatch')
  if slot==2:
   if owner['references']==1 and owner.get('on_final_release'):owner['on_final_release']()
   owner['references']-=1
   if not owner['references']:owner.pop('events',None);owner['window']=0
   return owner['references']+owner.get('implicit_bias',0)
  if owner['references']>=0xffffffff-owner.get('implicit_bias',0):raise ValueError('COM reference overflow')
  if slot==1:owner['references']+=1;return owner['references']+owner.get('implicit_bias',0)
  if len(args)!=3 or not access(args[1],16,1)or not access(args[2],4,3):raise ValueError('QueryInterface pointers')
  guid=read(args[1],16);own_iid=KINDS[owner['kind']][2]
  if guid==IID_UNKNOWN:result=owner['unknown']
  elif guid==own_iid:result=owner['owner']
  elif guid==bytes(16):write(args[2],bytes(4));return 0x80004002
  else:raise ValueError('unreviewed QueryInterface IID')
  owner['references']+=1;write(args[2],struct.pack('<I',result));return 0
 def validate(self,obj,kind,slot,token,read):
  if kind not in KINDS:raise ValueError('unknown COM interface kind')
  if type(slot)is not int or not 0<=slot<KINDS[kind][1]:raise ValueError('Invalid COM slot')
  entry=self.issued.get(obj);base=TOKEN_BASE+KINDS[kind][0]*0x10000
  if not entry or not entry['references']or entry['kind']!=kind:raise ValueError('invalid or stale COM object')
  vt=entry['vtable']
  if read(obj,4)!=struct.pack('<I',vt)or read(vt+4*slot,4)!=struct.pack('<I',base+4*slot)or token!=base+4*slot:raise ValueError('COM provenance mismatch')
  return entry
 def create_device(self,args,token,read,write,access,allocate):
  obj,guid,out,outer=args;self.validate(obj,'IDirectInput8A',3,token,read)
  if outer or not access(guid,16,1)or not access(out,4,3):raise ValueError('CreateDevice arguments')
  kind={bytes.fromhex('612b1d6fa0d5cf11bfc7444553540000'):'keyboard',bytes.fromhex('602b1d6fa0d5cf11bfc7444553540000'):'mouse'}.get(read(guid,16))
  if kind is None:raise ValueError('unverified device GUID')
  result=self.issue('IDirectInputDevice8A.'+kind,write,allocate);write(out,struct.pack('<I',result));return 0

 def validate_enum(self,args,token,read):
  obj,kind,callback,context,flags=args
  self.validate(obj,'IDirectInput8A',4,token,read)
  if (kind,callback,context,flags)!=(4,0x402b00,0,1):raise ValueError('unverified EnumDevices arguments')

 def set_format(self,args,token,read,access):
  obj,fmt=args;kind=self.issued.get(obj,{}).get('kind');entry=self.validate(obj,kind,11,token,read)
  mouse=kind=='IDirectInputDevice8A.mouse'
  if not access(fmt,24,1):raise ValueError('DIDATAFORMAT pointer')
  size,object_size,flags,data_size,count,objects=struct.unpack('<6I',read(fmt,24))
  expected=(24,16,2,16,7)if mouse else(24,16,2,256,256)
  if (size,object_size,flags,data_size,count)!=expected or not access(objects,16*count,1):raise ValueError('unverified input data format')
  for n in range(count):
   guid,offset,kind,flags=struct.unpack('<4I',read(objects+16*n,16))
   if mouse:
    expected_offset=4*n if n<3 else 12+n-3
    expected_type=(0x00ffff03 if n<3 else 0x00ffff0c)|(0x80000000 if n in(2,5,6)else 0)
    expected_guid=bytes([0xe0+n])+bytes.fromhex('026da3f3c9cf11bfc7444553540000')if n<3 else None
   else:expected_offset=n;expected_type=0x8000000c+(n<<8);expected_guid=bytes.fromhex('208272553cd3cf11bfc7444553540000')
   if (offset,kind,flags)!=(expected_offset,expected_type,0):raise ValueError('unverified input object format')
   if expected_guid is None:
    if guid:raise ValueError('unverified button GUID')
   elif not access(guid,16,1)or read(guid,16)!=expected_guid:raise ValueError('unverified input object GUID')
  entry['formatted']=True;return 0
 def set_cooperative(self,args,token,read,window,thread):
  obj,hwnd,flags=args;kind=self.issued.get(obj,{}).get('kind');entry=self.validate(obj,kind,13,token,read)
  if not entry['formatted']or flags!=(5 if kind.endswith('.mouse')else 6)or not window[0]or hwnd!=window[4]or thread!=window[6]:raise ValueError('unverified cooperative ownership/flags')
  entry['window']=hwnd;return 0

 def set_property(self,args,token,read,access):
  obj,prop,value=args;entry=self.validate(obj,'IDirectInputDevice8A.mouse',6,token,read)
  if prop!=1 or not entry.get('window')or not access(value,20,1)or struct.unpack('<5I',read(value,20))!=(20,16,0,0,16):raise ValueError('unverified DIPROP_BUFFERSIZE')
  entry['buffer_size']=16;entry['events']=[];return 0

 def acquire(self,args,token,read,focus):
  obj,=args;entry=self.validate(obj,'IDirectInputDevice8A.mouse',7,token,read)
  if not entry.get('window')or not entry['formatted']or focus!=0:raise ValueError('foreground acquisition not yet admitted')
  return 0x80070005
