"""Opt-in diagnostic ABI profile, never a renderer or hardware capability claim."""
import struct
PROFILE='d3d9-abi-9.0c'
CALLS={0x4069c7:(2,3,4,'ecx','IDxDiagProvider.Initialize'),0x4069f4:(2,4,4,'eax','IDxDiagProvider.GetRootContainer'),0x406a18:(3,5,5,'edx','IDxDiagContainer.GetChildContainer'),0x406a46:(3,8,6,'edx','IDxDiagContainer.GetProp'),0x406a8b:(3,8,6,'edx','IDxDiagContainer.GetProp'),0x406ad0:(3,8,6,'edx','IDxDiagContainer.GetProp')}
def invoke(registry,site,args,token,read,write,access,allocate,ole=None):
 arity,slot,kind,reg,name=CALLS[site]
 entry=registry.validate(args[0],'DxDiagSystem'if kind==6 else'DxDiagRoot'if kind==5 else'DxDiagProvider',slot,token,read)
 if slot==3:
  if not access(args[1],16,1):raise ValueError('DxDiag initialization pointer')
  if struct.unpack('<2I',read(args[1],8))!=(16,111):return 0x80070057
  if read(args[1]+8,8)!=bytes(8):raise ValueError('unadmitted WHQL/reserved options')
  entry['diagnostic_profile']=PROFILE;return 0
 if slot==4:
  if not access(args[1],4,3):raise ValueError('DxDiag output pointer')
  if entry.get('diagnostic_profile')!=PROFILE:return 0x800401f0
  obj=registry.issue('DxDiagRoot',write,allocate);registry.issued[obj]['diagnostic_profile']=PROFILE;write(args[1],struct.pack('<I',obj));return 0
 if slot in(5,8)and entry.get('diagnostic_profile')!=PROFILE:raise ValueError('uninitialized diagnostic container')
 if slot==5:
  if not access(args[2],4,3):raise ValueError('container output pointer')
  if wide(read,access,args[1])!='DxDiag_SystemInfo':raise ValueError('unadmitted diagnostic child')
  obj=registry.issue('DxDiagSystem',write,allocate);registry.issued[obj]['diagnostic_profile']=PROFILE;write(args[2],struct.pack('<I',obj));return 0
 if slot==8:
  if not access(args[2],16,3):raise ValueError('VARIANT output pointer')
  name=wide(read,access,args[1])
  if name not in('dwDirectXVersionMajor','dwDirectXVersionMinor','szDirectXVersionLetter'):raise ValueError('unadmitted diagnostic property')
  if read(args[2],2)!=bytes(2):raise ValueError('occupied VARIANT output')
  if name=='szDirectXVersionLetter':
   if ole is None:raise ValueError('BSTR ownership state missing')
   value=ole.bstr_c(write,allocate);kind=8
  else:value=9 if name=='dwDirectXVersionMajor'else 0;kind=19
  write(args[2],struct.pack('<4I',kind,0,value,0));return 0
 raise ValueError('unimplemented diagnostic method')

def wide(read,access,address):
 data=bytearray()
 for n in range(64):
  if not access(address+2*n,2,1):raise ValueError('UTF16 pointer')
  b=read(address+2*n,2)
  if b==b'\0\0':return data.decode('utf-16le')
  data.extend(b)
 raise ValueError('UTF16 capacity')
