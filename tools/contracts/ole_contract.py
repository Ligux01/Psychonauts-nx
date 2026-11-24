"""Reached OLE automation contracts, using guest memory and the existing heap."""
import struct
class Ole:
 def __init__(self):self.strings={}
 def bstr_c(self,write,allocate):
  if len(self.strings)>=64:raise ValueError('BSTR diagnostic allocation budget')
  raw=allocate(8);write(raw,struct.pack('<I',2)+b'c\0\0\0');self.strings[raw+4]=dict(raw=raw,bytes=2,live=True);return raw+4
 def checked(self,address,read,access):
  entry=self.strings.get(address)
  if not entry or not entry['live']or not access(address-4,entry['bytes']+6,1)or struct.unpack('<I',read(address-4,4))[0]!=entry['bytes']:raise ValueError('unissued/stale BSTR')
  return entry
 def invoke(self,name,args,read,write,access,release):
  if name=='WideCharToMultiByte':
   cp,flags,source,count,out,capacity,default,used=args
   if cp or flags or count!=0xffffffff or default or used or not capacity:raise ValueError('unadmitted conversion options')
   data=bytearray()
   for n in range(64):
    if not access(source+2*n,2,1):raise ValueError('conversion source')
    c=struct.unpack('<H',read(source+2*n,2))[0]
    if c>127:raise ValueError('unadmitted non-ASCII conversion')
    data.append(c)
    if not c:break
   else:raise ValueError('conversion input bound')
   if capacity<len(data) or not access(out,capacity,2):raise ValueError('conversion capacity')
   write(out,bytes(data));return len(data)
  if name=='SysStringLen':return self.checked(args[0],read,access)['bytes']//2 if args[0] else 0
  if name=='VariantInit':
   if not access(args[0],16,3):raise ValueError('VARIANT pointer')
   write(args[0],bytes(16));return None
  if name=='VariantClear':
   a=args[0]
   if not access(a,16,3):raise ValueError('VARIANT pointer')
   kind=struct.unpack('<H',read(a,2))[0]
   if kind==8:
    pointer=struct.unpack('<I',read(a+8,4))[0]
    if pointer:
     entry=self.checked(pointer,read,access);release(entry['raw']);entry['live']=False
   elif kind not in(0,19):raise ValueError('unadmitted VARIANT kind')
   write(a,bytes(2));return 0
  raise ValueError('unadmitted OLE operation')
