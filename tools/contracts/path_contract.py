"""Bounded ASCII VC90 path decomposition, validated against real x86 VC90.

No filesystem operation. Non-ASCII, long and overlapping-buffer cases are
unsupported; the bridge stops before effects. The original API returns void;
zero EAX is an observed VC90 wire result, not a success HRESULT.
"""
def splitpath(raw):
 if len(raw)>=260 or any(x==0 or x>=128 for x in raw):raise ValueError('unreviewed splitpath input')
 drive,rest=(raw[:2],raw[2:])if len(raw)>=2 and raw[1:2]==b':'else(b'',raw)
 cut=max(rest.rfind(b'/'),rest.rfind(b'\\'))+1
 directory,leaf=rest[:cut],rest[cut:];dot=leaf.rfind(b'.')
 name,extension=(leaf[:dot],leaf[dot:])if dot>=0 else(leaf,b'')
 parts=(drive,directory,name,extension)
 if any(len(s)>255 for s in parts):raise ValueError('unreviewed splitpath component capacity')
 return parts

def invoke(args,read_string,write,check):
 raw=read_string(args[0]);parts=splitpath(raw);spans=[(args[0],args[0]+len(raw)+1)]
 for address,part in zip(args[1:],parts):
  if address:
   if not check(address,len(part)+1):raise ValueError('splitpath output pointer')
   end=address+len(part)+1
   if any(address<b and a<end for a,b in spans):raise ValueError('overlapping splitpath buffers')
   spans.append((address,end))
 for address,part in zip(args[1:],parts):
  if address:write(address,part+b'\0')
 return 0

def tolower(value):
 if value!=0xffffffff and not 0<=value<=255:raise ValueError('undefined VC90 tolower input')
 return value+32 if 65<=value<=90 else value
