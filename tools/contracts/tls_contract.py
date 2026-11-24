"""Windows TLS API state keyed by guest TIB, never by native host TLS.

1088 indices match the Windows x86 range. Thread lifecycle remains an explicit
runtime responsibility; no CreateThread service is implied by this model.
"""
ARITIES={'TlsAlloc':0,'TlsFree':1,'TlsGetValue':1,'TlsSetValue':2,'SetLastError':1}
class TLS:
 def __init__(self):self.used=set();self.threads={}
 def invoke(self,name,args,tib):
  if not tib:raise ValueError('missing guest TIB')
  values=self.threads.setdefault(tib,{})
  if name=='SetLastError':return 0,args[0]
  if name=='TlsAlloc':
   i=next((i for i in range(1088)if i not in self.used),None)
   if i is None:return 0xffffffff,8
   self.used.add(i)
   values.pop(i,None)
   return i,None
  i=args[0]
  if i>=1088:return 0,87
  if name=='TlsFree':
   if i not in self.used:return 0,87
   self.used.remove(i)
   for thread in self.threads.values():thread.pop(i,None)
   return 1,None
  if name=='TlsGetValue':return values.get(i,0),0
  if name=='TlsSetValue':values[i]=args[1];return 1,None
  raise ValueError('unreviewed TLS service')
