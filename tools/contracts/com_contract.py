"""Explicit COM apartment initialization keyed by existing guest TIB identity.

A native x86 Windows capture after the reached DirectInput sequence establishes
S_OK/S_FALSE/changed-mode behavior. No host COM or host TLS is guest state.
"""
class Apartments:
 def __init__(self):self.threads={}
 def initialize(self,tib,mode=2):
  if not tib or mode not in(0,2):raise ValueError('unadmitted COM apartment request')
  old=self.threads.get(tib)
  if old and old[0]!=mode:return 0x80010106
  if not old and len(self.threads)>=16:raise ValueError("COM guest-thread budget")
  count=old[1]if old else 0
  if count==0xffffffff:raise ValueError('COM initialization count overflow')
  self.threads[tib]=(mode,count+1)
  return 1 if count else 0
 def uninitialize(self,tib):
  old=self.threads.get(tib)
  if old:
   if old[1]==1:del self.threads[tib]
   else:self.threads[tib]=(old[0],old[1]-1)

CLSID_DXDIAG=bytes.fromhex('71805ba6fe3b13429a5b491da4461ca7')
IID_DXDIAG=bytes.fromhex('b04c6b9cf823cc49a3ed45a55000a6d2')
def activate(apartments,tib,args,registry,read,write,access,allocate):
 clsid,outer,context,iid,out=args
 if not apartments.threads.get(tib)or apartments.threads[tib][0]!=2:raise ValueError('unadmitted activation apartment')
 if outer or context!=1 or not access(clsid,16,1)or not access(iid,16,1)or not access(out,4,3):raise ValueError('unadmitted COM activation arguments')
 if read(clsid,16)!=CLSID_DXDIAG or read(iid,16)!=IID_DXDIAG:raise ValueError('unadmitted COM class/interface')
 import struct
 obj=registry.issue('DxDiagProvider',write,allocate);write(out,struct.pack('<I',obj));return 0
