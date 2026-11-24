"""Reached occlusion query creation; issued guest interfaces, actual owned GL IDs.

Issue/GetData remain guarded until reached: no synthetic completion or samples.
"""
import struct
def create(registry,args,token,read,write,access,allocate,host):
 device,kind,out=args
 parent=registry.validate(device,'IDirect3DDevice9',118,token,read)
 if kind in(0,0xffffffff):return 0x8876086a # Captured unchanged output.
 if kind!=9:raise ValueError('Unadmitted query type')
 if out and not access(out,4,3):raise ValueError('Invalid query output pointer')
 support=host.request(10)
 if support not in(1,2):raise ValueError("Occlusion capability transport failed")
 if support==1:return 0x8876086a
 if not out:return 0
 if len(registry.issued)>=registry.limit:raise ValueError('COM query budget')
 if parent['references']==0xffffffff:raise ValueError('Query parent overflow')
 handle=host.request(8)
 try:obj=registry.issue('IDirect3DQuery9',write,allocate)
 except BaseException:host.request(9,handle);raise
 parent['references']+=1
 def release():
  registry.validate(device,'IDirect3DDevice9',2,0xfd180008,read)
  host.request(9,handle)
  registry.iunknown([device],0xfd180008,read,write,access)
 registry.issued[obj].update(parent=device,host_query=handle,on_final_release=release)
 write(out,struct.pack('<I',obj));return 0
