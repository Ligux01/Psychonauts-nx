"""Authored vs_2_0 through the host translator and GL compiler; no game shader or frame."""
import json,struct
from tools.graphics.window_host import WindowHost
VS=[0xfffe0200,0x0200001f,0x80000000,0x900f0000,0x02000001,0xc00f0000,0x90e40000,0x0000ffff]
def refused(f):
 try:f()
 except ValueError:return True
 return False
with WindowHost() as host:
 from tools.graphics.window_host import Client
 c=Client();c.request(1,640,480,b'Guest shader contract');c.request(6,640,480)
 data=struct.pack('<%dI'%len(VS),*VS)
 first=c.create_shader(data);second=c.create_shader(data);assert first and second and first!=second
 PS11=[0xffff0101,0x42,0xb00f0001,0x01,0x800f0001,0xb0e40001,0x05,0x800f0000,0x80e40001,0x90e40001,0xffff]
 legacy=c.create_shader(struct.pack('<%dI'%len(PS11),*PS11));assert legacy
 c.release_shader(legacy)
 c.release_shader(first)
 assert refused(lambda:c.create_shader(struct.pack('<2I',0xfffe0200,0xdeadbeef)))
 assert refused(lambda:c.create_shader(bytes(65540)))
 c.release_shader(second)
 rows=[e for e in host.events if e['op']=='shader_create']
 print(json.dumps(dict(passed=True,created=sum(1 for e in rows if e['success']),refused=sum(1 for e in rows if not e['success']))))
