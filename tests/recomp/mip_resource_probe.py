"""Authored full-chain upload/readback on the shared native core, no game frame."""
import json
from tools.graphics.window_host import WindowHost,Client
with WindowHost()as host:
 c=Client();c.request(1,640,480,b'Native mip contract');c.request(6,640,480);
 for size,count in ((64,7),(256,9)):
  handle=c.request(17,size,size)
  for level in range(count):
   width=max(1,size>>level);data=bytes((x+y+level)&255 for y in range(width)for x in range(width));assert c.upload(handle,level,data)==1
  c.request(12,handle)
 c.request(7);c.request(3);c.close()
assert host.error is None,host.error
rows=[r for r in host.events if r['op']=='texture_upload'];assert [r['bytes']for r in rows]==[4096,1024,256,64,16,4,1,65536,16384,4096,1024,256,64,16,4,1]
print(json.dumps(dict(passed=True,levels=len(rows),bytes=[r['bytes']for r in rows])))
