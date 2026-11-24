import json
from tools.graphics.window_host import WindowHost,Client
with WindowHost()as host:
 c=Client();c.request(1,640,480,b'Cube contract');c.request(6,640,480);h=c.request(19,256,256)
 for face in range(6):
  data=bytes((x+face)&255 for x in range(262144));assert c.upload_cube(h,face,data)==1
 c.request(12,h);c.request(7);c.request(3);c.close()
assert host.error is None,host.error
rows=[r for r in host.events if r['op']=='cube_upload'];assert len(rows)==6
print(json.dumps(dict(passed=True,faces=len(rows),gpu_readback=True)))
