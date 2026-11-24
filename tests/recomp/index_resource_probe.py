"""Authored index storage/upload/readback and teardown; not an original frame."""
import json
from tools.graphics.window_host import WindowHost,Client
with WindowHost()as host:
 c=Client();c.request(1,640,480,b'Index storage contract');c.request(6,640,480)
 handle=c.request(21,26208,1);data=bytes((n*7)&255 for n in range(26208));assert c.upload_buffer(handle,0,data)==1;c.request(12,handle)
 c.request(7);c.request(3);c.close()
assert host.error is None,host.error
rows=[r for r in host.events if r['op']=='buffer_upload'];assert len(rows)==1 and rows[0]['bytes']==26208 and rows[0]['readback_verified']
print(json.dumps(dict(passed=True,bytes=26208,readback=True)))
