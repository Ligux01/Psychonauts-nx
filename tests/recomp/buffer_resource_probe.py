"""Authored72-byte native VBO upload/readback, not an original frame."""
import json
from tools.graphics.window_host import WindowHost,Client
with WindowHost()as host:
 c=Client();c.request(1,640,480,b'Vertex buffer contract');c.request(6,640,480);
 for size in (72,144,864,196608,65536,56000):
  h=c.request(21,size,0);assert c.upload_buffer(h,0,bytes((n*3)&255 for n in range(size)))==1;c.request(12,h)
 h=c.request(21,393216,2);assert c.upload_buffer(h,0,bytes((n*3)&255 for n in range(393216)))==1;c.request(12,h)
 h=c.request(21,194208,2);assert c.upload_buffer(h,0,bytes((n*3)&255 for n in range(194208)))==1;c.request(12,h)
 h=c.request(21,64736,2);assert c.upload_buffer(h,0,bytes((n*3)&255 for n in range(64736)))==1;c.request(12,h)
 h=c.request(21,98304,2);assert c.upload_buffer(h,0,bytes((n*3)&255 for n in range(98304)))==1;c.request(12,h)
 c.request(7);c.request(3);c.close()
assert host.error is None,host.error
rows=[r for r in host.events if r['op']=='buffer_upload'];assert [r['bytes']for r in rows]==[72,144,864,196608,65536,56000,393216,194208,64736,98304]
print(json.dumps(dict(passed=True,bytes=[72,144,864,196608,65536,56000,393216,194208,64736,98304],readback=True)))
