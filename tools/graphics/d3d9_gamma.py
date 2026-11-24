"""Reached void setter with unadvertised fullscreen-gamma capability.

Native Windows NULLREF capture establishes no effect in this case. This is not
a calibrated gamma backend and must never admit the capability-enabled path.
"""
import struct
def ignore_unsupported(registry,args,token,read,access,caps):
 device,swapchain,flags,ramp=args
 registry.validate(device,'IDirect3DDevice9',21,token,read)
 if struct.unpack_from('<I',caps,12)[0]&0x20000:raise ValueError('Gamma capability requires actual backend implementation')
 if swapchain or flags!=1 or not access(ramp,1536,1):raise ValueError('Unadmitted gamma arguments')
 # No HRESULT, output, state mutation or GL/display operation.
