"""Reached D3D9 factory; shared issued COM interfaces, no device/caps claims."""
IID=bytes.fromhex('cacbbd81d4646d42ae8dad0147f4275c')
METHODS={3:('RegisterSoftwareDevice',2),4:('GetAdapterCount',1),5:('GetAdapterIdentifier',4),6:('GetAdapterModeCount',3),7:('EnumAdapterModes',5),8:('GetAdapterDisplayMode',3),9:('CheckDeviceType',6),10:('CheckDeviceFormat',7),11:('CheckDeviceMultiSampleType',7),12:('CheckDepthStencilMatch',6),13:('CheckDeviceFormatConversion',5),14:('GetDeviceCaps',4),15:('GetAdapterMonitor',2),16:('CreateDevice',7)}
def factory(registry,version,write,allocate):
 if version in(0,33):return 0
 if version not in(31,32):raise ValueError('unverified D3D9 SDK version')
 return registry.issue('IDirect3D9',write,allocate)

IDENTITY_GUID=bytes.fromhex('81344ed44736c5508bd0876f468f8a67')
def identifier_bytes():
 out=bytearray(1100)
 for offset,value in((0,b'psychonauts-nx-d3d9'),(512,b'Psychonauts-NX SDL/OpenGL compatibility adapter'),(1024,b'PSYNX0')):out[offset:offset+len(value)]=value
 out[1080:1096]=IDENTITY_GUID;return bytes(out)
def identifier(registry,args,token,read,write,access):
 registry.validate(args[0],'IDirect3D9',5,token,read)
 if args[2]or not access(args[3],1100,3):raise ValueError('unadmitted adapter flags/output')
 if args[1]==0xffffffff:return 0x8876086c
 if args[1]!=0:raise ValueError('unverified adapter index')
 write(args[3],identifier_bytes());return 0
