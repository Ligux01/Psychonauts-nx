"""Reached D3D9 device creation, existing COM registry, no rendering shortcuts."""
import json,struct
from pathlib import Path
METHODS=json.loads((Path(__file__).resolve().parents[2]/'manifests/windows/d3d9_device_methods.json').read_text())
PRESENT=(640,480,21,0,0,0,2,0,0,1,75,0,60,0)
def create(registry,args,token,read,write,access,allocate,host,caps):
 registry.validate(args[0],'IDirect3D9',16,token,read)
 if not access(args[5],56,3)or not access(args[6],4,3):raise ValueError('Invalid device output/presentation pointer; NULL output has no captured HRESULT')
 if args[2:4]!=[1,0x10001]or struct.unpack('<14I',read(args[5],56))!=PRESENT:raise ValueError('Unadmitted device type/window/presentation')
 if (args[1],args[4])in((0xffffffff,0x46),(0,0),(0,0x66)):write(args[6],bytes(4));return 0x8876086c
 if not struct.unpack_from('<I',caps,0x1c)[0]&0x10000:raise ValueError('Hardware VP contradicts caps')
 if args[1:5]!=[0,1,0x10001,0x46]or struct.unpack('<14I',read(args[5],56))!=PRESENT:raise ValueError('Unadmitted CreateDevice inputs')
 if len(registry.issued)>=registry.limit:raise ValueError('COM device budget')
 if registry.issued[args[0]].get('active_device'):raise ValueError('Additional device not admitted')
 if registry.issued[args[0]]['references']==0xffffffff:raise ValueError('Parent COM reference overflow')
 host.request(6,640,480) # Actual context + complete FBO + unmodified SH2 FFP proof.
 try:device=registry.issue('IDirect3DDevice9',write,allocate)
 except BaseException:host.request(7);raise
 parent=registry.issued[args[0]];parent['references']+=1;parent['active_device']=device
 def release():host.request(7);parent['references']-=1;parent.pop('active_device',None)
 registry.issued[device].update(parent=args[0],on_final_release=release)
 write(args[5]+12,struct.pack('<I',1));write(args[6],struct.pack('<I',device));return 0
