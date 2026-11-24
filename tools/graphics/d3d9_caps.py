"""Conservative FFP-only policy: no unverified programmable shader model.

Caps caller uses EBP-0x588, NOT the Phase32 static report's EBP-0x580.
Unlisted fields are unadvertised. D3D8's nominal vs/ps1.1 headers do not prove
complete opcode coverage (translate_ps and translate_vs explicitly reject ops).
"""
import struct
SIZE=304
MODE=(640,480,60,22)  # Virtual target, X8R8G8B8; not physical monitor enumeration.
# Field: offset, value, original read site, backend implementation evidence.
SPEC={
 'MaxTextureBlendStages':(0x94,8,0x67d472,'d3d8.h MAX_STAGES=8; d3d8_shader.c fixed-function stage loop'),
 'MaxSimultaneousTextures':(0x98,4,0x67d481,'d3d8_shader.c tex0..tex7 and fixed-function stage sampling; conservative four'),
 'NumSimultaneousRTs':(0xf0,1,0x67d463,'d3d8_res.c res_bind_targets single color attachment; no MRT advertised'),
}
CORE2='sm2-core-desktop-v1'
# Shader processor contract for the desktop diagnostic backend. These are SDK
# minima and actual compiler limits, not reference-machine hardware properties.
CORE2_SPEC={
 'VertexShaderVersion':(0xc4,0xfffe0200), 'MaxVertexShaderConst':(0xc8,256),
 'PixelShaderVersion':(0xcc,0xffff0200),
 'VS20NumTemps':(0x100,12), 'VS20StaticFlowControlDepth':(0x104,1),
 'PS20NumTemps':(0x110,12), 'PS20NumInstructionSlots':(0x118,96),
}
def caps_bytes(hardware_vp=False,shader_profile=None):
 if shader_profile not in(None,CORE2):raise ValueError('Unknown shader capability profile')
 out=bytearray(SIZE)
 for offset,value,_,_ in SPEC.values():struct.pack_into('<I',out,offset,value)
 if hardware_vp:struct.pack_into("<I",out,0x1c,0x10000) # Approved reached HW-VP consumption, SH2 FFP validated.
 if shader_profile:
  for offset,value in CORE2_SPEC.values():struct.pack_into('<I',out,offset,value)
 return bytes(out)
def c_config(hardware_vp=False,shader_profile=None):
 return (['#if defined(__SWITCH__) && !defined(PSYCH_D3D9_NATIVE)','#error SM2 core diagnostic profile has no Horizon graphics validation','#endif']if shader_profile else[])+['#define SH2_D3D9_CAPS 1','#define CPP_D3D9_MODE_WORDS '+','.join(str(v)+'u'for v in MODE),'#define CPP_D3D9_CAPS_WORDS '+','.join('0x%xu'%v for v in struct.unpack('<76I',caps_bytes(hardware_vp,shader_profile)))]
