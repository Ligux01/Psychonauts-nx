"""Captured VC90 _CIpow domain: float32 gamma ramp, exponent exactly one."""
import json,struct,math
from pathlib import Path
CAPTURE=json.loads((Path(__file__).resolve().parents[2]/'manifests/windows/crt_pow_windows_reference.json').read_text())['capture']
BITS=tuple(int(CAPTURE['base_'+str(i).zfill(3)],16)for i in range(256))
def extended(bits):
 x=struct.unpack('<f',struct.pack('<I',bits))[0]
 if not x:return(0,0)
 fraction,exponent=math.frexp(x);return(int(fraction*2**64),exponent-1+16383)
INPUTS=frozenset(extended(b)for b in BITS)
def admitted(exponent,base,control):return control==0x27f and exponent==(0x8000000000000000,0x3fff)and base in INPUTS
def config():return '#define CPP_POW_ONE_INPUTS '+','.join('0x%08xu'%b for b in BITS)
