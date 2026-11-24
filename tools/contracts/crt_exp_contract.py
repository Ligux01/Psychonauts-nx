"""Captured reached VC90 _CIexp domain; runtime computes results with libm."""
import json,math,struct
from pathlib import Path
CAPTURE=json.loads((Path(__file__).resolve().parents[2]/'manifests/windows/crt_exp_windows_reference.json').read_text())['capture']
def extended(bits):
 x=struct.unpack('<f',struct.pack('<I',bits))[0]
 fraction,exponent=math.frexp(abs(x));return(int(fraction*2**64),(exponent-1+16383)|(0x8000 if x<0 else 0))
ROWS={extended(int(CAPTURE['input_'+str(i).zfill(3)],16)):i for i in range(256)}
def reference(value,control):
 if control!=0x27f or value not in ROWS:raise ValueError('Unadmitted x87 exponential argument/control')
 k=str(ROWS[value]).zfill(3)
 return(int(CAPTURE['extended_hi_'+k]+CAPTURE['extended_lo_'+k],16),int(CAPTURE['extended_se_'+k],16))
def config():
 bits=sorted({int(CAPTURE['input_'+str(i).zfill(3)],16)for i in range(256)})
 return '#define CPP_EXP_INPUTS '+','.join('0x%08xu'%b for b in bits)
