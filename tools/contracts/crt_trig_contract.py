"""Reached finite VC90 radians; native bridge computes sin/cos with libm."""
import json,math,os,struct
from pathlib import Path
CAPTURE=json.loads((Path(__file__).resolve().parents[2]/'manifests/windows/crt_trig_windows_reference.json').read_text())['capture']
def extended(bits):
 sign=0x8000 if bits>>63 else 0;exponent=(bits>>52)&2047;fraction=bits&((1<<52)-1)
 if not exponent:
  if fraction:raise ValueError('Subnormal outside captured domain')
  return(0,sign)
 if exponent==2047:raise ValueError('Non-finite outside captured domain')
 return((fraction|(1<<52))<<11,(exponent-1023+16383)|sign)
BITS=[int(CAPTURE['trig_input_hi_'+str(i).zfill(3)]+CAPTURE['trig_input_lo_'+str(i).zfill(3)],16)for i in range(48)]
ROWS={extended(v):i for i,v in enumerate(BITS)}
_EXTRA=Path(__file__).resolve().parents[2]/'manifests/windows/crt_trig_extra_windows_reference.json'
EXTRA=[(int(r['input'],16),int(r['sin'],16),int(r['cos'],16))for r in json.loads(_EXTRA.read_text())['rows']]if _EXTRA.exists()else[]
EXTRA_ROWS={extended(row[0]):row for row in EXTRA}
TAN_BITS=struct.unpack('<Q',struct.pack('<d',struct.unpack('<f',struct.pack('<I',int(CAPTURE['tan_input_float'],16)))[0]))[0]
def double_bits(value):
 # Finite +-0 or normal doubles held in x87 form; anything else is outside the libm domain.
 mantissa,sign_exponent=value;sign=sign_exponent>>15;exponent=sign_exponent&0x7fff
 if not mantissa and not exponent:return sign<<63
 if not mantissa>>63 or mantissa&0x7ff or not 0<exponent-16383+1023<2047:return None
 return sign<<63|(exponent-16383+1023)<<52|(mantissa>>11)&((1<<52)-1)
def reference(name,value,control,general=False):
 if name=='tan':
  if control!=0x27f or value!=extended(TAN_BITS):raise ValueError('Unadmitted tangent input/control')
  return(int(CAPTURE['tan_extended_hi']+CAPTURE['tan_extended_lo'],16),int(CAPTURE['tan_extended_se'],16))
 if name in('sin','cos')and control==0x27f and value in EXTRA_ROWS:return extended(EXTRA_ROWS[value][1 if name=='sin'else 2])
 if general and name in('sin','cos')and control==0x27f and value not in ROWS:
  # Accepted by the project owner: host libm differs from msvcr90 by 1 ULP on about 0.2% of inputs.
  bits=double_bits(value)
  if bits is None:raise ValueError('Unadmitted trig input')
  x=struct.unpack('<d',struct.pack('<Q',bits))[0]
  return extended(struct.unpack('<Q',struct.pack('<d',(math.sin if name=='sin'else math.cos)(x)))[0])
 if name not in('sin','cos')or control!=0x27f or value not in ROWS:raise ValueError('Unadmitted trig input/control')
 k=str(ROWS[value]).zfill(3);return(int(CAPTURE[name+'_extended_hi_'+k]+CAPTURE[name+'_extended_lo_'+k],16),int(CAPTURE[name+'_extended_se_'+k],16))
def config():return '#define CPP_TRIG_INPUTS '+','.join('0x%016xull'%b for b in BITS)+'\n#define CPP_TAN_INPUT 0x%016xull'%TAN_BITS+'\n#define CPP_TRIG_EXTRA_COUNT %du\n#define CPP_TRIG_EXTRA_ROWS '%len(EXTRA)+(','.join('{0x%016xull,0x%016xull,0x%016xull}'%row for row in sorted(EXTRA))or'{0,0,0}')+('\n#define SH2_TRIG_DISCOVERY 1' if os.environ.get('PSYCHONAUTS_TRIG_DISCOVERY_BUILD')=='1' else '')
