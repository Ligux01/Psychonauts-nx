"""Finite reached projection math, independently captured with native VC90."""
import json
from pathlib import Path
from tools.contracts.crt_trig_contract import extended
CAPTURE=json.loads((Path(__file__).resolve().parents[2]/'manifests/windows/crt_projection_math_windows_reference.json').read_text())['capture']
ROWS={};INPUTS={'tan':[],'sqrt':[]}
for i in range(int(CAPTURE['projection_cases'],16)):
 k=str(i).zfill(3);name='sqrt'if int(CAPTURE['projection_kind_'+k],16)else'tan'
 bits=int(CAPTURE['projection_input_hi_'+k]+CAPTURE['projection_input_lo_'+k],16)
 ROWS[name,extended(bits)]=k;INPUTS[name].append(bits)
def reference(name,value,control):
 if control!=0x27f or (name,value)not in ROWS:raise ValueError('Unadmitted projection input/control')
 k=ROWS[name,value]
 return(int(CAPTURE['projection_extended_hi_'+k]+CAPTURE['projection_extended_lo_'+k],16),int(CAPTURE['projection_extended_se_'+k],16))
def config():
 return '\n'.join('#define CPP_PROJECTION_'+name.upper()+'_INPUTS '+','.join('0x%016xull'%b for b in INPUTS[name])for name in ('tan','sqrt'))
