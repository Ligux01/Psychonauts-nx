"""Independent VC90 capture for the reached j/16 **1.5 sample-generator domain."""
import json
from pathlib import Path
from tools.contracts.crt_pow_contract import extended
CAPTURE=json.loads((Path(__file__).resolve().parents[2]/'manifests/windows/crt_pow_hemisphere_windows_reference.json').read_text())['capture']
ROWS={extended(int(CAPTURE['hemi_base_'+str(i).zfill(3)],16)):i for i in range(16)}
def reference(exponent,base,control):
 if control!=0x27f or exponent!=(0xc000000000000000,0x3fff)or base not in ROWS:raise ValueError('Unadmitted hemisphere power arguments/control')
 k=str(ROWS[base]).zfill(3);return(int(CAPTURE['hemi_extended_hi_'+k]+CAPTURE['hemi_extended_lo_'+k],16),int(CAPTURE['hemi_extended_se_'+k],16))
def config():return '#define CPP_POW_HEMI_INPUTS '+','.join('0x'+CAPTURE['hemi_base_'+str(i).zfill(3)]+'u'for i in range(16))
