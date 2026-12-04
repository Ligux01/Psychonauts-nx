"""Only the tangent/sqrt inputs reached by original projection geometry."""
import json,os,subprocess,unittest,time
from pathlib import Path
from tools.contracts import crt_projection_math as C
from tools.pipeline.arm64_audit import target_settings
ROOT=Path(__file__).resolve().parents[1]
class ProjectionMathContracts(unittest.TestCase):
 def test_windows_extended_precision_and_exact_admission(self):
  self.assertEqual(len(C.ROWS),155)
  for (name,value),k in C.ROWS.items():
   r=C.CAPTURE;bits=int(r['projection_double_hi_'+k]+r['projection_double_lo_'+k],16)
   self.assertEqual(C.reference(name,value,0x27f),C.extended(bits))
   with self.assertRaises(ValueError):C.reference(name,value,0x37f)
  for name in ('tan','sqrt'):
   with self.assertRaises(ValueError):C.reference(name,C.extended(0x4045000000000000),0x27f)
 def test_native_arm64_result_bits_stack_and_negative_controls(self):
  out=ROOT/'build/fixtures/phase49/projection-contracts';out.mkdir(exist_ok=True);records=[];start=time.monotonic();r=C.CAPTURE;rows=[]
  for (name,value),k in C.ROWS.items():
   bits=int(r['projection_input_hi_'+k]+r['projection_input_lo_'+k],16);result=int(r['projection_double_hi_'+k]+r['projection_double_lo_'+k],16);single=int(r['projection_float_'+k],16)
   rows.append('{%du,0x%016xull,0x%016xull,0x%08xu}'%(name=='sqrt',bits,result,single))
  config=out/'config.h';config.write_text(C.config()+'\n#define CPP_PROJECTION_CASES '+','.join(rows)+'\n')
  for target in (('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in ('O0','O2'):
    binary=out/(target+'-'+opt);cmd=[cc,*flags,'-'+opt,'-std=c11','-fno-fast-math','-ffp-contract=off','-include',str(config),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/crt_projection_probe.c'),*ld,'-lm','-o',str(binary)]
    v=subprocess.run(cmd,capture_output=True,text=True);self.assertEqual(v.returncode,0,v.stderr);v=subprocess.run([*runner,str(binary)],capture_output=True,text=True,timeout=15);self.assertEqual(v.returncode,0,v.stdout+v.stderr);records.append(dict(target=target,opt=opt,command=cmd))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=records),indent=2)+'\n')
