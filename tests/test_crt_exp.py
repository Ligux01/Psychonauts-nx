import json,os,struct,subprocess,unittest,time
from pathlib import Path
from tools.contracts import crt_exp_contract as C
from tools.pipeline.arm64_audit import target_settings
ROOT=Path(__file__).resolve().parents[1]
class FiniteExpContracts(unittest.TestCase):
 def test_native_windows_x87_reference_and_rejection(self):
  r=C.CAPTURE;self.assertEqual(r['finite_exp_cases'],'00000100');self.assertEqual(r['cw_before'],r['cw_after']);self.assertEqual(r['canary_bits'],'3F800000')
  self.assertEqual((int(r['status_before'],16)>>11&7,int(r['status_after'],16)>>11&7),(6,6))
  for i in range(256):
   k=str(i).zfill(3);bits=int(r['double_hi_'+k]+r['double_lo_'+k],16)
   mant=((bits&((1<<52)-1))|(1<<52))<<11;exponent=((bits>>52)&2047)-1023+16383
   self.assertEqual(C.reference(C.extended(int(r['input_'+k],16)),0x27f),(mant,exponent))
  for value,cw in [((0,0),0x27f),((0,0x8000),0x27f),(next(iter(C.ROWS)),0x37f)]:
   with self.assertRaises(ValueError):C.reference(value,cw)
 def test_native_arm64_exact_results_stack_and_negative_controls(self):
  out=ROOT/'build/fixtures/phase48/exp-contracts';out.mkdir(parents=True,exist_ok=True);r=C.CAPTURE
  rows=[str(i).zfill(3)for i in range(256)];config=C.config()+'\n'
  for name,values in [('INPUTS',[r['input_'+k]for k in rows]),('FLOATS',[r['result_'+k]for k in rows]),('DOUBLES',[r['double_hi_'+k]+r['double_lo_'+k]for k in rows])]:config+='#define CPP_TEST_'+name+' '+','.join('0x'+v+('ull'if name=='DOUBLES'else'u')for v in values)+'\n'
  header=out/'config.h';header.write_text(config);records=[];start=time.monotonic()
  for target in(('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in ('O0','O2'):
    binary=out/(target+'-'+opt);command=[cc,*flags,'-'+opt,'-std=c11','-Wall','-Wextra','-Werror','-include',str(header),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/crt_exp_probe.c'),*ld,'-lm','-o',str(binary)]
    p=subprocess.run(command,capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr);p=subprocess.run([*runner,str(binary)],capture_output=True,text=True,timeout=15);self.assertEqual(p.returncode,0,p.stdout+p.stderr);records.append(dict(target=target,opt=opt,command=command))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=records),indent=2)+'\n')
