import json,os,struct,subprocess,unittest
from pathlib import Path
from tools.contracts import crt_pow_contract as C
from tools.pipeline.arm64_audit import target_settings
ROOT=Path(__file__).resolve().parents[1]
class PowerOneContracts(unittest.TestCase):
 def test_windows_extended_results_and_x87_abi(self):
  d=C.CAPTURE;self.assertEqual(d['extended_identity_cases'],'00000100');self.assertEqual(d['cw_before'],d['cw_after']);self.assertEqual((int(d['status_before'],16)>>11&7,int(d['status_after'],16)>>11&7),(5,6));self.assertEqual(d['canary_bits'],'3F800000')
  for n in range(256):
   key=str(n).zfill(3);self.assertEqual(d['base_'+key],d['result_'+key]);self.assertEqual(struct.unpack('<f',struct.pack('<I',C.BITS[n]))[0],n/256.)
 def test_reference_admission_and_fail_closed_states(self):
  one=(0x8000000000000000,0x3fff)
  for bits in C.BITS:self.assertTrue(C.admitted(one,C.extended(bits),0x27f))
  for exponent,base,cw in[(one,(0,0x8000),0x27f),((0x8000000000000000,0x4000),(0,0),0x27f),(one,(1,0),0x27f),(one,(0,0),0x37f)]:self.assertFalse(C.admitted(exponent,base,cw))
 def test_native_arm64_exact_stack_effects_and_negative_controls(self):
  out=ROOT/'build/fixtures/phase37/contracts';out.mkdir(parents=True,exist_ok=True);config=out/'pow.h';config.write_text(C.config()+'\n');rows=[]
  for target in(('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in('O0','O2'):
    binary=out/(target+'-'+opt);cmd=[cc,*flags,'-'+opt,'-std=c11','-include',str(config),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/crt_pow_probe.c'),*ld,'-o',str(binary)];p=subprocess.run(cmd,capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr);p=subprocess.run([*runner,str(binary)],capture_output=True,text=True,timeout=10);self.assertEqual(p.returncode,0,p.stderr);rows.append(dict(target=target,opt=opt,cases=2048))
  (out/'result.json').write_text(json.dumps(rows,indent=2)+'\n')
