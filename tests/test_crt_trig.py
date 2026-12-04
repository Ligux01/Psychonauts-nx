import json,os,subprocess,unittest,time
from pathlib import Path
from tools.contracts import crt_trig_contract as C
from tools.pipeline.arm64_audit import target_settings
ROOT=Path(__file__).resolve().parents[1]
class SampleTrigContracts(unittest.TestCase):
 def test_capture_extended_precision_and_exact_admission(self):
  self.assertEqual(C.CAPTURE['trig_cases'],'00000030')
  for i,bits in enumerate(C.BITS):
   k=str(i).zfill(3)
   for name in ('sin','cos'):
    result=int(C.CAPTURE[name+'_double_hi_'+k]+C.CAPTURE[name+'_double_lo_'+k],16);self.assertEqual(C.reference(name,C.extended(bits),0x27f),C.extended(result))
  with self.assertRaises(ValueError):C.reference('sin',C.extended(C.BITS[0]),0x37f)
  tan=int(C.CAPTURE['tan_double_hi']+C.CAPTURE['tan_double_lo'],16)
  self.assertEqual(C.reference('tan',C.extended(C.TAN_BITS),0x27f),C.extended(tan))
  for value,control in ((C.extended(C.BITS[0]),0x27f),(C.extended(C.TAN_BITS),0x37f)):
   with self.assertRaises(ValueError):C.reference('tan',value,control)
 def test_reached_angle_domains(self):
  # Original 0x682c10 wraps odd rows through 0x42e090; 0x4d4d90 adds +90.
  import struct
  from tools.contracts.crt_pow_hemisphere import CAPTURE
  def f32(value):return struct.unpack('<f',struct.pack('<f',value))[0]
  angles=[]
  for i in range(32):
   angle=i*11.25
   if i&1 and angle>180:angle-=360
   angles.append(angle)
  for i in range(16):
   power=struct.unpack('<f',bytes.fromhex(CAPTURE['hemi_result_'+str(i).zfill(3)])[::-1])[0]
   angles.append(f32(f32(f32(1-power)*90)+90))
  expected=[struct.unpack('<Q',struct.pack('<d',angle*0.017453292519943295))[0]for angle in angles]
  self.assertEqual(C.BITS,expected)
 def test_native_arm64_all_result_bits_and_negative_controls(self):
  out=ROOT/'build/fixtures/phase49/trig-contracts';out.mkdir(exist_ok=True);r=C.CAPTURE;config=C.config()+'\n'
  for name in ('sin','cos'):
   config+='#define CPP_'+name.upper()+'_DOUBLES '+','.join('0x'+r[name+'_double_hi_'+str(i).zfill(3)]+r[name+'_double_lo_'+str(i).zfill(3)]+'ull'for i in range(48))+'\n'
   config+='#define CPP_'+name.upper()+'_FLOATS '+','.join('0x'+r[name+'_result_'+str(i).zfill(3)]+'u'for i in range(48))+'\n'
  config+='#define CPP_TAN_DOUBLE 0x'+r['tan_double_hi']+r['tan_double_lo']+'ull\n#define CPP_TAN_FLOAT 0x'+r['tan_result']+'u\n'
  h=out/'config.h';h.write_text(config);records=[];start=time.monotonic()
  for target in(('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in('O0','O2'):
    b=out/(target+'-'+opt);cmd=[cc,*flags,'-'+opt,'-std=c11','-include',str(h),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/crt_trig_probe.c'),*ld,'-lm','-o',str(b)]
    p=subprocess.run(cmd,capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr);p=subprocess.run([*runner,str(b)],capture_output=True,text=True,timeout=15);self.assertEqual(p.returncode,0,p.stdout+p.stderr);records.append(dict(target=target,opt=opt,command=cmd))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=records),indent=2)+'\n')
