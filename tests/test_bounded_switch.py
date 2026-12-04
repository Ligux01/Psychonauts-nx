"""Reached ESP-slot switch: guard/table proof and actual x86/native semantics."""
import os,re,struct,unittest
from pathlib import Path
from unittest.mock import patch
from tools.pipeline import bounded_switch as B;from tools.validation import validate_recomp as V;from tools.validation import validate_real_function as R
from tools.validation import validate_sh2_backend as S;from tools.validation import validate_sh2_calls as C;from tools.pipeline import prepare_executable as A;from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K
from tools.pipeline.arm64_audit import binary_name,target_settings
BUILD=V.ROOT/'build/fixtures/phase49/esp-switch'
def authored():
 code=bytearray(bytes.fromhex('55 89e5 83e4f0 83ec10 8b4508 89442408'));cmp_at=len(code);code+=bytes.fromhex('837c240805 0f87')+bytes(4);ja_fix=len(code)-4;mov_at=len(code);code+=bytes.fromhex('8b4c2408 ff248d');table_fix=len(code);code+=bytes(4);jump_at=table_fix-3;targets=[];fix=[]
 for i in range(6):
  targets.append(V.CODE+len(code));code+=b'\xb8'+struct.pack('<I',0xa010+i)+b'\xe9'+bytes(4);fix.append(len(code)-4)
 default=V.CODE+len(code);code+=b'\xb8'+struct.pack('<I',0xdead1234);epilogue=V.CODE+len(code);code+=bytes.fromhex('89ec 5d 89ea c3');size=len(code)
 struct.pack_into('<i',code,ja_fix,default-(V.CODE+ja_fix+4))
 for p in fix:struct.pack_into('<i',code,p,epilogue-(V.CODE+p+4))
 while len(code)%4:code.append(0)
 table=V.CODE+len(code);struct.pack_into('<I',code,table_fix,table);code+=struct.pack('<6I',*targets)
 return bytes(code),size,dict(cmp=cmp_at,mov=mov_at,jump=jump_at,table=table,targets=targets)
class EspBoundedSwitch(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  import pefile,capstone
  BUILD.mkdir(exist_ok=True);cls.raw,cls.size,cls.positions=authored();V.write_synthetic_pe(cls.raw,BUILD/'fixture.exe');A.prepare_file(BUILD/'fixture.exe',BUILD/'fixture.xbe');cls.pe=pefile.PE(data=(BUILD/'fixture.exe').read_bytes());cls.md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);cls.md.detail=True;cls.ins=list(cls.md.disasm(cls.raw[:cls.size],V.CODE));cls.tables=B.recover(cls.ins,cls.pe,BUILD/'fixture.xbe')
  cls.process=P.with_thread(P.layout((BUILD/'fixture.exe').read_bytes()));_,xbe=A.configure(BUILD/'fixture.xbe');_,backend=S.load_backend();db={V.CODE:dict(start=hex(V.CODE),_addr=V.CODE,size=cls.size,end=V.CODE+cls.size,name='stack_switch')};ft=S.make_translator(xbe.raw_data,db,trace_functions=set(db));body=ft.translate_function(V.CODE,db[V.CODE]);assert body and not ft.lifter.unimplemented
  bodies=[(V.CODE,re.search(r'void\s+(\w+)\(void\)',body)[1],body)];cls.targets=['native']+(['aarch64']if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else[])
  for target in cls.targets:
   dest=BUILD/target;dest.mkdir(exist_ok=True);P.write_config(cls.process,dest,imports={});config='#define SH2_PROCESS_FIXTURE 1\n#define SH2_THREAD_FIXTURE 1\n#define CALLER_DIRECT 0x10000u\n#define CALLER_INDIRECT 0u\n#define CALLEE_CDECL 0u\n#define CALLEE_STDCALL 0u\n#define EXPECTED_DEPTH 1\n#define EXPECTED_CALLEE_ENTRIES 0\n#define CODE_LO 0x10000u\n#define CODE_HI 0x%xu\n'%(V.CODE+cls.size);C.compile_group(bodies,backend,dest,config,target=target)
 @classmethod
 def tearDownClass(cls):cls.pe.close()
 def test_all_arms_default_unsigned_and_aligned_frame_all_hosts_modes(self):
  from unicorn import x86_const as X
  for selector in (*range(6),6,255,0xffffffff):
   regs=[0x11111111,0x22222222,0x33333333,0x44444444,K.ESP,0x55555555,0x66666666,0x77777777];memory=bytearray(P.initialize(self.process,regs,bytes(K.STACK_SIZE),{}));P.write32(self.process,memory,K.ESP+4,selector);v=(regs,0x202,0x27f,bytes(memory));u,ids=P.unicorn_process(self.process,v,{});u.emu_start(V.CODE,K.RETURN,count=100);original=dict(registers=[u.reg_read(r)for r in ids],df=(u.reg_read(X.UC_X86_REG_EFLAGS)>>10)&1,memory=P.unicorn_snapshot(u,self.process,len(v[3])));self.assertEqual(original['registers'][0],0xa010+selector if selector<6 else 0xdead1234)
   for target in self.targets:
    for opt in ('O0','O2'):
     for flat in (False,True):
      env=dict(os.environ);env.pop('PSYCHONAUTS_TEST_FLAT',None)
      if flat:env['PSYCHONAUTS_TEST_FLAT']='1'
      n=S.native(BUILD/target/binary_name(opt,target),v,V.CODE,extra_words=45,input_words=[0]*8,runner=target_settings(target)[3],env=env);self.assertNotIn('error',n)
      # SH2 exports a published frame bridge in slot5, not the architectural
      # local EBP. MOV EDX,EBP after POP independently witnesses its restoration.
      for index in (0,1,2,3,4,6,7):self.assertEqual(n['registers'][index],original['registers'][index],str((selector,target,opt,flat,index)))
      self.assertEqual(original['registers'][5],regs[5]);self.assertEqual(n['registers'][2],original['registers'][5]);self.assertEqual(n['registers'][5],K.ESP-4)
      for field in ('df','memory'):self.assertEqual(n[field],original[field],str((selector,target,opt,flat,field)))
 def test_mismatched_stack_slot_signed_guard_and_bypass_reject(self):
  bad=[];raw=bytearray(self.raw[:self.size]);raw[self.positions['mov']+3]=12;bad.append(bytes(raw));raw=bytearray(self.raw[:self.size]);raw[self.positions['cmp']+6]=0x84;bad.append(bytes(raw));raw=bytearray(self.raw[:self.size]);arm=self.positions['targets'][0]-V.CODE;raw[arm:arm+5]=b'\xe9'+struct.pack('<i',self.positions['mov']-arm-5);bad.append(bytes(raw))
  for raw in bad:
   with self.subTest(raw=raw[:8].hex()),self.assertRaises(ValueError):B.recover(list(self.md.disasm(raw,V.CODE)),self.pe,BUILD/'fixture.xbe')
 def test_writable_table_rejects_and_real_camera_table_is_bounded(self):
  row=next(iter(self.tables.values()));self.assertEqual(row['targets'],self.positions['targets']);section=self.pe.sections[0];old=section.Characteristics;section.Characteristics|=0x80000000
  try:
   with self.assertRaises(ValueError):B.recover(self.ins,self.pe,BUILD/'fixture.xbe')
  finally:section.Characteristics=old
  import pefile
  pe=pefile.PE(data=R.verify_input());A.prepare_file(R.EXE,BUILD/'original.xbe')
  try:
   seq=list(self.md.disasm(pe.get_data(0x4caef0-pe.OPTIONAL_HEADER.ImageBase,10169),0x4caef0));tables=B.recover(seq,pe,BUILD/'original.xbe');self.assertEqual(set(tables),{0x4cbb78});self.assertEqual(len(tables[0x4cbb78]['targets']),6);self.assertEqual(tables[0x4cbb78]['table'],0x4cd6ac)
  finally:pe.close()
