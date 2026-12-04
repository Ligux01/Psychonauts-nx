"""Authored ISA checks for the reached16MiB diagnostic heap and its guards."""
import os,re,unittest
from pathlib import Path
from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K;from tools.validation import validate_recomp as V
from tools.pipeline import prepare_executable as A;from tools.validation import validate_sh2_backend as S;from tools.validation import validate_sh2_calls as C
from tools.pipeline.arm64_audit import binary_name,target_settings
BUILD=V.ROOT/'build/fixtures/phase49/heap16-fixture'
class ExpandedHeapFixture(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  BUILD.mkdir(exist_ok=True);code=bytes.fromhex('89 10 8b 00 c3');V.write_synthetic_pe(code,BUILD/'fixture.exe');A.prepare_file(BUILD/'fixture.exe',BUILD/'fixture.xbe')
  cls.process=P.with_heap(P.with_crt(P.with_thread(P.layout((BUILD/'fixture.exe').read_bytes()))),size=16<<20)
  _,xbe=A.configure(BUILD/'fixture.xbe');_,backend=S.load_backend();db={V.CODE:dict(start=hex(V.CODE),_addr=V.CODE,size=len(code),end=V.CODE+len(code),name='heap_access')};ft=S.make_translator(xbe.raw_data,db,trace_functions=set(db));body=ft.translate_function(V.CODE,db[V.CODE]);assert body and not ft.lifter.unimplemented
  bodies=[(V.CODE,re.search(r'void\s+(\w+)\(void\)',body)[1],body)];cls.targets=['native']+(['aarch64']if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else[])
  for target in cls.targets:
   dest=BUILD/target;dest.mkdir(exist_ok=True);P.write_config(cls.process,dest,imports={});config='#define SH2_PROCESS_FIXTURE 1\n#define SH2_THREAD_FIXTURE 1\n#define CALLER_DIRECT 0x10000u\n#define CALLER_INDIRECT 0u\n#define CALLEE_CDECL 0u\n#define CALLEE_STDCALL 0u\n#define EXPECTED_DEPTH 1\n#define EXPECTED_CALLEE_ENTRIES 0\n#define CODE_LO 0x10000u\n#define CODE_HI 0x10005u\n';C.compile_group(bodies,backend,dest,config,target=target)
 def vector(self,address):
  regs=[address,0x11111111,0xa5123456,0x33333333,K.ESP,0x55555555,0x66666666,0x77777777];return(regs,0x202,0x27f,P.initialize(self.process,regs,bytes(K.STACK_SIZE),{}))
 def original(self,v):
  from unicorn import UcError,x86_const as X
  u,ids=P.unicorn_process(self.process,v,{})
  try:u.emu_start(V.CODE,K.RETURN,count=30,timeout=1000000)
  except UcError:return {'error':True}
  return dict(registers=[u.reg_read(reg)for reg in ids],df=(u.reg_read(X.UC_X86_REG_EFLAGS)>>10)&1,memory=P.unicorn_snapshot(u,self.process,len(v[3])))
 def test_original_isa_accesses_both_halves_and_last_word_all_hosts_modes(self):
  for offset in ((8<<20)-4,8<<20,(16<<20)-4):
   v=self.vector(self.process['heap']+offset);original=self.original(v);self.assertNotIn('error',original)
   for target in self.targets:
    for opt in ('O0','O2'):
     for flat in (False,True):
      env=dict(os.environ);env.pop('PSYCHONAUTS_TEST_FLAT',None)
      if flat:env['PSYCHONAUTS_TEST_FLAT']='1'
      n=S.native(BUILD/target/binary_name(opt,target),v,V.CODE,extra_words=45,input_words=[0]*8,runner=target_settings(target)[3],env=env,timeout=10);self.assertNotIn('error',n)
      for field in ('registers','df','memory'):self.assertEqual(n[field],original[field],str((offset,target,opt,flat,field)))
 def test_both_heap_guards_fault_in_original_and_native(self):
  for address in (self.process['heap']-4,self.process['heap']+self.process['heap_size']):
   v=self.vector(address);self.assertIn('error',self.original(v))
   for target in self.targets:
    for opt in ('O0','O2'):
     n=S.native(BUILD/target/binary_name(opt,target),v,V.CODE,extra_words=45,input_words=[0]*8,runner=target_settings(target)[3],timeout=10);self.assertIn('error',n)
