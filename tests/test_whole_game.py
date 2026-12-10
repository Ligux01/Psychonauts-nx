import json,os,struct,subprocess,unittest
from pathlib import Path
from tools.validation import validate_recomp as V;from tools.validation import validate_sh2_backend as S;from tools.validation import validate_sh2_calls as C
from tools.pipeline.regenerate_game import validate_range,Rejected,destination,RecordedMetadata
class WholeGameBoundaries(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.out=V.ROOT/'build/test-work/whole-game-tests';cls.out.mkdir(exist_ok=True)
 def check(self,raw):
  import pefile
  f=self.out/'boundary.exe';V.write_synthetic_pe(raw,f);pe=pefile.PE(str(f));a=pe.OPTIONAL_HEADER.ImageBase+pe.OPTIONAL_HEADER.AddressOfEntryPoint
  try:return validate_range(pe,a,len(raw),{a},self.out/'unused.xbe')
  finally:pe.close()
 def test_complete_closed_function_and_ret_cleanup(self):
  r=self.check(bytes.fromhex('31c0c20800'));self.assertEqual(r['ret_pop'],[8]);self.assertEqual(r['instructions'],2)
 def test_embedded_traps_branch_interiors_and_fallthrough_are_rejected(self):
  for raw in ('eb02ccccc3','eb0131c0c3','9090','0f'):
   with self.subTest(raw=raw),self.assertRaises(Rejected):self.check(bytes.fromhex(raw))
 def test_unresolved_direct_call_is_dependency_not_invented_callee(self):
  r=self.check(bytes.fromhex('e810000000c3'));self.assertEqual(len(r['calls']),1)
 def test_post_body_register_switch_must_respect_bounds_and_guard(self):
  import pefile
  a=V.CODE
  # cmp eax,1; ja default; jmp [eax*4+table]; arm0: ret; default: ret
  code=bytes.fromhex('83f8017708ff2485')+struct.pack('<I',a+14)+b'\xc3\xc3'
  f=self.out/'post-body-switch.exe'
  for target,valid in ((a+12,True),(a+5,False),(a+14,False),(a+13+0x1000,False)):
   with self.subTest(target=target):
    V.write_synthetic_pe(code+struct.pack('<2I',target,a+13),f)
    with pefile.PE(str(f)) as pe:
     if valid:
      row=validate_range(pe,a,len(code),{a},self.out/'unused.xbe',quarantine=True)
      self.assertTrue(row['post_body_switches'])
      self.assertEqual(row['closed_switches'][a+5]['targets'],[a+12,a+13])
     else:
      with self.assertRaises(Rejected):
       validate_range(pe,a,len(code),{a},self.out/'unused.xbe',quarantine=True)
 def test_code_immediates_anchor_only_padded_frame_prologues_of_verified_candidates(self):
  import pefile
  from tools.pipeline.regenerate_game import code_immediates
  f=self.out/'immediates.exe';V.write_synthetic_pe(b'\xc3',f);pe=pefile.PE(str(f));a=pe.OPTIONAL_HEADER.ImageBase+pe.OPTIONAL_HEADER.AddressOfEntryPoint;pe.close()
  # +0 push F1; +5 push F2; +10 mov eax,F3; +15 push F4; +20 call F1; +25 ret; padding;
  # F1 (+32) padded frame prologue; F2 (+48) no prologue; F3 (+64) prologue after `mov edi,edi`;
  # F4 (+80) prologue not preceded by padding or a return.
  p=lambda v:struct.pack('<I',v);F1,F2,F3,F4=a+32,a+48,a+64,a+80
  raw=(b'\x68'+p(F1)+b'\x68'+p(F2)+b'\xb8'+p(F3)+b'\x68'+p(F4)+b'\xe8'+p(F1-(a+25))+b'\xc3').ljust(32,b'\xcc')
  raw+=bytes.fromhex('558bec5dc3').ljust(16,b'\xcc')+bytes.fromhex('31c0c3').ljust(16,b'\xcc')+bytes.fromhex('8bff558bec5dc3').ljust(15,b'\xcc')+b'\x40'+bytes.fromhex('558bec5dc3')
  V.write_synthetic_pe(raw,f);pe=pefile.PE(str(f))
  try:
   every={F1,F2,F3,F4}
   self.assertEqual(code_immediates(pe,a,26,every),[(a,F1),(a+10,F3)])
   # an address that is not a structurally verified candidate is never anchored
   self.assertEqual(code_immediates(pe,a,26,{F3}),[(a+10,F3)])
   self.assertEqual(code_immediates(pe,a,26,set()),[])
  finally:pe.close()
 def test_outputs_cannot_escape_ignored_build(self):
  with self.assertRaises(ValueError):destination(V.ROOT/'game/output')
class WholeGameCompilation(unittest.TestCase):
 def test_incremental_unity_archives_and_nonreturning_failure_frontiers(self):
  d=V.ROOT/'build/test-work/whole-game-tests/compilation';d.mkdir(parents=True,exist_ok=True)
  bodies=[(0x1000,'sub_00001000','void sub_00001000(void){g_eax+=1;}'),(0x1010,'sub_00001010','void sub_00001010(void){sub_00001000();}'),(0x1020,'sub_00001020','void sub_00001020(void){not_a_valid_c_identifier=1;}')]
  targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  for target in targets:
   C.compile_group(bodies,S.load_backend()[1],d,'',target=target,incremental=True,library=True,unit_bytes=4096,keep_going=True)
   stats=json.loads((d/('build-cache-'+target+'.json')).read_text())
   for opt in ('O0','O2'):
    self.assertEqual(stats['compiled_addresses'][opt],[0x1000,0x1010]);self.assertEqual(stats['compilation_frontiers'][opt],[0x1020]);self.assertTrue((d/('libpsychonauts-'+target+'-'+opt+'.a')).exists())
   C.compile_group(bodies,S.load_backend()[1],d,'',target=target,incremental=True,library=True,unit_bytes=4096,keep_going=True)
   cached=json.loads((d/('build-cache-'+target+'.json')).read_text());self.assertEqual(cached['compiled'],0);self.assertGreaterEqual(cached['reused'],6)
  driver=d/'frontier.c';driver.write_text('#include <stdio.h>\nvoid sub_00001020(void);void recomp_unimpl(const char *text,unsigned va){fprintf(stderr,"%X",va);fflush(stderr);}\nint main(void){sub_00001020();return 0;}')
  V.command(['cc',driver,d/'libpsychonauts-native-O2.a','-lm','-o',d/'frontier'],d)
  result=subprocess.run([str(d/'frontier')],capture_output=True);self.assertNotEqual(result.returncode,0);self.assertIn(b'1020',result.stderr)

class TranslationMetadataCache(unittest.TestCase):
 def test_positive_and_negative_metadata_queries_invalidate_only_dependencies(self):
  db=RecordedMetadata({1:{'size':2},3:{'size':8}});db.reset();self.assertIn(1,db);self.assertIsNone(db.get(2));self.assertEqual(db[1],{'size':2});closure=db.closure()
  self.assertTrue(RecordedMetadata({1:{'size':2},3:{'size':99},4:{}}).matches(closure))
  self.assertFalse(RecordedMetadata({1:{'size':3}}).matches(closure))
  self.assertFalse(RecordedMetadata({1:{'size':2},2:{}}).matches(closure))
 def test_iteration_records_the_entire_metadata_database(self):
  db=RecordedMetadata({1:2});db.reset();list(db.items());closure=db.closure();self.assertTrue(db.matches(closure));self.assertFalse(RecordedMetadata({1:2,3:4}).matches(closure))

class RuntimeInventoryClassification(unittest.TestCase):
 def test_implementation_does_not_follow_import_or_reachability(self):
  from tools.pipeline.runtime_inventory import implemented_names,family
  names=implemented_names();self.assertIn('_lock',names);self.assertIn('WriteFile',names);self.assertIn('TlsAlloc',names);self.assertIn('TlsFree',names);self.assertIn('_splitpath',names);self.assertIn('GetUserDefaultUILanguage',names);self.assertNotIn('Direct3DCreate9',names);self.assertNotIn('DirectInput8Create',names)
  self.assertEqual(family('KERNEL32.dll','CreateFileA'),'filesystem');self.assertEqual(family('d3dx9_40.dll','D3DXCompileShader'),'D3DX');self.assertEqual(family('USER32.dll','DispatchMessageA'),'window_messages')
