"""SM2 admission and ownership contracts; no cap or original-frame assertions."""
import ctypes as C,struct,threading,unittest,os,subprocess,sys,json,hashlib
from pathlib import Path
from tools.graphics.d3d9_shader import translate,ShaderError
ROOT=Path(__file__).resolve().parents[1]
def words(*values):return struct.pack('<%dI'%len(values),*values)
VS=words(0xfffe0200,0x0200001f,0x80000000,0x900f0000,0x02000001,0xc00f0000,0x90e40000,0xffff)
PS=words(0xffff0200,0x02000001,0x800f0800,0xa0e40000,0xffff)
class ShaderContracts(unittest.TestCase):
 def test_bounded_tokens_and_supported_subset(self):
  self.assertFalse(translate(VS).pixel);self.assertTrue(translate(PS).pixel)
  ref=json.loads((ROOT/'manifests/windows/sm2_windows_reference.json').read_text())
  self.assertEqual(ref['negative_cases'],dict(invalid_version_hr='8876086C',invalid_version_out='00000000',invalid_constant_hr='8876086C',invalid_constant_out='00000000'))
  cases=[b'',PS[:-1],PS[:-4],PS+words(0),words(0xffff0000,0xffff),words(0xffff0300,0xffff),words(0xffff0200,0x0001fffe,0xffff),words(0xffff0200,0x03000001,0x800f0800,0xa0e40000,0xffff),words(0xffff0200,0x02000001,0x800f0800,0xa0e40020,0xffff),words(0xffff0200,0x12000001,0x800f0800,0xa0e40000,0xffff),words(0xffff0200,0x02000001,0x800f0800,0xa0e42000,0xffff),words(0xffff0200,0x0000001c,0xffff),words(0xffff0200,0x02000001,0x80000800,0xa0e40000,0xffff)]
  for bytecode in cases:
   with self.subTest(bytecode=bytecode.hex()):
    with self.assertRaises(ShaderError):translate(bytecode)
 def test_native_reference_stage_and_matrix_mask_restrictions(self):
  reference=json.loads((ROOT/'manifests/windows/sm2_opcode_windows_reference.json').read_text())
  rejected={(r['stage'],r['op'])for r in reference['cases']if r['hr']!='00000000'}
  self.assertTrue({('ps','slt'),('ps','sge'),('ps','crs'),('vs','cmp'),('vs','dp2add')}<=rejected)
  for op in(12,13,33):
   with self.assertRaises(ShaderError):translate(words(0xffff0200,0x03000000|op,0x800f0000,0xa0e40000,0xa0e40000,0xffff))
  # Native assembler rejects full-mask scalar-row matrices and CRS.
  for op in(21,23,24,33):
   with self.assertRaises(ShaderError):translate(words(0xfffe0200,0x03000000|op,0x800f0000,0xa0e40000,0xa0e40000,0xffff))
 def test_model2_slot_limits_and_native_math_cases(self):
  # Native D3DX captures in sm2_slot_windows_reference.json establish these costs.
  mov=[0x02000001,0x800f0000,0xa0e40000]
  for version,limit in ((0xfffe0200,256),(0xffff0200,64)):
   translate(words(version,*(mov*limit),0xffff))
   with self.assertRaisesRegex(ShaderError,'instruction-slot'):translate(words(version,*(mov*(limit+1)),0xffff))
  matrix=[0x03000014,0x800f0000,0x80e40001,0xa0e40000]
  translate(words(0xfffe0200,*(matrix*64),0xffff))
  with self.assertRaisesRegex(ShaderError,'instruction-slot'):translate(words(0xfffe0200,*(matrix*65),0xffff))
  from tools.graphics.shader_contract import bytecode
  ref=json.loads((ROOT/'manifests/windows/sm2_windows_reference.json').read_text())
  for c in ref['cases']:
   if c['name'].startswith(('ps_matrix_','ps_cross_','sgn_')):
    translate(bytecode(c['vs']));translate(bytecode(c['ps']))
  # Actual native PS2 rejection X5406: output registers only accept MOV.
  with self.assertRaisesRegex(ShaderError,'MOV'):translate(words(0xffff0200,0x03000002,0x800f0800,0xa0e40000,0xa0e40001,0xffff))

 def test_sgn_scratch_liveness_and_branch_merge(self):
  sgn=[0x04000022,0x800f0001,0x80e40000,0x80e40002,0x80e40003]
  read=[0x02000001,0xe00f0000,0x80e40002]
  write=[0x02000001,0x800f0002,0xa0e40000]
  translate(words(0xfffe0200,*sgn,*write,*read,0xffff))
  for prefix in (sgn,[0x01000028,0xe0e40800]+sgn+[0x2b]):
   with self.assertRaisesRegex(ShaderError,'scratch'):translate(words(0xfffe0200,*prefix,*read,0xffff))
  for operand in (0x80e40001,0x80e40000,0xa0e40002):
   bad=list(sgn);bad[3]=operand
   with self.assertRaisesRegex(ShaderError,'scratch'):translate(words(0xfffe0200,*bad,0xffff))
  with self.assertRaises(ShaderError):translate(words(0xffff0200,*sgn,0xffff))

 def test_all_truncations_and_parameter_bit_mutations(self):
  for code in(VS,PS):
   for n in range(len(code)):
    with self.assertRaises(ShaderError):translate(code[:n])
  # Destination marker, relative address, reserved bits, source bank/swizzle modifier.
  for token in(0x000f0800,0x800f2800,0x800fc800,0x810f0800,0x800f0801):
   with self.assertRaises(ShaderError):translate(words(0xffff0200,0x02000001,token,0xa0e40000,0xffff))
 def test_shader_local_constants_and_relative_bank(self):
  t=translate(words(0xffff0200,0x05000051,0xa00f0000,0x3e800000,0x3f000000,0x3f400000,0x3f800000,0x02000001,0x800f0800,0xa0e40000,0xffff))
  self.assertEqual(t.overrides,((0,struct.pack('<4f',.25,.5,.75,1)),));self.assertIn(b'ps_c',t.source)
  code=words(0xfffe0200,0x03000001,0xc00f0000,0xa0e42000,0xb0000000,0xffff)
  t=translate(code);self.assertTrue(t.relative);self.assertEqual(t.constants,256);self.assertIn(b'd9_relative',t.source)
  for relative in(0xb0550000,0xb0000001):
   with self.assertRaises(ShaderError):translate(code[:-8]+words(relative,0xffff))
 def test_real_gl_link_constants_lifetime_and_thread_owner(self):
  if os.environ.get('PSYCHONAUTS_SHADER_TEST_CHILD')!='1':
   env=dict(os.environ,PSYCHONAUTS_SHADER_TEST_CHILD='1',PYTHONDONTWRITEBYTECODE='1')
   p=subprocess.run([sys.executable,'-m','unittest','discover','-s','tests','-p','test_d3d9_shader.py','-k','test_real_gl_link_constants_lifetime_and_thread_owner','-v'],cwd=ROOT,env=env,capture_output=True,text=True,timeout=60)
   self.assertEqual(p.returncode,0,p.stdout+p.stderr);return
  from tools.graphics.window_host import library
  from tools.graphics.d3d9_host import DeviceContext
  window=C.CDLL(str(library()));window.sh2_window_create.argtypes=[C.c_char_p,C.c_uint32,C.c_uint32];window.sh2_window_create.restype=C.c_uint32;window.sh2_window_destroy.argtypes=[C.c_uint32]
  identifier=window.sh2_window_create(b'SM2 contracts; not original rendering',640,480);self.assertTrue(identifier);context=None
  try:
   context=DeviceContext(identifier);backend=context.shader_backend();self.assertIs(backend,context.shader_backend())
   count=len(backend.stages)
   with self.assertRaises(ShaderError):backend.create(PS[:-4])
   self.assertEqual(len(backend.stages),count)
   vertex=backend.create(VS);pixel=backend.create(PS);program=backend.link(vertex,pixel);self.assertTrue(program);self.assertEqual(backend.link(vertex,pixel),program)
   with self.assertRaises(ShaderError):backend.link(pixel,vertex)
   data=struct.pack('<4f',.1,.2,.3,.4);backend.set_constants('ps',0,data);self.assertEqual(backend.effective_constants(pixel)[:16],data);backend.upload_constants(vertex,pixel)
   for args in(('ps',32,data),('vs',-1,data),('invalid',0,data),('ps',0,b'x')):
    with self.assertRaises(ShaderError):backend.set_constants(*args)
   errors=[]
   def wrong_thread():
    try:backend.create(PS)
    except ShaderError as e:errors.append(str(e))
   t=threading.Thread(target=wrong_thread);t.start();t.join();self.assertEqual(len(errors),1)
   backend.release(pixel)
   with self.assertRaises(ShaderError):backend.link(vertex,pixel)
   context.close();self.assertTrue(backend.closed);self.assertFalse(backend.stages)
   with self.assertRaises(ShaderError):backend.create(PS)
  finally:
   if context:context.close()
   self.assertTrue(window.sh2_window_destroy(identifier))

 def test_authored_pixels_against_native_windows(self):
  out=ROOT/'build/fixtures/phase44/subsystem-pixel-comparison.json'
  p=subprocess.run([sys.executable,'-m','tools.graphics.shader_contract','--out',str(out)],cwd=ROOT,capture_output=True,text=True,timeout=60)
  self.assertEqual(p.returncode,0,p.stdout+p.stderr);result=json.loads(out.read_text());self.assertTrue(result['passed']);self.assertEqual(len(result['cases']),55)
  depth=next(c['depth_after_first_draw']for c in result['cases']if c['name']=='depth_output');self.assertTrue(all(abs(v-.25)<1e-6 for v in depth))
  negative=ROOT/'build/fixtures/phase44/subsystem-pixel-negative-exp.json'
  p=subprocess.run([sys.executable,'-m','tools.graphics.shader_contract','--out',str(negative),'--negative-exp'],cwd=ROOT,capture_output=True,text=True,timeout=60)
  self.assertEqual(p.returncode,1,p.stdout+p.stderr);r=json.loads(negative.read_text());self.assertFalse(r['passed']);self.assertEqual([c['name']for c in r['cases']if not c['passed']],['EXP_base_two'])
  negative=ROOT/'build/fixtures/phase44/subsystem-pixel-negative-kill-w.json'
  p=subprocess.run([sys.executable,'-m','tools.graphics.shader_contract','--out',str(negative),'--negative-kill-w'],cwd=ROOT,capture_output=True,text=True,timeout=60)
  self.assertEqual(p.returncode,1,p.stdout+p.stderr);r=json.loads(negative.read_text());self.assertFalse(r['passed']);self.assertEqual([c['name']for c in r['cases']if not c['passed']],['texkill_negative_w'])
  negative=ROOT/'build/fixtures/phase44/subsystem-pixel-negative-loop-precision.json'
  p=subprocess.run([sys.executable,'-m','tools.graphics.shader_contract','--out',str(negative),'--negative-loop-precision'],cwd=ROOT,capture_output=True,text=True,timeout=60)
  self.assertEqual(p.returncode,1,p.stdout+p.stderr);r=json.loads(negative.read_text());self.assertFalse(r['passed']);self.assertEqual([c['name']for c in r['cases']if not c['passed']],['loop_integer_precision'])

 def test_texkill_and_sincos_bounded_contracts(self):
  from tools.graphics.shader_contract import bytecode
  manifest=ROOT/'manifests/windows/sm2_windows_reference.json';ref=json.loads(manifest.read_text())
  self.assertIn(hashlib.sha256(manifest.read_bytes()).hexdigest(),(ROOT/'tests/recomp/shader_sm2_cases.h').read_text())
  for case in ref['cases']:
   if case['name'].startswith(('texkill','sincos')):
    for stage in('vs','ps'):translate(bytecode(case[stage]))
  for reg in(0x000f0000,0x800f0800,0x800f000c,0x80030000,0x801f0000):
   with self.assertRaises(ShaderError):translate(words(0xffff0200,0x01000041,reg,0xffff))
  with self.assertRaises(ShaderError):translate(words(0xfffe0200,0x01000041,0x800f0000,0xffff))
  trig=next(c for c in ref['cases']if c['name']=='sincos_ps_small');raw=bytearray(bytecode(trig['ps']));coeff=struct.pack('<I',0xb5d00d01);at=raw.index(coeff);raw[at]^=1
  with self.assertRaisesRegex(ShaderError,'coefficient'):translate(bytes(raw))
 def test_static_call_graph_and_expansion_limits(self):
  from tools.graphics.shader_contract import bytecode
  ref=json.loads((ROOT/'manifests/windows/sm2_windows_reference.json').read_text());case=next(c for c in ref['cases']if c['name']=='static_call_shared_registers');raw=[int(w,16)for w in case['vs']]
  translate(bytecode(case['vs']));call=raw.index(0x01000019);label=raw.index(0x0100001e)
  bad=list(raw);bad[call+1]=0xa0e4100f
  with self.assertRaisesRegex(ShaderError,'undefined LABEL'):translate(words(*bad))
  bad=list(raw);bad[label+2:label+2]=[0x01000019,0xa0e41000]
  with self.assertRaisesRegex(ShaderError,'nested/recursive'):translate(words(*bad))
  bad=list(raw);del bad[label-1]
  with self.assertRaisesRegex(ShaderError,'terminating RET'):translate(words(*bad))
  bad=raw[:-2]+[0xffff]
  with self.assertRaisesRegex(ShaderError,'missing'):translate(words(*bad))
  huge=[0xfffe0200]+[0x01000019,0xa0e41000]*100+[0x1c,0x0100001e,0xa0e41000]+[0]*8+[0x1c,0xffff]
  with self.assertRaisesRegex(ShaderError,'budget'):translate(words(*huge))
  # Comments do not count as instructions, but expanded byte size remains bounded.
  huge=[0xfffe0200]+[0x01000019,0xa0e41000]*20+[0x1c,0x0100001e,0xa0e41000,0x03e8fffe]+[0]*1000+[0x1c,0xffff]
  with self.assertRaisesRegex(ShaderError,'budget'):translate(words(*huge))

 def test_uniform_integer_bool_storage_and_local_overrides(self):
  from tools.graphics.d3d9_shader import ShaderBackend
  from tools.graphics.shader_contract import bytecode
  import contextlib
  class Context:
   closed=False;owner=threading.get_native_id();lock=threading.RLock()
  backend=ShaderBackend(Context());ref=json.loads((ROOT/'manifests/windows/sm2_windows_reference.json').read_text());capture=ref['integer_api_capture']
  self.assertEqual(capture['vs_bool0'],'00000007');self.assertEqual(capture['vs_bool2'],'FFFFFFFF');self.assertEqual(capture['vs_integer0_while_defi'],'00000003');self.assertEqual(capture['vs_bool0_while_defb'],'00000007')
  self.assertEqual(capture['vs_integer_range_hr'],'8876086C');self.assertEqual(capture['vs_bool_range_hr'],'8876086C')
  backend.set_flow_constants('vs','int',0,struct.pack('<4i',3,-1,0x7fffffff,-0x80000000));backend.set_flow_constants('vs','bool',0,struct.pack('<I',7))
  self.assertEqual(backend.get_flow_constants('vs','bool',0,1),struct.pack('<I',7));self.assertEqual(backend.get_flow_constants('ps','bool',0,1),bytes(4))
  for kind,stride in(('int',16),('bool',4)):
   before=backend.get_flow_constants('vs',kind,0,16)
   for start,data in((16,bytes(stride)),(-1,bytes(stride)),(0,b'x')):
    with self.assertRaises(ShaderError):backend.set_flow_constants('vs',kind,start,data)
   self.assertEqual(backend.get_flow_constants('vs',kind,0,16),before)
  for i,name in enumerate(('defi_over_api','defb_over_api','rep_api_three'),1):
   case=next(c for c in ref['cases']if c['name']==name);backend.stages[i]=(0,translate(bytecode(case['vs'])))
  self.assertEqual(struct.unpack_from('<i',backend.effective_flow(1))[0],1);self.assertEqual(struct.unpack_from('<I',backend.effective_flow(2),256)[0],0)
  self.assertEqual(struct.unpack_from('<i',backend.get_flow_constants('vs','int',0,1))[0],3);self.assertEqual(backend.get_flow_constants('vs','bool',0,1),struct.pack('<I',7))
  backend.set_flow_constants('vs','int',0,struct.pack('<4i',256,0,0,0))
  with self.assertRaisesRegex(ShaderError,'REP API count'):backend.effective_flow(3)
  # Invalid loop state guards before any GL method can be called, even before link.
  with self.assertRaisesRegex(ShaderError,'REP API count'):backend.bind_float4(3,2,2,2)
  backend.set_flow_constants('vs','int',0,struct.pack('<4i',255,0,0,0));self.assertEqual(struct.unpack_from('<i',backend.effective_flow(3))[0],255)
 def test_static_block_structure_and_definition_guards(self):
  from tools.graphics.shader_contract import bytecode
  ref=json.loads((ROOT/'manifests/windows/sm2_windows_reference.json').read_text())
  for name in('if_api_true','if_not_bool','rep_api_three','callnz_api_true','defb_over_api','defi_over_api'):translate(bytecode(next(c for c in ref['cases']if c['name']==name)['vs']))
  malformed=[
   [0xfffe0200,0x01000028,0xe0e40800,0xffff],
   [0xfffe0200,0x0000002b,0xffff],
   [0xfffe0200,0x01000028,0xe0e40800,0x00000027,0xffff],
   [0xfffe0200,0x01000028,0xe0e40800,0x01000026,0xf0e40000,0x27,0x2b,0xffff],
   [0xfffe0200,0x01000028,0xe0e40800,0x2a,0x2a,0x2b,0xffff],
   [0xfffe0200,0x01000026,0xf0e40010,0x27,0xffff],
   [0xfffe0200,0x0200002f,0xe00f0800,7,0xffff],
   [0xffff0200,0x01000028,0xe0e40800,0x2b,0xffff]]
  for code in malformed:
   with self.subTest(code=code):
    with self.assertRaises(ShaderError):translate(words(*code))

 def test_loop_operand_scope_and_overflow_guards(self):
  from tools.graphics.shader_contract import bytecode
  from tools.graphics.d3d9_shader import ShaderBackend
  ref=json.loads((ROOT/'manifests/windows/sm2_windows_reference.json').read_text());case=next(c for c in ref['cases']if c['name']=='loop_forward_al');raw=[int(w,16)for w in case['vs']]
  translated=translate(bytecode(case['vs']));self.assertEqual(translated.loop_register_mask,1);self.assertEqual(translated.constants,256)
  malformed=[];pos=raw.index(0x0200001b)
  for delta,value in((1,0xf0e40000),(2,0xf0e40010)):
   bad=list(raw);bad[pos+delta]=value;malformed.append(bad)
  bad=list(raw);bad[raw.index(0x1d)]=0x27;malformed.append(bad)
  malformed.append([0xfffe0200,0x03000001,0xc00f0000,0xa0e42000,0xf0e40800,0xffff])
  for code in malformed:
   with self.assertRaises(ShaderError):translate(words(*code))
  # Known local overflow is rejected before GL shader issuance.
  bad=[0xfffe0200,0x05000030,0xf00f0000,1,0x7fffffff,1,0,0x0200001b,0xf0e40800,0xf0e40000,0x1d,0xffff]
  with self.assertRaisesRegex(ShaderError,'overflow'):translate(words(*bad))
  class Context:
   owner=threading.get_native_id();closed=False;lock=threading.RLock()
  backend=ShaderBackend(Context());backend.stages[1]=(0,translated)
  backend.set_flow_constants('vs','int',0,struct.pack('<4i',1,0x7fffffff,1,0))
  with self.assertRaisesRegex(ShaderError,'overflow'):backend.bind_float4(1,1,2,2)
  self.assertFalse(backend.programs);self.assertFalse(backend.buffers)
  backend.set_flow_constants('vs','int',0,struct.pack('<4i',2,16777217,-16777216,0));self.assertEqual(struct.unpack_from('<i',backend.effective_flow(1),4)[0],16777217)
