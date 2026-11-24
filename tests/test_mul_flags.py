"""Defined MUL32 flags, partial stores, and fail-closed unsupported provenance."""
import copy,os,unittest
from tools.validation import validate_mul_flags as F;from tools.validation import validate_sh2_backend as S;from tools.validation import validate_recomp as V;from tools.pipeline import prepare_executable as P
class Mul32Flags(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=F.run()
        cls.arm=F.run('aarch64') if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1' else None
    def test_native_all_operands_boundaries_replacements_and_dispatch_modes(self):
        self.assertEqual(self.native['failed'],0,self.native)
        self.assertEqual(self.native['passed'],1344)
    @unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1','requires local ARM64/QEMU')
    def test_arm64_same_full_corpus_and_dispatch_modes(self):
        self.assertEqual(self.arm['failed'],0,self.arm)
        self.assertEqual(self.arm['passed'],1344)
    def translate(self,hexbytes,adapt=True):
        raw=bytes.fromhex(hexbytes);d=F.BUILD/'negative';d.mkdir(exist_ok=True)
        V.write_synthetic_pe(raw,d/'fixture.exe');P.prepare_file(d/'fixture.exe',d/'fixture.xbe');_,xbe=P.configure(d/'fixture.xbe')
        row=dict(start=hex(V.CODE),end=V.CODE+len(raw),size=len(raw),_addr=V.CODE,name='probe')
        ft=S.make_translator(xbe.raw_data,{V.CODE:row},mul32_flags=adapt)
        return ft.translate_function(V.CODE,row)
    def test_raw_upstream_failure_is_retained_and_instances_are_isolated(self):
        raw='f7 e2 0f 90 c1 c3'
        self.assertIn('RECOMP_UNIMPL',self.translate(raw,False))
        self.assertNotIn('RECOMP_UNIMPL',self.translate(raw))
        self.assertIn('RECOMP_UNIMPL',self.translate(raw,False))
    def test_undefined_flags_and_unverified_widths_are_rejected(self):
        for raw in ('f7 e2 0f 94 c1 c3','f7 e2 0f 9a c1 c3','66 f7 e2 0f 90 c1 c3','f6 e2 0f 90 c1 c3','f7 e2 9c 59 c3'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):self.translate(raw)
    def test_defined_cf_of_and_cl_preserve_upper_register_bits(self):
        raw,functions,_=F.build();v=F.vector(raw,5);o=F.oracle(functions['mul_edx'][0],v)
        self.assertEqual(o['state'][1]&0xffffff00,v[0][1]&0xffffff00)
        self.assertEqual(o['state'][1]&255,1);self.assertEqual(o['state'][3]&255,1)
        self.assertEqual(o['mul'][0][2],0x801)
    def test_register_memory_and_trace_corruption_cannot_pass(self):
        raw,functions,_=F.build();v=F.vector(raw,0);o=F.oracle(functions['mul_edx'][0],v)
        n=dict(registers=o['state'][:],memory=o['memory'],df=(o['flags']>>10)&1,extra=[1,0,1,0])
        self.assertEqual(F.compare(n,o),[])
        n['registers'][1]^=0x100;self.assertIn('defined_registers',F.compare(n,o))
        n['memory']=bytes([n['memory'][0]^1])+n['memory'][1:];self.assertIn('complete_memory',F.compare(n,o))
        n['extra'][0]=0;self.assertIn('entry_return_trace',F.compare(n,o))
