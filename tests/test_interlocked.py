"""Synthetic import-call differential checks and bounded atomic primitive stress."""
import copy
import json
import os
import unittest
from tools.validation import validate_interlocked as J;from tools.validation import validate_sh2_backend as S;from tools.validation import validate_recomp as V;from tools.contracts import guest_process as P
from tools.pipeline.arm64_audit import target_settings,binary_name


class CasContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture=J.build();cls.p,cls.imports,cls.ins,_=cls.fixture
        cls.report=J.run(fixture=cls.fixture)
        cls.arm=J.run(target="aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else None

    def sample(self,index=0,*,case=None,target="native",opt="O0",env=None):
        c=J.make_case(index) if case is None else case
        v=J.vector(self.p,self.imports,c,index);o=J.oracle(self.p,self.imports,self.ins,v)
        n=S.native(J.BUILD/binary_name(opt,target),v,V.CODE,extra_words=45,input_words=[0]*8,
                   runner=target_settings(target)[3],env=env)
        return c,v,o,n

    def test_actual_generated_native_program_agrees_for_552_cases(self):
        self.assertTrue(self.report["success"],self.report["results"])
        self.assertEqual(self.report["totals"],{"passed":552,"failed":0,"errors":0})
        self.assertTrue(self.report["compiled"] and self.report["execution_attempted"])

    def test_previous_value_conditional_change_bits_and_stdcall(self):
        for i in range(len(J.cases())):
            c,v,o,n=self.sample(i)
            self.assertEqual(J.compare(self.p,self.imports,n,o,v,c),[])
            self.assertEqual(n["registers"][0],c["old"])
            self.assertEqual(n["registers"][4],v[0][4]+4)
            self.assertEqual(P.read32(self.p,n["memory"],J.DEST),c["exchange"] if c["old"]==c["comparand"] else c["old"])
            self.assertEqual(o["writes"],[(J.DEST,4,c["exchange"])] if c["old"]==c["comparand"] else [])
            for reg in (3,5,6,7):self.assertEqual(n["registers"][reg],v[0][reg])

    def test_invalid_unaligned_readonly_wrapping_and_guard_pointers_fail(self):
        targets=(0,J.DEST+1,J.DEST+2,V.CODE,self.p["base"],J.DEST+P.PAGE-2,
                 J.DEST+P.PAGE,0xFFFFFFFF,0xFFFFFFFC,J.K.STACK-4)
        for target in targets:
            with self.subTest(target=hex(target)):
                c=dict(J.make_case(0),dest=target);c,v,o,n=self.sample(case=c)
                self.assertIn("error",o);self.assertEqual(n["exit_code"],93)

    def test_common_mode_wrong_return_memory_and_trace_are_rejected(self):
        c,v,o,n=self.sample(0)
        badn=copy.deepcopy(n);bado=copy.deepcopy(o)
        badn["registers"][0]^=1;bado["state"][0]^=1
        self.assertIn("independent_registers",J.compare(self.p,self.imports,badn,bado,v,c))
        badn=copy.deepcopy(n);bado=copy.deepcopy(o)
        for result in (badn,bado):
            memory=bytearray(result["memory"]);P.write32(self.p,memory,J.DEST,0xDEADBEEF);result["memory"]=bytes(memory)
        self.assertIn("independent_memory",J.compare(self.p,self.imports,badn,bado,v,c))
        for field in range(5,13):
            wrong=copy.deepcopy(n);wrong["extra"][field]^=1
            self.assertIn("api_trace",J.compare(self.p,self.imports,wrong,o,v,c))

    def test_seeded_inputs_are_reproducible_and_mix_comparisons(self):
        self.assertEqual(J.make_case(137),J.make_case(137))
        for i in (128,129):
            c=J.make_case(i);self.assertEqual(c["old"]==c["comparand"],bool(i&1))

    def test_four_native_threads_have_unique_successful_old_values(self):
        rows=J.stress()
        self.assertEqual(len(rows),2)
        self.assertEqual(json.loads((J.BUILD/"atomic-stress-native.json").read_text()),rows)
        self.assertTrue(all(r["increments"]==40000 and r["unique_previous_values"]==40000 for r in rows))

    @unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1","requires local ARM64 toolchain/QEMU")
    def test_arm64_full_corpus_and_invalid_pointers(self):
        self.assertTrue(self.arm["success"],self.arm["results"])
        self.assertEqual(self.arm["totals"],{"passed":552,"failed":0,"errors":0})
        for address in (0,J.DEST+1,V.CODE,0xFFFFFFFC):
            c,v,o,n=self.sample(case=dict(J.make_case(0),dest=address),target="aarch64")
            self.assertIn("error",o);self.assertEqual(n["exit_code"],93)

    @unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1","requires local ARM64 toolchain/QEMU")
    def test_four_arm64_threads_have_unique_successful_old_values(self):
        rows=J.stress("aarch64")
        self.assertEqual(len(rows),2)
        self.assertTrue(all(r["executed"] and r["unique_previous_values"]==40000 for r in rows))
        self.assertEqual(json.loads((J.BUILD/"atomic-stress-aarch64.json").read_text()),rows)
