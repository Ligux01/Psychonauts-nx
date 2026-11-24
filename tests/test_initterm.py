"""Generated callback execution, independent x86 reference and failure controls."""
import copy
import os
import unittest
from tools.validation import validate_initterm as J;from tools.validation import validate_sh2_backend as S;from tools.contracts import guest_process as P;from tools.contracts import initterm_oracle as O
from tools.pipeline.arm64_audit import binary_name,target_settings


class InitializerWalkerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture=J.build();cls.p,cls.imports,cls.functions,cls.ins,_=cls.fixture
        cls.report=J.run(fixture=cls.fixture)
        cls.arm=J.run(target="aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else None

    def sample(self,index=0,*,case=None,target="native",opt="O0",env=None):
        c=J.make_case(index,self.functions) if case is None else case
        v=J.vector(self.p,self.imports,c,index);o=J.oracle(self.p,self.imports,self.functions,self.ins,v)
        n=S.native(J.BUILD/binary_name(opt,target),v,J.V.CODE,extra_words=J.EXTRA_WORDS,input_words=[0]*8,
                   runner=target_settings(target)[3],env=env)
        return c,v,o,n

    def test_568_cases_actually_compile_execute_and_agree(self):
        self.assertTrue(self.report["success"],self.report["results"])
        self.assertEqual(self.report["totals"],{"passed":568,"failed":0,"errors":0})
        self.assertTrue(self.report["compiled"] and self.report["execution_attempted"] and self.report["sources_unchanged"])
        self.assertTrue(all(r["all_positive_instructions_exercised"] and r["conditional_outcomes"]==2 for r in self.report["results"]))

    def test_empty_null_and_single_callback_ranges(self):
        for index,completed in ((0,0),(1,0),(2,1),(10,0)):
            c,v,o,n=self.sample(index)
            self.assertEqual(J.compare(self.p,self.imports,self.functions,n,o,v,c),[])
            self.assertEqual(n["extra"][45+9],completed)
            self.assertEqual(n["registers"][0],0)
            self.assertEqual(n["registers"][4],v[0][4]+4)

    def test_order_repetition_cdecl_registers_and_true_callback_return(self):
        for index,order in ((3,[0,1,2]),(6,[0,1,2]),(7,[0,0,1]),(13,[2,1,0])):
            c,v,o,n=self.sample(index)
            self.assertEqual(J.compare(self.p,self.imports,self.functions,n,o,v,c),[])
            count=P.read32(self.p,n["memory"],J.DATA+12)
            observed=[P.read32(self.p,n["memory"],J.DATA+0x40+4*i) for i in range(count)]
            self.assertEqual(observed,order)
            self.assertEqual(o["dispatches"],[[self.functions[J.GOOD[i]][0],v[0][4]-16,O.CALLBACK_RETURN] for i in order])
            for reg in (3,5,6,7):self.assertEqual(n["registers"][reg],v[0][reg])

    def test_exact_errors_stop_before_later_callbacks_or_unknown_targets(self):
        for index,error,completed in ((4,7,2),(5,0x80000000,1),(9,0xFFFFFFFF,1),(11,0xFFFFFFFF,1)):
            c,v,o,n=self.sample(index)
            self.assertEqual(J.compare(self.p,self.imports,self.functions,n,o,v,c),[])
            self.assertEqual(n["registers"][0],error)
            self.assertEqual(n["extra"][54],completed)
            self.assertEqual(len(o["dispatches"]),completed)

    def test_live_table_reads_observe_a_callback_changing_a_later_slot(self):
        c,v,o,n=self.sample(8)
        self.assertEqual(J.compare(self.p,self.imports,self.functions,n,o,v,c),[])
        self.assertEqual(P.read32(self.p,n["memory"],J.TABLE+8),self.functions["initializer_c"][0])
        self.assertEqual([P.read32(self.p,n["memory"],J.DATA+0x40+4*i) for i in range(3)],[1,0,2])
        self.assertEqual(n["registers"][0],9)

    def test_table_budget_includes_sixteen_slots(self):
        c,v,o,n=self.sample(12)
        self.assertEqual(J.compare(self.p,self.imports,self.functions,n,o,v,c),[])
        self.assertEqual(n["extra"][53],16)

    def test_invalid_bounds_alignment_permission_and_wrap_fail_closed(self):
        bounds=((J.TABLE+4,J.TABLE),(J.TABLE+1,J.TABLE+5),(0,4),
                (J.DATA+4092,J.DATA+4100),(0xFFFFFFFC,0),(J.TABLE,J.TABLE+68),(J.K.STACK-4,J.K.STACK+4))
        for begin,end in bounds:
            c=J.make_case(0,self.functions);c.update(begin=begin,end=end)
            c,v,o,n=self.sample(case=c)
            with self.subTest(begin=begin,end=end):
                self.assertIn("error",o);self.assertEqual(n["exit_code"],94)

    def test_unresolved_midfunction_and_nonexecutable_targets_never_succeed(self):
        for target,exit_code in ((J.V.CODE+0x700,83),(J.V.CODE+1,83),(self.p["base"],84),(J.DATA,84)):
            c=J.make_case(2,self.functions);c["targets"]=[target]
            c,v,o,n=self.sample(2,case=c)
            self.assertIn("error",o);self.assertEqual(n["exit_code"],exit_code)

    def test_actual_generated_bad_callbacks_reject_register_or_cleanup_violations(self):
        for name,exit_code in (("bad_initializer_register",82),("bad_initializer_cleanup",97)):
            c=J.make_case(2,self.functions);c["targets"]=[self.functions[name][0]]
            c,v,o,n=self.sample(2,case=c)
            self.assertIn("error",o);self.assertEqual(n["exit_code"],exit_code)

    def test_common_wrong_result_memory_or_callback_trace_is_rejected(self):
        c,v,o,n=self.sample(4)
        badn=copy.deepcopy(n);bado=copy.deepcopy(o)
        badn["registers"][0]=0;bado["state"][0]=0
        self.assertIn("independent_register_contract",J.compare(self.p,self.imports,self.functions,badn,bado,v,c))
        badn=copy.deepcopy(n);bado=copy.deepcopy(o)
        for result in (badn,bado):
            m=bytearray(result["memory"]);P.write32(self.p,m,J.DATA+12,0);result["memory"]=bytes(m)
        self.assertIn("independent_memory_contract",J.compare(self.p,self.imports,self.functions,badn,bado,v,c))
        badn=copy.deepcopy(n);bado=copy.deepcopy(o)
        badn["extra"][45+12+11]=2;bado["initializer"][12+11]=2
        self.assertIn("independent_callback_order_abi_result",J.compare(self.p,self.imports,self.functions,badn,bado,v,c))

    def test_reference_has_actual_call_to_the_reviewed_sh2_sentinel(self):
        _,symbols=O.reference_image()
        self.assertEqual(symbols["walker_call"],0xFFFFFFEE)
        self.assertEqual(symbols["walker_callback_return"],0xFFFFFFF0)
        self.assertEqual(J.make_case(141,self.functions),J.make_case(141,self.functions))

    @unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1","requires local ARM64 toolchain/QEMU")
    def test_568_arm64_cases_and_invalid_pointer_controls(self):
        self.assertTrue(self.arm["success"],self.arm["results"])
        self.assertEqual(self.arm["totals"],{"passed":568,"failed":0,"errors":0})
        for target,code in ((J.DATA,84),(J.V.CODE+0x700,83)):
            c=J.make_case(2,self.functions);c["targets"]=[target]
            c,v,o,n=self.sample(2,case=c,target="aarch64")
            self.assertIn("error",o);self.assertEqual(n["exit_code"],code)
