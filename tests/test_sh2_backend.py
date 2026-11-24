"""Offline SH2 backend integration and exported-state comparison regressions."""
import copy
import os
import unittest
from tools.validation import validate_sh2_backend as S
from tools.validation import validate_real_function as R

@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1",
                     "set PSYCHONAUTS_RUN_REAL_TESTS=1 for user-owned executable integration")
class Sh2Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=S.run_validation()
        if cls.report["stage_error"]:
            raise RuntimeError(cls.report["stage_error"])

    def test_native_exported_state_agrees_at_both_optimizations(self):
        self.assertTrue(self.report["success"])
        self.assertEqual(self.report["totals"],{"passed":1072,"failed":0,"errors":0})
        self.assertEqual([r["optimization"] for r in self.report["results"]],["O0","O2"])

    def test_ebp_bridge_difference_is_retained_as_an_observability_limit(self):
        self.assertEqual(sum(r["ebp_bridge_disagreements"] for r in self.report["results"]),1072)
        self.assertEqual(len(self.report["not_observed"]),3)

    def test_unmodified_wrapper_is_not_claimed_compatible(self):
        self.assertFalse(self.report["pe2xbe_layout_assertions_satisfied"])
        self.assertTrue(self.report["prepared_xbe_verified"])
        self.assertTrue(self.report["sources_unchanged"])
        self.assertTrue(self.report["input_unchanged"])

class Sh2ComparisonTests(unittest.TestCase):
    def samples(self):
        case=R.make_case(0)
        vector=R.make_vector(case,0)
        memory=bytearray(vector[3])
        import struct
        struct.pack_into("<I",memory,vector[0][4]-4,vector[0][5])
        state=[0]*13
        original={"state":state,"memory":bytes(memory)}
        native={"registers":[0]*8,"df":0,"memory":bytes(memory)}
        return native,original,vector,case

    def test_exported_register_corruption_is_a_failure(self):
        n,o,v,c=self.samples()
        n["registers"][0]=1
        self.assertIn("registers",S.compare(n,o,v,c))

    def test_nonarchitectural_ebp_bridge_is_not_falsely_compared(self):
        n,o,v,c=self.samples()
        n["registers"][5]=1
        self.assertEqual(S.compare(n,o,v,c),[])

    def test_direction_and_memory_corruption_are_failures(self):
        n,o,v,c=self.samples()
        n["df"]=1
        n["memory"]=bytes(len(n["memory"]))
        delta=S.compare(n,o,v,c)
        self.assertIn("direction_flag",delta)
        self.assertIn("memory",delta)
        self.assertIn("write_contract",delta)



@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1",
                     "set PSYCHONAUTS_RUN_REAL_TESTS=1 for user-owned executable integration")
class Sh2BranchIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=S.run_validation(function="luaA_index")
        if cls.report["stage_error"]:
            raise RuntimeError(cls.report["stage_error"])

    def test_original_branch_function_agrees_with_native_O0_O2(self):
        self.assertTrue(self.report["success"])
        self.assertEqual(self.report["totals"],{"passed":1072,"failed":0,"errors":0})
        self.assertTrue(self.report["prepared_xbe_verified"])
        self.assertTrue(self.report["input_unchanged"])
        self.assertTrue(self.report["sources_unchanged"])

    def test_every_instruction_and_both_signed_branch_outcomes_execute(self):
        self.assertEqual(self.report["function"]["instruction_count"],20)
        self.assertEqual(self.report["function"]["branch_count"],2)
        self.assertEqual(self.report["function"]["calls"],0)
        for row in self.report["results"]:
            self.assertTrue(row["all_instructions_exercised"])
            self.assertEqual(row["conditional_outcomes_covered"],2)

    def test_oracle_rejects_missing_boundary_and_missing_stack_effect(self):
        import capstone
        import pefile
        pe=pefile.PE(data=R.verify_input(),fast_load=True)
        code=pe.get_data(S.INDEX_ENTRY-pe.OPTIONAL_HEADER.ImageBase,S.INDEX_LENGTH)
        pe.close()
        md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
        addresses={i.address for i in md.disasm(code,S.INDEX_ENTRY)}
        vector=S.index_vector(S.index_case(1),1)
        esp=vector[0][4]
        kwargs={"entry":S.INDEX_ENTRY,"extra_reads":((esp+8,4),(esp-8,4)),
                "extra_writes":((esp-8,4),(esp-8,4)),"complete_trace":False}
        good=R.oracle(code,addresses,vector,**kwargs)
        self.assertNotIn("error",good)
        self.assertIn("error",R.oracle(code,addresses-{S.INDEX_ENTRY},vector,**kwargs))
        kwargs["extra_writes"]=((esp-8,4),)
        self.assertIn("error",R.oracle(code,addresses,vector,**kwargs))

    def test_frame_bridge_limit_is_still_explicit(self):
        self.assertEqual(sum(row["ebp_bridge_disagreements"] for row in self.report["results"]),1072)

class Sh2BranchContractTests(unittest.TestCase):
    def samples(self):
        import struct
        case=S.index_case(1)
        vector=S.index_vector(case,1)
        memory=bytearray(vector[3])
        struct.pack_into("<I",memory,vector[0][4]-4,vector[0][5])
        struct.pack_into("<I",memory,vector[0][4]-8,S.index_return(case))
        regs=list(vector[0]);regs[0]=S.index_return(case);regs[4]+=4
        state=regs+[vector[1]]
        return ({"registers":list(regs),"df":(vector[1]>>10)&1,"memory":bytes(memory)},
                {"state":state,"memory":bytes(memory)},vector,case)

    def test_signed_boundary_and_wraparound_postconditions(self):
        self.assertEqual(S.index_return({"index":0,"base":0,"top":0}),0xFFFFFFF8)
        self.assertEqual(S.index_return({"index":0xFFFFFFFF,"base":0,"top":16}),8)
        self.assertEqual(S.index_return({"index":0x80000000,"base":16,"top":24}),24)
        self.assertEqual(S.index_return({"index":0x7FFFFFFF,"base":0,"top":24}),0xFFFFFFF0)

    def test_identical_wrong_return_is_rejected_by_independent_postcondition(self):
        n,o,v,c=self.samples()
        n["registers"][0]^=1;o["state"][0]^=1
        self.assertIn("return_contract",S.compare(n,o,v,c,index_function=True))

    def test_identical_missing_local_write_is_rejected(self):
        import struct
        n,o,v,c=self.samples()
        memory=bytearray(n["memory"])
        memory[v[0][4]-8:v[0][4]-4]=v[3][v[0][4]-8:v[0][4]-4]
        n["memory"]=o["memory"]=bytes(memory)
        delta=S.compare(n,o,v,c,index_function=True)
        self.assertIn("write_contract",delta)
        self.assertIn("oracle_write_contract",delta)

    def test_identical_wrong_return_stack_is_rejected(self):
        n,o,v,c=self.samples()
        n["registers"][4]-=4;o["state"][4]-=4
        self.assertIn("stack_contract",S.compare(n,o,v,c,index_function=True))

    def test_random_inputs_are_reproducible_and_initialized(self):
        for index in (24,25,536):
            a=S.index_case(index);b=S.index_case(index)
            self.assertEqual(a,b)
            self.assertEqual(S.index_vector(a,index),S.index_vector(b,index))

    def test_overlap_or_insufficient_stack_is_rejected(self):
        for case in ({"esp":S.V.ARENA-8},{"esp":0x14000}):
            case.update({"index":1,"base":0x10000,"top":0x12000})
            with self.assertRaises(ValueError):S.index_vector(case,0)

if __name__=="__main__":
    unittest.main()
