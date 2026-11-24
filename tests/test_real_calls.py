"""Pinned real caller/callee execution, strict oracle and contract regressions."""
import copy
import os
import struct
import unittest
from unittest import mock
from tools.validation import validate_real_calls as G

@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1",
                     "set PSYCHONAUTS_RUN_REAL_TESTS=1 for owned executable integration")
class RealCallsIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=G.run_validation()
        if cls.report["stage_error"]:raise RuntimeError(cls.report["stage_error"])

    def test_generated_real_group_executes_at_both_optimizations(self):
        self.assertTrue(self.report["success"])
        self.assertEqual(self.report["totals"],{"passed":2144,"failed":0,"errors":0})
        self.assertEqual({row["optimization"] for row in self.report["results"]},{"O0","O2"})
        self.assertEqual({row["dispatch"] for row in self.report["results"]},{"binary","flat"})

    def test_complete_dependency_closure_and_scope(self):
        r=self.report
        self.assertEqual((r["translated_functions"],r["translated_instructions"],r["calls"]),(2,34,1))
        self.assertEqual(r["indirect_calls"],0);self.assertEqual(r["external_dependencies"],[])
        self.assertFalse(r["catalog"]["blocked"])
        self.assertEqual(r["catalog"]["analyzed_bytes"],76)
        self.assertEqual({row["name"] for row in r["catalog"]["functions"]},{"luaT_tag","luaT_tagvalue"})

    def test_native_frames_and_all_branch_paths_are_checked(self):
        for row in self.report["results"]:
            self.assertTrue(row["all_instructions_exercised"])
            self.assertEqual(row["conditional_outcomes_covered"],4)
        self.assertEqual(sum(row["ebp_bridge_disagreements"] for row in self.report["results"]),2144)

    def test_parameter_estimates_and_audited_contracts_are_separate(self):
        for row in self.report["catalog"]["abi"]:
            name="luaT_tag" if int(row["address"],16)==G.ENTRY else "luaT_tagvalue"
            self.assertEqual(row["upstream_estimated_params"],0)
            self.assertEqual(row["estimated_params"],G.ARGUMENTS[name])
            self.assertEqual(row["verified_stack_argument_slots"],G.ARGUMENTS[name])
            self.assertIn("not heuristic",row["argument_contract_source"])

    def test_original_input_and_reused_sources_are_unchanged(self):
        self.assertTrue(self.report["input_unchanged"]);self.assertTrue(self.report["sources_unchanged"])

    def test_missing_dependency_blocks_translation(self):
        catalog=copy.deepcopy(self.report["catalog"])
        catalog["functions"]=[row for row in catalog["functions"] if int(row["start"],16)==G.ENTRY]
        with mock.patch.object(G.D,"discover_real",return_value=catalog),mock.patch.object(G.P,"configure") as configure:
            with self.assertRaises(ValueError):G.build()
            configure.assert_not_called()

    def test_oracle_rejects_unapproved_callee_code_and_unmapped_payload(self):
        import capstone
        import pefile
        pe=pefile.PE(data=G.R.verify_input(),fast_load=True)
        code={start:pe.get_data(start-pe.OPTIONAL_HEADER.ImageBase,size) for start,size,digest in G.AUDITED.values()}
        pe.close()
        md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
        instructions={start:list(md.disasm(raw,start)) for start,raw in code.items()}
        vector=G.make_vector(G.make_case(0),0)
        self.assertNotIn("error",G.oracle(code,instructions,vector))
        incomplete=dict(instructions);incomplete[G.CALLEE]=incomplete[G.CALLEE][1:]
        self.assertIn("error",G.oracle(code,incomplete,vector))
        regs,flags,cw,memory=vector;memory=bytearray(memory)
        obj=struct.unpack_from("<I",memory,regs[4]+4)[0]
        struct.pack_into("<I",memory,obj+4,0xDEAD0000)
        self.assertIn("error",G.oracle(code,instructions,(regs,flags,cw,bytes(memory))))

class RealCallsContracts(unittest.TestCase):
    def sample(self):
        case={"type":0,"tag":7}
        vector=G.make_vector(case,0)
        value,memory,frames=G.expected(vector)
        regs=list(vector[0]);regs[0]=value;regs[4]+=4
        n={"registers":regs,"memory":memory,"df":(vector[1]>>10)&1,"extra":[1,1,2,0]+frames}
        o={"state":list(regs)+[vector[1]],"memory":memory,"frames":frames,"entries":[G.ENTRY,G.CALLEE]}
        return n,o,vector

    def test_inputs_are_initialized_and_reproducible(self):
        for index in (0,23,24,535):
            a=G.make_case(index);b=G.make_case(index)
            self.assertEqual(a,b);self.assertEqual(G.make_vector(a,index),G.make_vector(b,index))

    def test_local_slot_contains_discriminator_not_result(self):
        n,o,v=self.sample()
        self.assertEqual(n["registers"][0],7)
        self.assertEqual(struct.unpack_from("<I",n["memory"],v[0][4]-24)[0],0)
        self.assertEqual(G.compare(n,o,v),[])

    def test_identical_wrong_result_is_rejected(self):
        n,o,v=self.sample();n["registers"][0]^=1;o["state"][0]^=1
        self.assertIn("return_contract",G.compare(n,o,v))

    def test_postreturn_bridge_exclusion_does_not_hide_wrong_nested_frame(self):
        n,o,v=self.sample();n["registers"][5]^=1
        self.assertEqual(G.compare(n,o,v),[])
        n["extra"][9]^=1
        self.assertIn("native_call_frames",G.compare(n,o,v))

    def test_identical_unexpected_data_write_is_rejected(self):
        n,o,v=self.sample();memory=bytearray(n["memory"]);memory[0x15007]^=1
        n["memory"]=o["memory"]=bytes(memory)
        self.assertIn("write_contract",G.compare(n,o,v))

    def test_overlapping_or_out_of_bounds_state_is_rejected(self):
        for change in ({"object":G.V.ESP-20},{"esp":20},{"payload":G.V.ARENA}):
            case={"type":0,"tag":7};case.update(change)
            with self.assertRaises(ValueError):G.make_vector(case,0)

if __name__=="__main__":unittest.main()
