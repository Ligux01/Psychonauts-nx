"""Native integration and negative controls for the SH2 cross-function ABI."""
import copy
import os
import struct
import unittest
from tools.validation import validate_sh2_calls as C
from tools.validation import validate_sh2_backend as S

class CrossFunctionIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.control=C.run_validation(0,indirect_frame_fix=False)
        cls.report=C.run_validation()
        if cls.report["stage_error"]:raise RuntimeError(cls.report["stage_error"])

    def test_unmodified_indirect_frame_bug_remains_visible(self):
        self.assertFalse(self.control["success"])
        self.assertEqual(self.control["totals"],{"passed":48,"failed":48,"errors":0})
        for row in self.control["results"]:
            self.assertEqual(row["failed"],12 if row["caller"]=="caller_indirect" else 0)

    def test_actual_caller_callee_native_execution_agrees(self):
        self.assertTrue(self.report["success"])
        self.assertEqual(self.report["totals"],{"passed":1120,"failed":0,"errors":0})
        self.assertTrue(self.report["sources_unchanged"])

    def test_both_dispatch_modes_and_optimizations_are_exercised(self):
        self.assertEqual(len(self.report["results"]),8)
        self.assertEqual({r["dispatch"] for r in self.report["results"]},{"binary","flat"})
        self.assertEqual({r["optimization"] for r in self.report["results"]},{"O0","O2"})
        self.assertTrue(all(r["all_instructions_exercised"] for r in self.report["results"]))

    def test_ebp_observability_limit_is_not_hidden(self):
        self.assertEqual(sum(r["ebp_bridge_disagreements"] for r in self.report["results"]),1120)
        self.assertEqual(len(self.report["not_observed"]),3)

    def test_unknown_and_noncode_indirect_targets_fail_closed(self):
        code=(C.BUILD/"fixture.bin").read_bytes()
        f=self.report["functions"]
        for target in (C.V.CODE+1,C.V.SCRATCH):
            regs,flags,cw,memory=C.make_vector("caller_indirect",0,code,f)
            memory=bytearray(memory);struct.pack_into("<I",memory,regs[4]+16,target)
            result=S.native(C.BUILD/"native-O2",(regs,flags,cw,bytes(memory)),
                            f["caller_indirect"]["start"],extra_words=4)
            self.assertIn("error",result)
            self.assertIn(result["exit_code"],(83,84))

class CrossFunctionRegression(unittest.TestCase):
    def sample(self):
        functions={"caller_indirect":{"start":2},"caller_direct":{"start":1}}
        regs=[0,0,0,11,C.V.ESP,22,33,44]
        memory=bytearray(C.V.ARENA)
        struct.pack_into("<5I",memory,C.V.ESP,C.V.STOP,1,2,C.V.SCRATCH,0)
        vector=(regs,0x202,0x37F,bytes(memory))
        memory=bytearray(memory)
        struct.pack_into("<I",memory,C.V.ESP-4,22)
        for offset in (0,16):struct.pack_into("<I",memory,C.V.SCRATCH+offset,3)
        for offset in (8,24):struct.pack_into("<I",memory,C.V.SCRATCH+offset,C.V.ESP-4)
        state=list(regs);state[0]=6^0x13579BDF;state[4]+=4
        n={"registers":state,"df":0,"memory":bytes(memory),"extra":[1,2,2,0]}
        o={"state":list(state)+[0x202],"memory":bytes(memory),"entries":[1,3,3],"deepest":2}
        return n,o,vector,functions

    def test_initialized_random_inputs_are_reproducible(self):
        f={"callee_stdcall":{"start":0x10100}}
        self.assertEqual(C.make_vector("caller_direct",24,b"",f),
                         C.make_vector("caller_direct",24,b"",f))

    def test_identical_wrong_result_is_rejected(self):
        n,o,v,f=self.sample();n["registers"][0]^=1;o["state"][0]^=1
        self.assertIn("return_value",C.compare(n,o,v,1,f))

    def test_missing_callee_trace_is_rejected(self):
        n,o,v,f=self.sample();n["extra"][1]=0
        self.assertIn("native_call_trace",C.compare(n,o,v,1,f))

    def test_saved_register_and_stack_corruption_are_detected(self):
        n,o,v,f=self.sample();n["registers"][3]^=1;n["registers"][4]-=4
        delta=C.compare(n,o,v,1,f)
        self.assertIn("callee_saved",delta);self.assertIn("return_stack",delta)

    def test_identical_wrong_frame_chain_is_rejected(self):
        n,o,v,f=self.sample()
        memory=bytearray(n["memory"]);struct.pack_into("<I",memory,C.V.SCRATCH+24,123)
        n["memory"]=o["memory"]=bytes(memory)
        self.assertIn("caller_frame_chain",C.compare(n,o,v,1,f))

if __name__=="__main__":unittest.main()
