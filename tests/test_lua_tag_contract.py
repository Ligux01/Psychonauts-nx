"""Larger real graph contract, mutation controls and actual native execution."""
import copy
import json
import os
from pathlib import Path
import struct
import unittest
from tools.contracts import lua_tag_contract as T
from tools.pipeline import function_manifest as M
from tools.validation import validate_manifest as W
from tools.validation import validate_sh2_backend as S
from tools.pipeline.arm64_audit import target_settings, binary_name

MANIFEST=T.V.ROOT/"manifests/functions/lua_tag.json"


class LuaTagContractTests(unittest.TestCase):
    def test_manifest_closes_four_real_functions(self):
        m=M.load(MANIFEST)
        self.assertEqual(len(m["functions"]),4)
        self.assertEqual(m["functions"]["lua_tag"]["dependencies"]["direct"],["luaA_indexAcceptable","luaT_tag"])
        self.assertEqual(sum(f["size"] for f in m["functions"].values()),202)

    def test_null_slot_returns_lua_notag_minus_two(self):
        v=T.make_vector({"index":5,"type":0,"tag":1},0)
        result,slot,entries=T.postcondition(v)
        self.assertEqual(result,0xFFFFFFFE)
        self.assertIsNone(slot)
        self.assertEqual(entries,[T.ENTRY,T.INDEX])

    def test_userdata_table_and_default_have_independent_results(self):
        for kind,tag,expected in ((0,123,123),(4,0xFFFFFFFF,0xFFFFFFFF),(3,123,3)):
            v=T.make_vector({"index":1,"type":kind,"tag":tag},1)
            self.assertEqual(T.postcondition(v)[0],expected)

    def test_signed_and_unsigned_pointer_boundaries(self):
        self.assertEqual(T.selected_slot(0x15010,0x15030,0),0x15008)
        self.assertEqual(T.selected_slot(0x15010,0x15030,-1),0x15028)
        self.assertIsNone(T.selected_slot(0x15010,0x15030,5))
        self.assertEqual(T.selected_slot(0x15010,0x15030,0x7FFFFFFF),0x15000)
        self.assertEqual(T.selected_slot(0x15010,0x15030,0x80000000),0x15030)

    def test_reproducible_random_and_fully_initialized_arena(self):
        self.assertEqual(len(T.cases()),30)
        for i in (0,29,30,541):
            c=T.make_case(i);v=T.make_vector(c,i)
            self.assertEqual(c,T.make_case(i))
            self.assertEqual(v,T.make_vector(c,i))
            self.assertEqual(len(v[3]),T.V.ARENA)

    def test_overlapping_and_outside_inputs_are_rejected(self):
        for extra in ({"state":0x15010},{"esp":32},{"state":T.V.ARENA-16}):
            with self.subTest(extra=extra),self.assertRaises(ValueError):
                T.make_vector(dict(index=1,type=0,tag=1,**extra),0)

    def sample(self):
        v=T.make_vector({"index":5,"type":0,"tag":1},0)
        regs=list(v[0]);regs[0]=0xFFFFFFFE;regs[4]+=4
        memory=bytearray(v[3]);struct.pack_into("<I",memory,v[0][4]-4,v[0][5])
        o={"state":regs+[v[1]],"memory":bytes(memory),"events":[]}
        n={"registers":list(regs),"df":(v[1]>>10)&1,"memory":bytes(memory),"extra":[1,1,2,0,0]+[0]*128}
        return n,o,v

    def test_same_wrong_native_and_oracle_value_is_rejected(self):
        n,o,v=self.sample();n["registers"][0]=o["state"][0]=0xFFFFFFFF
        self.assertIn("return_contract",T.compare(n,o,v))

    def test_same_unexpected_application_write_is_rejected(self):
        n,o,v=self.sample();memory=bytearray(n["memory"]);memory[0x14000]^=1
        n["memory"]=o["memory"]=bytes(memory)
        self.assertIn("write_contract",T.compare(n,o,v))

    def test_nested_event_and_argument_corruption_is_rejected(self):
        n,o,v=self.sample();self.assertEqual(T.compare(n,o,v),[])
        n["extra"][10]=1
        self.assertIn("native_graph_events",T.compare(n,o,v))

    def test_runtime_bridge_is_excluded_but_callee_saved_register_is_not(self):
        n,o,v=self.sample();n["registers"][5]^=1
        self.assertEqual(T.compare(n,o,v),[])
        n["registers"][3]^=1
        self.assertIn("registers",T.compare(n,o,v))


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1",
                     "set PSYCHONAUTS_RUN_REAL_TESTS=1 for owned executable integration")
class LuaTagIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=W.run_group("lua-tag",MANIFEST)

    def test_generated_four_function_graph_really_executes(self):
        r=self.report
        self.assertTrue(r["success"],r["stage_error"])
        self.assertEqual(r["totals"],{"passed":2168,"failed":0,"errors":0})
        self.assertEqual((r["translated_functions"],r["translated_instructions"]),(4,84))
        self.assertEqual(r["reviewed_unreachable_jumps"],[0x6AF0E8,0x6AF0EF])
        self.assertTrue(r["input_unchanged"] and r["sources_unchanged"])
        self.assertTrue(all(row["all_reachable_instructions_exercised"] and not row["all_instructions_exercised"] and
                            row["instruction_coverage"]=={"decoded":84,"reachable_required":82,"observed":82,"reviewed_dead":2} and
                            row["conditional_outcomes_covered"]==10 for row in r["results"]))

    @unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1",
                         "set PSYCHONAUTS_RUN_ARM64_TESTS=1 after building the ARM64 graph")
    def test_existing_arm64_artifacts_execute_against_fresh_original_x86(self):
        # Reuse completed builds instead of overwriting their full differential report.
        import capstone
        import pefile
        m=M.load(MANIFEST);pe=pefile.PE(data=S.R.verify_input())
        code={int(f["address"],16):pe.get_data(int(f["address"],16)-pe.OPTIONAL_HEADER.ImageBase,f["size"]) for f in m["functions"].values()}
        md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
        instructions={a:list(md.disasm(raw,a)) for a,raw in code.items()}
        runner=target_settings("aarch64")[3]
        for opt in ("O0","O2"):
            binary=W.BUILD/"lua-tag"/binary_name(opt,"aarch64")
            header=binary.read_bytes()[:20]
            self.assertEqual(header[:6],b"\x7fELF\x02\x01")
            self.assertEqual(int.from_bytes(header[18:20],"little"),183)
            for mode in ("binary","flat"):
                env=dict(os.environ);env.pop("PSYCHONAUTS_TEST_FLAT",None)
                if mode=="flat":env["PSYCHONAUTS_TEST_FLAT"]="1"
                for index in (0,12,19,24):
                    vector,original,case=W.vector_and_oracle("lua-tag-v1",index,code,instructions)
                    actual=S.native(binary,vector,T.ENTRY,extra_words=133,env=env,runner=runner)
                    self.assertEqual(T.compare(actual,original,vector),[],(opt,mode,index))
        pe.close()


if __name__=="__main__":unittest.main()
