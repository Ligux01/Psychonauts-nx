"""First initializer graph audit and fresh CRT-to-unresolved-callback integration."""
import copy
import json
import os
from pathlib import Path
import struct
import unittest
from unittest import mock
from tools.contracts import crt_initializer_contract as I;from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M
from tools.pipeline import audit_c_initializer as A;from tools.validation import validate_sh2_backend as S;from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K
from tools.pipeline.arm64_audit import binary_name,target_settings
MANIFEST=W.V.ROOT/"manifests/functions/crt_initializer_boundary.json"


class InitializerMetadataTests(unittest.TestCase):
    def test_manifest_never_approves_the_unverified_game_initializer(self):
        m=M.load(MANIFEST)
        self.assertEqual(len(m["functions"]),5)
        self.assertNotIn(I.FIRST,{int(f["address"],16) for f in m["functions"].values()})
        self.assertIn(I.FIRST,M.CONTRACTS["crt-init-boundary-v1"]["manual_functions"])

    def test_changed_identity_is_rejected_before_pe_parsing(self):
        for field,value in (("size",214),("sha256","0"*64),("address","0x6ed481")):
            m=M.load(MANIFEST);m["functions"]["crt_init_boundary"][field]=value
            with mock.patch("pefile.PE") as parser:
                with self.assertRaises(ValueError):I.INITIALIZER.verify_imports(b"",m)
                parser.assert_not_called()

    def test_audit_budget_rejects_unknown_or_larger_graph_before_pe_access(self):
        for ranges in ({**A.RANGES,0x6ED993:80},{**A.RANGES,A.ROOT:226}):
            with mock.patch.object(A.R,"verify_input") as loader:
                with self.assertRaises(ValueError):A.audit(ranges=ranges)
                loader.assert_not_called()

    def test_fresh_cases_only_and_reproducible_inputs(self):
        for index in range(136):
            c=I.INITIALIZER.make_case(index)
            self.assertEqual(c["state"],0);self.assertIn(c["mode"],("free","own"))
        self.assertEqual(I.INITIALIZER.make_case(135),I.INITIALIZER.make_case(135))


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class InitializerBoundaryIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=W.run_group("crt-init-boundary",MANIFEST,128)
        cls.arm=W.run_group("crt-init-boundary",MANIFEST,128,target="aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else None
        cls.audit=A.audit()
        import pefile,capstone
        pe=pefile.PE(data=S.R.verify_input());md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
        cls.code={a:pe.get_data(a-0x400000,n) for a,n,_ in [K.CRT_LOCK_RANGE,K.SEH_RANGES["seh_prolog"],*K.CRT_LOCK_THUNKS.values()]}
        pe.close();cls.ins={a:list(md.disasm(raw,a)) for a,raw in cls.code.items()}

    def sample(self,index=0,*,target="native",opt="O0",env=None,vector=None):
        c=I.INITIALIZER.make_case(index);v=I.INITIALIZER.make_vector(c,index) if vector is None else vector
        o=I.INITIALIZER.oracle(self.code,self.ins,v,c,index)
        n=S.native(W.BUILD/"crt-init-boundary"/binary_name(opt,target),v,K.CRT_HANDOFF,
             extra_words=I.INITIALIZER.EXTRA_WORDS,input_words=I.INITIALIZER.services(c,index),
             runner=target_settings(target)[3],env=env)
        return c,v,o,n

    def test_544_native_cases_cover_the_exact_fresh_prefix(self):
        self.assertTrue(self.report["success"],self.report)
        self.assertEqual(self.report["totals"],{"passed":544,"failed":0,"errors":0})
        self.assertFalse(self.report["evidence_notes"]["vendor_dll_comparison"])
        self.assertFalse(self.report["evidence_notes"]["first_initializer_executed"])
        for row in self.report["results"]:
            self.assertFalse(row["all_instructions_exercised"]);self.assertTrue(row["all_reachable_instructions_exercised"])
            self.assertEqual(row["instruction_coverage"]["observed"],60)
            self.assertEqual(row["instruction_coverage"]["not_executed_before_dependencies"],29)
            self.assertEqual(row["conditional_outcomes_covered"],5)

    def test_real_crt_calls_import_then_skips_null_and_requests_first_callback(self):
        for index in range(8):
            c,v,o,n=self.sample(index)
            self.assertEqual(I.INITIALIZER.compare(n,o,v,c,index),[])
            self.assertIn(0x6ED50F,o["trace"]);self.assertIn(0x6EDDE4,o["trace"])
            self.assertEqual(o["stopped_eip"],I.FIRST)
            self.assertEqual(o["initializer"][:4],[v[0][4]-136,0x6ED514,I.TABLE,I.END])
            self.assertEqual(o["initializer"][8:12],[2,0,1,1])
            self.assertEqual(o["initializer_dispatches"],[[I.FIRST,v[0][4]-140,0xFFFFFFF0]])

    def test_original_initializer_and_post_initterm_continuation_do_not_execute(self):
        c,v,o,n=self.sample()
        for address in (I.FIRST,0x6ED514,0x6ED52E,0x6ED54F,0x6EDDDE):
            self.assertNotIn(address,o["trace"])
        self.assertEqual(P.read32(I.INITIALIZER.process(),n["memory"],0x796144),1)
        self.assertEqual(P.read32(I.INITIALIZER.process(),n["memory"],0x796148),c["owner"])
        self.assertEqual(o["initializer"][6],0)
        self.assertEqual(o["initializer"][9],0)

    def test_full_bounded_graph_is_static_and_unsupported_services_are_explicit(self):
        a=self.audit
        self.assertEqual((a["selected_bytes"],a["decoded_instructions"]),(324,101))
        self.assertEqual(len(a["nodes"]),7)
        self.assertTrue(a["input_unchanged"]);self.assertFalse(a["execution_approved"]);self.assertFalse(a["execution_attempted"])
        self.assertTrue(all(not n["executed"] and not n["verified_abi"] for n in a["nodes"]))
        self.assertEqual(a["nodes"][0]["size"],225)
        self.assertTrue(a["internal_callback_table"]["empty_literal_bounds"])
        self.assertEqual(a["external_data"]["name"],"MSVCR90.dll!_adjust_fdiv")
        self.assertEqual(a["callback_registration"]["target"],"0x6ede46")
        self.assertEqual(a["fp_dependency"]["import"],"_controlfp_s")
        self.assertTrue(a["upstream_discovery"]["blocked"])
        self.assertEqual(json.loads((A.WORK/"dependencies.json").read_text()),a)

    def test_future_crt_and_argument_dependencies_are_static_only(self):
        future=self.audit["future_static_ranges"]
        self.assertEqual([(r["address"],r["size"]) for r in future],[("0x6ed480",479),("0x6ed435",75)])
        self.assertTrue(all(not r["executed_by_this_audit"] for r in future))
        self.assertFalse(self.audit["future_control_flow"]["executed"])
        self.assertTrue(any(c.get("import") and c["import"]["name"]=="__getmainargs" for c in future[1]["calls"]))
        self.assertTrue(any(c.get("import") and c["import"]["name"]=="_initterm" for c in future[0]["calls"]))

    def test_wrong_pending_state_return_slot_or_common_memory_is_rejected(self):
        c,v,o,n=self.sample()
        wrong=copy.deepcopy(o);wrong["initializer"][9]=1
        self.assertIn("independent_walker_dispatch",I.INITIALIZER.compare(n,wrong,v,c,0))
        wrong=copy.deepcopy(o);wrong["trace"].append(I.FIRST)
        self.assertIn("unapproved_original_execution",I.INITIALIZER.compare(n,wrong,v,c,0))
        for field in (383,391,392,393,399,400,401,402,403,405,418,419,421):
            wrong=copy.deepcopy(n);wrong["extra"][field]^=1
            self.assertIn("native_walker_frame_order_and_boundary",I.INITIALIZER.compare(wrong,o,v,c,0))
        badn=copy.deepcopy(n);bado=copy.deepcopy(o)
        for result in (badn,bado):
            memory=bytearray(result["memory"]);P.write32(I.INITIALIZER.process(),memory,v[0][4]-140,0);result["memory"]=bytes(memory)
        self.assertIn("independent_memory_contract",I.INITIALIZER.compare(badn,bado,v,c,0))

    def test_changed_real_table_and_disabled_boundary_are_not_success(self):
        c,v,o,n=self.sample()
        memory=bytearray(v[3]);offset=I.TABLE-I.INITIALIZER.process()["base"]
        struct.pack_into("<I",memory,offset+4,0x6EDC0C)
        _,_,bad_o,bad_n=self.sample(vector=(*v[:3],bytes(memory)))
        self.assertIn("error",bad_o);self.assertEqual(bad_n["exit_code"],94)
        for variable,code in (("PSYCHONAUTS_DISABLE_BOUNDARY",83),("PSYCHONAUTS_RAW_SEH_ABI",82)):
            _,_,_,bad=self.sample(env=dict(os.environ,**{variable:"1"}))
            self.assertEqual(bad["exit_code"],code)

    @unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1","requires local ARM64 toolchain/QEMU")
    def test_544_arm64_cases_and_real_stopping_state(self):
        self.assertTrue(self.arm["success"],self.arm)
        self.assertEqual(self.arm["totals"],{"passed":544,"failed":0,"errors":0})
        for opt in ("O0","O2"):
            for index in (0,1,2,6):
                c,v,o,n=self.sample(index,target="aarch64",opt=opt)
                self.assertEqual(I.INITIALIZER.compare(n,o,v,c,index),[])
