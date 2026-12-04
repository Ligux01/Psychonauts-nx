"""Real first-initializer execution and existing startup/dispatch regressions."""
import copy
import json
import os
from pathlib import Path
import unittest
from tools.contracts import first_initializer_contract as F;from tools.contracts import initializer_spec as J;from tools.pipeline import function_manifest as M
from tools.validation import validate_manifest as W;from tools.validation import validate_sh2_backend as S;from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K
from tools.pipeline.arm64_audit import binary_name,target_settings
MANIFEST=W.V.ROOT/"manifests/functions/crt_first_initializer.json"


class FirstInitializerMetadata(unittest.TestCase):
    def test_reviewed_closure_retains_original_ranges_and_automatic_dispatch(self):
        m=M.load(MANIFEST);c=M.CONTRACTS["crt-first-initializer-v1"]
        self.assertEqual(len(m["functions"]),11)
        self.assertNotIn(J.ROOT,c["manual_functions"])
        self.assertIn(J.NEXT,c["manual_functions"])
        self.assertEqual(c["callback_dependencies"],{"crt_initterm_e":["first_initializer"]})
        self.assertEqual(c["runtime_indirect_stops"],{0x6EDC40})
        self.assertNotIn(J.DATA_IAT,{int(i["iat"],16) for i in m["imports"].values()})

    def test_unreviewed_range_and_import_edits_are_rejected(self):
        for field,value in (("size",224),("address","0x6ed6bf"),("sha256","0"*64)):
            m=M.load(MANIFEST);m["functions"]["first_initializer"][field]=value
            with self.assertRaises(ValueError):F.INITIALIZER.verify_imports(b"",m)
        m=M.load(MANIFEST);m["imports"]["__p__fmode"]["token"]="0xfe000180"
        with self.assertRaises(ValueError):M.validate(m)


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class FirstInitializerExecution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (W.V.ROOT/"build/fixtures/phase13").mkdir(parents=True,exist_ok=True)
        cls.report=W.run_group("crt-first-initializer",MANIFEST,32)
        cls.arm=W.run_group("crt-first-initializer",MANIFEST,32,target="aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else None
        import capstone
        m=M.load(MANIFEST);data=W.R.verify_input()
        import pefile
        pe=pefile.PE(data=data);md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
        cls.code={int(f["address"],16):pe.get_data(int(f["address"],16)-0x400000,f["size"]) for f in m["functions"].values()}
        pe.close();cls.ins={a:list(md.disasm(raw,a)) for a,raw in cls.code.items()}

    def sample(self,index=0,target="native",opt="O0",env=None,vector=None):
        from unittest.mock import patch
        c=F.INITIALIZER.make_case(index);v=F.INITIALIZER.make_vector(c,index) if vector is None else vector
        # Replay the same explicit frontier selection in independent environments.
        with patch.dict(os.environ,env or {},clear=False):
            o=F.INITIALIZER.oracle(self.code,self.ins,v,c,index)
        n=S.native(W.BUILD/"crt-first-initializer"/binary_name(opt,target),v,K.CRT_HANDOFF,
            extra_words=F.INITIALIZER.EXTRA_WORDS,input_words=F.INITIALIZER.services(c,index),
            runner=target_settings(target)[3],env=env)
        return c,v,o,n

    def test_original_initializer_returns_into_real_table_walker(self):
        self.assertTrue(self.report["success"],self.report)
        self.assertEqual(self.report["totals"],{"passed":160,"failed":0,"errors":0})
        for index in range(8):
            c,v,o,n=self.sample(index)
            self.assertEqual(F.INITIALIZER.compare(n,o,v,c,index),[])
            self.assertIn(0x6ED79E,o["trace"])
            self.assertEqual(o["initializer"][8:12],[3,1,1,1])
            self.assertEqual(o["initializer"][39:42],[1,v[0][4]-136,0])
            self.assertEqual(o["stopped_eip"],J.NEXT)
            self.assertNotIn(J.NEXT,o["trace"])
            self.assertNotIn(0x6ED514,o["trace"])
            self.assertEqual([r[0] for r in o["crt_services"]],[0xFE000100,0xFE000110,0xFE000120,0xFE000130,0xFE000160])

    def test_each_encountered_service_can_stop_before_effect_or_return(self):
        # Concrete executed frontiers from unsupported app-type through FP setup.
        evidence=[]
        for token,site in ((0xFE000100,0x6ED724),(0xFE000110,0x6ED72C),
                           (0xFE000120,0x6ED73E),(0xFE000130,0x6ED74C),(0xFE000160,0x6EE012)):
            env=dict(os.environ,PSYCHONAUTS_INIT_STOP_TOKEN=hex(token))
            for target in (("native","aarch64") if self.arm else ("native",)):
                c,v,o,n=self.sample(target=target,env=env)
                self.assertNotIn("error",o);self.assertNotIn("error",n)
                self.assertEqual(o["stop"][:2],[8,token]);self.assertEqual(o["initializer"][9],0)
                self.assertEqual(n["memory"],o["memory"]);self.assertEqual(n["registers"],o["state"][:8])
                self.assertIn(site,o["trace"])
                # Existing stop wire and complete walker state must match.
                self.assertEqual(n["extra"][375:383],o["stop"])
                self.assertEqual(n["extra"][383:651],o["initializer"])
                evidence.append({"target":target,"token":hex(token),"site":hex(site),
                    "original_instructions_executed":len(o["trace"]),"completed_callbacks":0,
                    "memory_registers_and_walker_match":True})
        (W.V.ROOT/"build/fixtures/phase13/frontiers.json").write_text(json.dumps(evidence,indent=2)+"\n")

    def test_mode_variables_encoding_and_fp_state_have_independent_postconditions(self):
        c,v,o,n=self.sample()
        self.assertEqual(P.read32(F.process(),v[3],J.CRT),0x4000)
        self.assertEqual(P.read32(F.process(),n["memory"],J.CRT),0)
        self.assertEqual(P.read32(F.process(),n["memory"],J.CRT+12),2)
        self.assertEqual(P.read32(F.process(),n["memory"],0x796154)^c["encoding_key"],0xFFFFFFFF)
        self.assertEqual(o["fp_control"],0x27F)
        # A shared erroneous result is rejected even if native/oracle agree.
        badn=copy.deepcopy(n);bado=copy.deepcopy(o)
        for result in (badn,bado):
            memory=bytearray(result["memory"]);P.write32(F.process(),memory,0x796154,0);result["memory"]=bytes(memory)
        self.assertIn("independent_data_contract",F.INITIALIZER.compare(badn,bado,v,c,0))
        bad=copy.deepcopy(n);bad["extra"][651]^=1
        self.assertIn("native_execution_trace",F.INITIALIZER.compare(bad,o,v,c,0))

    def test_recovered_call_provenance_and_indirect_stop_sites_are_exact(self):
        from tools.pipeline import discover_sh2_functions as D
        m=M.load(MANIFEST);c=M.CONTRACTS["crt-first-initializer-v1"]
        kwargs=dict(audited={n:(int(f["address"],16),f["size"],f["sha256"]) for n,f in m["functions"].items()},
            destination=W.V.ROOT/"build/fixtures/phase13/provenance-negative",
            mapping_names=c["mapping_names"],recovered_entries=c["recovered_entries"],
            prefixes=c["prefixes"],import_tails=c["import_tails"],
            verified_imports={int(i["site"],16):int(i["iat"],16) for i in m["imports"].values()},
            verified_boundaries={int(i["site"],16):int(i["target"],16) for i in m["boundaries"].values()},
            runtime_indirect_stops=c["runtime_indirect_stops"])
        wrong=dict(c["recovered_calls"]);wrong["internal_empty_walk"]=0x6ED76B
        with self.assertRaisesRegex(ValueError,"provenance"):D.discover_real(**kwargs,recovered_calls=wrong)
        kwargs["runtime_indirect_stops"]={0x6EDC26}
        with self.assertRaisesRegex(ValueError,"indirect CALL"):D.discover_real(**kwargs,recovered_calls=c["recovered_calls"])

    def test_unresolved_second_callback_and_original_abi_checks_fail_closed(self):
        for variable,code in (("PSYCHONAUTS_DISABLE_BOUNDARY",83),("PSYCHONAUTS_RAW_SEH_ABI",82)):
            c,v,o,n=self.sample(env=dict(os.environ,**{variable:"1"}))
            self.assertEqual(n["exit_code"],code)
        c,v,o,n=self.sample()
        memory=bytearray(v[3])
        # Imported data is a guest pointer, never an executable token.
        import struct
        struct.pack_into("<I",memory,J.DATA_IAT-F.process()["base"],0x02005000)
        _,_,bado,badn=self.sample(vector=(*v[:3],bytes(memory)))
        self.assertIn("error",bado);self.assertIn("error",badn)
        self.assertFalse(P.accessible(F.process()["regions"],J.CRT,4,P.X))

    @unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1","requires local ARM64 toolchain/QEMU")
    def test_arm64_executes_generated_callback_and_returns_identically(self):
        self.assertTrue(self.arm["success"],self.arm)
        self.assertEqual(self.arm["totals"],{"passed":160,"failed":0,"errors":0})
        for opt in ("O0","O2"):
            c,v,o,n=self.sample(target="aarch64",opt=opt)
            self.assertEqual(F.INITIALIZER.compare(n,o,v,c,0),[])
