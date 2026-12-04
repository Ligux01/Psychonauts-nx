"""Real CRT locking/initializer boundaries and strict discovery regression controls."""
import copy
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from tools.contracts import crt_lock_contract as L;from tools.contracts import startup_spec as K;from tools.contracts import guest_process as P
from tools.pipeline import function_manifest as M;from tools.validation import validate_manifest as W;from tools.validation import validate_sh2_backend as S;from tools.pipeline import discover_sh2_functions as D
from tools.pipeline.arm64_audit import target_settings,binary_name
MANIFEST=W.V.ROOT/"manifests/functions/crt_lock.json"


class LockMetadataTests(unittest.TestCase):
    def test_manifest_exact_import_abi_tail_and_boundary_contracts(self):
        m=M.load(MANIFEST)
        self.assertEqual(len(m["functions"]),5);self.assertEqual(len(m["imports"]),7)
        for field,value in (("stack_arguments",2),("iat","0x700024"),("token","0xfe000010")):
            wrong=copy.deepcopy(m);wrong["imports"]["InterlockedCompareExchange"][field]=value
            with self.assertRaises(ValueError):M.validate(wrong)
        wrong=copy.deepcopy(m);wrong["boundaries"]["post_lock"]["target"]="0x6ed556"
        with self.assertRaises(ValueError):M.validate(wrong)

    def test_exact_lock_identity_is_checked_before_pe_access(self):
        for field,value in (("size",214),("address","0x6ed481"),("sha256","0"*64)):
            m=M.load(MANIFEST);m["functions"]["crt_lock"][field]=value
            with mock.patch("pefile.PE") as parser:
                with self.assertRaises(ValueError):L.LOCK.verify_imports(b"",m)
                parser.assert_not_called()

    def test_new_import_tail_rule_remains_exact(self):
        root=W.V.ROOT/"build/test-work/lock-discovery-tests";root.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=root) as folder:
            path=Path(folder);raw=bytes.fromhex("ff 25 04 10 01 00")
            W.V.write_synthetic_pe(raw,path/"fixture.exe");W.P.prepare_file(path/"fixture.exe",path/"fixture.xbe")
            spec={"entry":W.V.CODE,"size":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"name":"tail"}
            with self.assertRaises(ValueError):D.analyze(path/"fixture.xbe",[spec])
            spec["verified_import_tail"]=0x11004
            result=D.analyze(path/"fixture.xbe",[spec])
            self.assertFalse(result["blocked"])
            self.assertEqual(result["import_calls"],[{"site":W.V.CODE,"iat":0x11004}])
            spec["verified_import_tail"]+=4
            with self.assertRaises(ValueError):D.analyze(path/"fixture.xbe",[spec])

    def test_cases_explicitly_cover_owner_states_and_bounded_contention(self):
        cases=[L.LOCK.make_case(i) for i in range(len(L.LOCK.cases()))]
        self.assertEqual({(c["mode"],c["state"]) for c in cases},{(m,s) for m in ("free","own","other") for s in (0,1,2)})
        self.assertEqual(L.LOCK.make_case(143),L.LOCK.make_case(143))


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class OriginalLockIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=W.run_group("crt-lock",MANIFEST,128)
        cls.arm=W.run_group("crt-lock",MANIFEST,128,target="aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else None
        import pefile,capstone
        pe=pefile.PE(data=S.R.verify_input());md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
        ranges=[K.CRT_LOCK_RANGE,K.SEH_RANGES["seh_prolog"],*K.CRT_LOCK_THUNKS.values()]
        cls.code={a:pe.get_data(a-0x400000,n) for a,n,_ in ranges};pe.close()
        cls.instructions={a:list(md.disasm(raw,a)) for a,raw in cls.code.items()}

    def sample(self,index=0,*,target="native",opt="O0",case=None,env=None,vector=None):
        c=L.LOCK.make_case(index) if case is None else case
        v=L.LOCK.make_vector(c,index) if vector is None else vector
        o=L.LOCK.oracle(self.code,self.instructions,v,c,index)
        n=S.native(W.BUILD/"crt-lock"/binary_name(opt,target),v,K.CRT_HANDOFF,extra_words=L.LOCK.EXTRA_WORDS,
                   input_words=L.LOCK.services(c,index),runner=target_settings(target)[3],env=env)
        return c,v,o,n

    def test_576_native_comparisons_and_exact_boundary_limited_coverage(self):
        self.assertTrue(self.report["success"],self.report)
        self.assertEqual(self.report["totals"],{"passed":576,"failed":0,"errors":0})
        self.assertEqual((self.report["translated_functions"],self.report["translated_instructions"]),(5,89))
        for r in self.report["results"]:
            self.assertFalse(r["all_instructions_exercised"])
            self.assertTrue(r["all_reachable_instructions_exercised"])
            self.assertEqual(r["conditional_outcomes_covered"],11)
            self.assertEqual(r["instruction_coverage"]["observed"],75)
            self.assertEqual(r["instruction_coverage"]["not_executed_before_dependencies"],14)

    def test_real_acquisition_reentry_state_guards_and_dependency_frames(self):
        for index in (0,1,3,4,6,7):
            c,v,o,n=self.sample(index)
            self.assertEqual(L.LOCK.compare(n,o,v,c,index),[])
            self.assertIn(0x6ED4C4,o["trace"])
            self.assertEqual(o["events"][0][6],c["lock"])
            if c["state"]==0:
                self.assertEqual(o["stop"][0],1);self.assertIn(0x6EDDE4,o["trace"])
                self.assertEqual(o["stop"][5],1)
                self.assertEqual(o["events"][-1][3:5],[0x701EA4,0x701EB4])
            if c["state"]==1:
                self.assertEqual(o["stop"][0],2);self.assertIn(0x6EDC1A,o["trace"])
                self.assertEqual(o["events"][-1][3],31)

    def test_release_and_nested_release_skip_are_real_preinitialized_paths(self):
        for index in (6,7,10,13,15):
            c,v,o,n=self.sample(index)
            self.assertEqual(L.LOCK.compare(n,o,v,c,index),[])
            self.assertEqual(o["stop"][:2],[5,0x6ED555])
            self.assertNotIn(0x6ED555,o["trace"])
            if c["mode"]=="free":
                self.assertIn(0x6ED54F,o["trace"])
                self.assertEqual(o["events"][-1][0],3)
                self.assertEqual(o["after_returns"][-1][:4],[0x6ED54F,0x6ED555,v[0][4]-124,c["owner"]])
                self.assertEqual(o["stop"][4],0)
            else:
                self.assertNotIn(0x6ED54F,o["trace"])
                self.assertEqual(o["stop"][4],c["owner"])
            self.assertEqual(P.read32(L.LOCK.process(),n["memory"],L.ALREADY),1)

    def test_contention_retries_three_times_then_stops_without_acquisition(self):
        for index in (2,5,8,11):
            c,v,o,n=self.sample(index)
            self.assertEqual(L.LOCK.compare(n,o,v,c,index),[])
            self.assertEqual(o["trace"].count(0x6ED4BE),4)
            self.assertEqual(o["trace"].count(0x6ED4DE),3)
            self.assertEqual(o["stop"][0],4);self.assertEqual(o["stop"][7],4)
            self.assertEqual(o["stop"][4:7],[c["lock"],c["state"],c["already"]])
            self.assertNotIn(0x6ED4E3,o["trace"])
            self.assertTrue(all(row[6]==c["lock"] and row[7]==c["lock"] and row[10]==0 for row in o["events"] if row[0]==1))

    def test_readonly_dependency_audit_distinguishes_thunks_and_imported_bodies(self):
        from tools.pipeline import audit_crt_lock as A
        import json
        report=A.audit()
        self.assertTrue(report["input_unchanged"])
        self.assertEqual(report["globals_original_values"],{"0x796148":0,"0x796144":0,"0x795e00":0})
        self.assertEqual(len(report["functions"]),5)
        self.assertFalse(report["dll_implementation_in_executable"])
        self.assertTrue(all(not row["executed"] for row in report["initializer_tables"]))
        self.assertEqual(json.loads((W.V.ROOT/"build/fixtures/phase11/lock-audit.json").read_text()),report)

    def test_no_initializer_body_or_fabricated_success_executes(self):
        for index in range(16):
            c,v,o,n=self.sample(index)
            self.assertNotIn(0x6ED514,o["trace"]);self.assertNotIn(0x6ED4F3,o["trace"])
            self.assertNotIn(0x6EDDDE,o["trace"])
            self.assertNotIn(0x6ED6BE,o["trace"]);self.assertNotIn(0x6ED51A,o["trace"])
            self.assertEqual(L.LOCK.compare(n,o,v,c,index),[])

    def test_common_wrong_cas_return_memory_and_native_branch_trace_fail(self):
        c,v,o,n=self.sample(0)
        badn=copy.deepcopy(n);bado=copy.deepcopy(o)
        for result in (badn,bado):
            memory=bytearray(result["memory"]);P.write32(L.LOCK.process(),memory,L.LOCK_WORD,0xDEADBEEF);result["memory"]=bytes(memory)
        self.assertIn("independent_memory",L.LOCK.compare(badn,bado,v,c,0))
        wrong=copy.deepcopy(o);wrong["trace"].append(0x6ED514)
        self.assertIn("crossed_unsupported_dependency",L.LOCK.compare(n,wrong,v,c,0))
        wrong=copy.deepcopy(o);wrong["after_returns"][1][3]^=1
        self.assertIn("independent_original_returns",L.LOCK.compare(n,wrong,v,c,0))
        for field in (71,72,73,75,80,83,86,215,218,311,375):
            wrong=copy.deepcopy(n);wrong["extra"][field]^=1
            self.assertIn("native_control_flow_returns_or_boundary",L.LOCK.compare(wrong,o,v,c,0))

    def test_invalid_cas_pointer_and_missing_boundary_fail_closed(self):
        for address in (0,0x400000,L.LOCK_WORD+1,0xFFFFFFFC):
            c,v,o,n=self.sample(0,case=dict(L.LOCK.make_case(0),_bad_pointer=address),
                                 env=dict(os.environ,PSYCHONAUTS_CAS_BAD_POINTER=str(address)))
            self.assertIn("error",o);self.assertEqual(n["exit_code"],93)
        for variable,code in (("PSYCHONAUTS_DISABLE_BOUNDARY",83),("PSYCHONAUTS_RAW_SEH_ABI",82)):
            c,v,o,n=self.sample(0,env=dict(os.environ,**{variable:"1"}))
            self.assertEqual(n["exit_code"],code)

    def test_unknown_import_token_cannot_become_a_success(self):
        c=L.LOCK.make_case(0);v=L.LOCK.make_vector(c,0)
        memory=bytearray(v[3]);struct_offset=0x700020-L.LOCK.process()["base"]
        import struct
        struct.pack_into("<I",memory,struct_offset,0xFE0000D0)
        c,v,o,n=self.sample(vector=(*v[:3],bytes(memory)))
        self.assertIn("error",o);self.assertEqual(n["exit_code"],83)

    @unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1","requires local ARM64 toolchain/QEMU")
    def test_576_arm64_comparisons_and_failure_controls(self):
        self.assertTrue(self.arm["success"],self.arm)
        self.assertEqual(self.arm["totals"],{"passed":576,"failed":0,"errors":0})
        for index in (0,1,2,3,4,6,7,10,12):
            for opt in ("O0","O2"):
                c,v,o,n=self.sample(index,target="aarch64",opt=opt)
                self.assertEqual(L.LOCK.compare(n,o,v,c,index),[])
        c,v,o,n=self.sample(0,target="aarch64",case=dict(L.LOCK.make_case(0),_bad_pointer=0),
                           env=dict(os.environ,PSYCHONAUTS_CAS_BAD_POINTER="0"))
        self.assertIn("error",o);self.assertEqual(n["exit_code"],93)
