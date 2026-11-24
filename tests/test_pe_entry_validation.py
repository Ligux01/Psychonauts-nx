"""Real entry execution, exact handoff evidence and boundary failure controls."""
import copy
import os
from pathlib import Path
import unittest
from tools.contracts import pe_entry_contract as E;from tools.contracts import startup_spec as K;from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M
from tools.validation import validate_sh2_backend as S
from tools.pipeline.arm64_audit import binary_name,target_settings
MANIFEST=W.V.ROOT/"manifests/functions/pe_entry.json"


class EntryContractTests(unittest.TestCase):
    def test_manifest_contains_real_entry_and_helper_but_no_translated_crt(self):
        m=M.load(MANIFEST)
        self.assertEqual(set(m["functions"]),{"pe_entry","startup_cookie"})
        self.assertEqual(sum(f["size"] for f in m["functions"].values()),160)
        self.assertEqual(m["boundaries"],K.BOUNDARIES)

    def test_changed_boundary_site_or_target_is_rejected(self):
        for field,value in (("site","0x6ed79f"),("target","0x6ed481")):
            m=copy.deepcopy(M.load(MANIFEST));m["boundaries"]["crt_handoff"][field]=value
            with self.assertRaises(ValueError):M.validate(m)

    def test_missing_cookie_dependency_cannot_be_approved(self):
        m=copy.deepcopy(M.load(MANIFEST));m["functions"]["pe_entry"]["dependencies"]["direct"]=[]
        with self.assertRaises(ValueError):M.validate(m)

    def test_import_declarations_belong_to_the_cookie_not_entry(self):
        m=M.load(MANIFEST)
        self.assertEqual(m["functions"]["pe_entry"]["dependencies"]["indirect"],[])
        self.assertEqual(len(m["functions"]["startup_cookie"]["dependencies"]["indirect"]),5)


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class EntryExecutionIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.report=W.run_group("pe-entry",MANIFEST,128)

    def test_actual_entry_helper_and_boundary_execute(self):
        r=self.report
        self.assertTrue(r["success"],r["stage_error"])
        self.assertEqual(r["totals"],{"passed":624,"failed":0,"errors":0})
        self.assertEqual((r["translated_functions"],r["translated_instructions"]),(2,55))
        self.assertTrue(all(row["all_instructions_exercised"] and row["conditional_outcomes_covered"]==8 for row in r["results"]))
        self.assertEqual(r["catalog"]["execution_boundaries"],[{"site":K.RETURN,"target":K.CRT_HANDOFF}])

    @staticmethod
    def original():
        import pefile,capstone
        pe=pefile.PE(data=S.R.verify_input());md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
        code={a:pe.get_data(a-pe.OPTIONAL_HEADER.ImageBase,n) for a,n in ((K.PE_ENTRY,10),(K.ENTRY,150))}
        pe.close()
        return code,{a:list(md.disasm(raw,a)) for a,raw in code.items()}

    def test_disabled_boundary_and_direct_helper_substitution_fail(self):
        case=E.make_case(0);vector=E.make_vector(case,0);binary=W.BUILD/"pe-entry"/binary_name("O0")
        n=S.native(binary,vector,K.PE_ENTRY,extra_words=57,input_words=E.services(case,0),
                   env=dict(os.environ,PSYCHONAUTS_DISABLE_BOUNDARY="1"))
        self.assertEqual(n["exit_code"],83)
        n=S.native(binary,vector,K.ENTRY,extra_words=57,input_words=E.services(case,0))
        self.assertIn("error",n)

    def test_handoff_and_call_trace_mutations_are_detected(self):
        code,ins=self.original();vector,original,case=W.vector_and_oracle("pe-entry-v1",0,code,ins)
        native=S.native(W.BUILD/"pe-entry"/binary_name("O0"),vector,K.PE_ENTRY,extra_words=57,input_words=E.services(case,0))
        self.assertEqual(E.compare(native,original,vector,case,0),[])
        for index in (1,45,48,50,51,52,53,54,55,56):
            damaged=copy.deepcopy(native);damaged["extra"][index]^=1
            self.assertIn("native_handoff_or_call_trace",E.compare(damaged,original,vector,case,0))
        original["stopped_eip"]+=1
        self.assertIn("oracle_handoff",E.compare(native,original,vector,case,0))

    @unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1","requires completed ARM64 entry build")
    def test_existing_arm64_entry_binaries_against_original_x86(self):
        code,ins=self.original();runner=target_settings("aarch64")[3]
        for opt in ("O0","O2"):
            binary=W.BUILD/"pe-entry"/binary_name(opt,"aarch64")
            self.assertEqual(int.from_bytes(binary.read_bytes()[18:20],"little"),183)
            for mode in ("binary","flat"):
                env=dict(os.environ);env.pop("PSYCHONAUTS_TEST_FLAT",None)
                if mode=="flat":env["PSYCHONAUTS_TEST_FLAT"]="1"
                for index in (0,2,15,24):
                    vector,original,case=W.vector_and_oracle("pe-entry-v1",index,code,ins)
                    native=S.native(binary,vector,K.PE_ENTRY,extra_words=57,input_words=E.services(case,index),env=env,runner=runner)
                    self.assertEqual(E.compare(native,original,vector,case,index),[])


if __name__=="__main__":unittest.main()
