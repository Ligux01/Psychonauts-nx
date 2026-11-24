"""Isolated filter registration, prior-pointer return, exact memory and no callback execution."""
import copy
import os
from pathlib import Path
import struct
import unittest
from unittest import mock
from tools.contracts import filter_contract as F;from tools.contracts import startup_spec as K;from tools.pipeline import function_manifest as M;from tools.validation import validate_manifest as W
from tools.validation import validate_sh2_backend as S;from tools.contracts import guest_process as P
from tools.pipeline.arm64_audit import binary_name,target_settings
MANIFEST=W.V.ROOT/"manifests/functions/filter_initializer.json"


class FilterContractTests(unittest.TestCase):
    def test_only_one_reviewed_import_and_no_callback_translation(self):
        m=M.load(MANIFEST)
        self.assertEqual(set(m["functions"]),{"filter_initializer"})
        self.assertEqual(m["imports"],K.FILTER_IMPORTS)
        self.assertEqual(len(F.cases()),9)

    def test_wrong_import_name_and_abi_rejected(self):
        for field,value in (("dll","UNKNOWN.dll"),("stack_arguments",0),("token","0xfe000000")):
            m=copy.deepcopy(M.load(MANIFEST));m["imports"]["SetUnhandledExceptionFilter"][field]=value
            with self.assertRaises(ValueError):M.validate(m)

    def test_recovered_entry_requires_pointer_provenance(self):
        self.assertEqual(M.CONTRACTS["filter-v1"]["recovered_entries"],{"filter_initializer":0x701EB0})

    def test_repeatable_previous_filter_inputs(self):
        for i in (0,8,9,136):
            self.assertEqual(F.make_case(i),F.make_case(i))
            self.assertEqual(F.services(F.make_case(i),i),F.services(F.make_case(i),i))


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class FilterExecutionIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.report=W.run_group("filter-initializer",MANIFEST,128)

    def test_real_initializer_compiles_executes_and_agrees(self):
        r=self.report
        self.assertTrue(r["success"],r["stage_error"])
        self.assertEqual(r["totals"],{"passed":548,"failed":0,"errors":0})
        self.assertEqual((r["translated_functions"],r["translated_instructions"]),(1,4))
        self.assertTrue(all(row["all_instructions_exercised"] for row in r["results"]))
        self.assertEqual(r["catalog"]["functions"][0]["mapping_source"],"reviewed_initializer_pointer")

    @staticmethod
    def original():
        import pefile,capstone
        pe=pefile.PE(data=S.R.verify_input());raw=pe.get_data(K.FILTER_ENTRY-pe.OPTIONAL_HEADER.ImageBase,14);pe.close()
        md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
        return {K.FILTER_ENTRY:raw},{K.FILTER_ENTRY:list(md.disasm(raw,K.FILTER_ENTRY))}

    def test_state_return_and_callback_trace_mutations_are_detected(self):
        code,ins=self.original();v,o,c=W.vector_and_oracle("filter-v1",1,code,ins)
        n=S.native(W.BUILD/"filter-initializer"/binary_name("O0"),v,K.FILTER_ENTRY,extra_words=47,input_words=F.services(c,1))
        self.assertEqual(F.compare(n,o,v,c,1),[])
        for index in (8,9,10,12,45,46):
            damaged=copy.deepcopy(n);damaged["extra"][index]^=1
            self.assertIn("native_registration_or_import_trace",F.compare(damaged,o,v,c,1))
        wrong=copy.deepcopy(o);wrong["registered"]^=1
        self.assertIn("oracle_registration",F.compare(n,wrong,v,c,1))

    def test_wrong_boundary_identity_or_unknown_import_fails_before_execution_or_lookup(self):
        m=copy.deepcopy(M.load(MANIFEST));m["functions"]["filter_initializer"]["size"]+=1
        with mock.patch.object(W.C,"compile_group") as compiler:
            with self.assertRaises(ValueError):W.build(m,"filter-initializer")
            compiler.assert_not_called()
        c=F.make_case(0);v=F.make_vector(c,0);memory=bytearray(v[3])
        struct.pack_into("<I",memory,0x700018-F.process()["base"],0xFE000090)
        n=S.native(W.BUILD/"filter-initializer"/binary_name("O0"),(*v[:3],bytes(memory)),
                   K.FILTER_ENTRY,extra_words=47,input_words=F.services(c,0))
        self.assertEqual(n["exit_code"],83)

    @unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1","requires completed filter ARM64 build")
    def test_arm64_artifacts_against_fresh_original_x86(self):
        code,ins=self.original();runner=target_settings("aarch64")[3]
        for opt in ("O0","O2"):
            binary=W.BUILD/"filter-initializer"/binary_name(opt,"aarch64")
            self.assertEqual(int.from_bytes(binary.read_bytes()[18:20],"little"),183)
            for mode in ("binary","flat"):
                env=dict(os.environ);env.pop("PSYCHONAUTS_TEST_FLAT",None)
                if mode=="flat":env["PSYCHONAUTS_TEST_FLAT"]="1"
                for index in (0,1,6,8):
                    v,o,c=W.vector_and_oracle("filter-v1",index,code,ins)
                    n=S.native(binary,v,K.FILTER_ENTRY,extra_words=47,input_words=F.services(c,index),env=env,runner=runner)
                    self.assertEqual(F.compare(n,o,v,c,index),[])


if __name__=="__main__":unittest.main()
