"""Reviewed original SEH frame installation/restoration and stopped CRT execution."""
import copy
import os
from pathlib import Path
import unittest
from unittest import mock
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.contracts import seh_contract as T;from tools.contracts import startup_spec as K
from tools.validation import validate_sh2_backend as S;from tools.contracts import guest_process as P
from tools.pipeline.arm64_audit import binary_name,target_settings
GROUPS=(("seh-prolog","seh_prolog","seh-prolog-v1",T.PROLOG),
        ("seh-epilog","seh_epilog","seh-epilog-v1",T.EPILOG),
        ("crt-prefix","crt_prefix","crt-prefix-v1",T.PREFIX))


class SehManifestTests(unittest.TestCase):
    def test_helpers_use_special_reviewed_conventions(self):
        for group,name,contract,adapter in GROUPS:
            m=M.load(W.V.ROOT/("manifests/functions/"+name+".json"))
            self.assertNotEqual(m["functions"][m["groups"][group]["root"]]["abi"]["calling_convention"],"cdecl")
            self.assertEqual(len(adapter.cases()),9)

    def test_ordinary_cdecl_does_not_approve_frame_allocation(self):
        m=M.load(W.V.ROOT/"manifests/functions/seh_prolog.json")
        m["functions"]["seh_prolog"]["abi"]["calling_convention"]="cdecl"
        with self.assertRaises(ValueError):M.validate(m)

    def test_missing_helper_or_extra_import_is_rejected(self):
        m=M.load(W.V.ROOT/"manifests/functions/crt_prefix.json")
        m["functions"]["crt_prefix"]["dependencies"]["direct"]=[]
        with self.assertRaises(ValueError):M.validate(m)
        m=M.load(W.V.ROOT/"manifests/functions/crt_prefix.json")
        m["imports"]["GetStartupInfoA"]["stack_arguments"]=0
        with self.assertRaises(ValueError):M.validate(m)

    def test_changed_address_size_or_digest_rejected_before_pe_parsing(self):
        for field,value in (("address","0x6edb91"),("size",70),("sha256","0"*64)):
            m=M.load(W.V.ROOT/"manifests/functions/seh_prolog.json");m["functions"]["seh_prolog"][field]=value
            with mock.patch("pefile.PE") as parser:
                with self.assertRaises(ValueError):T.PROLOG.verify_imports(b"",m)
                parser.assert_not_called()

    def test_reproducible_vectors_do_not_use_host_time_or_identifiers(self):
        for adapter in (T.PROLOG,T.EPILOG,T.PREFIX):
            for index in (0,8,136):
                self.assertEqual(adapter.make_case(index),adapter.make_case(index))
                self.assertEqual(adapter.services({},index),[0]*8)


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class SehExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reports={}
        for group,name,contract,adapter in GROUPS:
            cls.reports[group]=W.run_group(group,W.V.ROOT/("manifests/functions/"+name+".json"),128)

    @staticmethod
    def original_maps():
        import pefile,capstone
        pe=pefile.PE(data=S.R.verify_input());md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
        all_code={a:pe.get_data(a-0x400000,n) for a,n in ((K.SEH_PROLOG,69),(K.SEH_EPILOG,20),(K.CRT_HANDOFF,30))}
        pe.close()
        return all_code,{a:list(md.disasm(raw,a)) for a,raw in all_code.items()}

    def selected(self,group,contract,index):
        code,ins=self.original_maps()
        selected={K.CRT_HANDOFF,K.SEH_PROLOG} if group=="crt-prefix" else {K.SEH_PROLOG} if group=="seh-prolog" else {K.SEH_EPILOG}
        return W.vector_and_oracle(contract,index,{a:raw for a,raw in code.items() if a in selected},
                                  {a:seq for a,seq in ins.items() if a in selected})

    def test_original_helpers_and_crt_prefix_compile_execute_and_agree(self):
        for group,name,contract,adapter in GROUPS:
            with self.subTest(group=group):
                r=self.reports[group];self.assertTrue(r["success"],r["stage_error"])
                self.assertEqual(r["totals"],{"passed":548,"failed":0,"errors":0})
                self.assertEqual((r["translated_functions"],r["translated_instructions"]),
                                 (2,30) if group=="crt-prefix" else (1,21) if group=="seh-prolog" else (1,11))
                self.assertTrue(all(row["all_instructions_exercised"] for row in r["results"]))
                if group=="crt-prefix":
                    prefix=next(f for f in r["catalog"]["functions"] if f["name"]=="crt_prefix")
                    self.assertEqual(prefix["prefix_stop"],K.CRT_PREFIX_REVIEW["crt_prefix"])

    def test_original_registration_record_and_return_frame_are_not_invented(self):
        v,o,c=self.selected("seh-prolog","seh-prolog-v1",1);p=T.process();h=v[0][4]
        self.assertEqual(P.read32(p,o["memory"],K.TIB),h-8)
        self.assertEqual(P.read32(p,o["memory"],h-8),c["head"])
        self.assertEqual(P.read32(p,o["memory"],h-4),K.SEH_HANDLER)
        self.assertEqual(P.read32(p,o["memory"],h),K.SEH_SCOPE^c["cookie"])
        self.assertEqual(P.read32(p,o["memory"],h+4),0xFFFFFFFE)
        self.assertEqual(P.read32(p,o["memory"],h+8),v[0][5])
        self.assertEqual(o["state"][5],h+8)
        self.assertEqual(o["fs_writes"],[(K.TIB,4,h-8)])

    def test_epilogue_restores_an_original_produced_frame(self):
        v,o,c=self.selected("seh-epilog","seh-epilog-v1",5);p=T.process()
        self.assertEqual(P.read32(p,o["memory"],K.TIB),c["head"])
        self.assertNotEqual(P.read32(p,v[3],K.TIB),c["head"])
        with mock.patch.object(T,"run_original",return_value={"error":"blocked"}):
            with self.assertRaises(ValueError):T.EPILOG.make_vector(c,5)

    def test_full_memory_frame_and_trace_mutations_are_detected(self):
        for group,name,contract,adapter in GROUPS:
            v,o,c=self.selected(group,contract,1)
            n=S.native(W.BUILD/group/binary_name("O0"),v,adapter.entry,extra_words=55,input_words=[0]*8)
            self.assertEqual(adapter.compare(n,o,v,c,1),[])
            for index in (45,46,47,48,50,51,52,53,54):
                damaged=copy.deepcopy(n);damaged["extra"][index]^=1
                self.assertIn("native_frame_or_boundary_trace",adapter.compare(damaged,o,v,c,1))
            damaged=copy.deepcopy(n);memory=bytearray(n["memory"]);memory[-4096]^=1;damaged["memory"]=bytes(memory)
            self.assertIn("independent_memory_contract",adapter.compare(damaged,o,v,c,1))
            wrong=copy.deepcopy(o);wrong["fs_writes"]=[]
            self.assertIn("original_fs_chain_write",adapter.compare(n,wrong,v,c,1))

    def test_disabled_boundary_unknown_import_and_ordinary_abi_check_fail(self):
        v,o,c=self.selected("crt-prefix","crt-prefix-v1",0);binary=W.BUILD/"crt-prefix"/binary_name("O0")
        for variable,code in (("PSYCHONAUTS_DISABLE_BOUNDARY",83),("PSYCHONAUTS_RAW_SEH_ABI",82)):
            n=S.native(binary,v,K.CRT_HANDOFF,extra_words=55,input_words=[0]*8,env=dict(os.environ,**{variable:"1"}))
            self.assertEqual(n["exit_code"],code)
        memory=bytearray(v[3]);import struct
        struct.pack_into("<I",memory,0x70001C-T.process()["base"],0xFE000090)
        n=S.native(binary,(*v[:3],bytes(memory)),K.CRT_HANDOFF,extra_words=55,input_words=[0]*8)
        self.assertEqual(n["exit_code"],83)
        n=S.native(binary,v,K.SEH_PROLOG,extra_words=55,input_words=[0]*8)
        self.assertIn("error",n)

    def test_changed_prefix_extent_never_reaches_compilation(self):
        m=M.load(W.V.ROOT/"manifests/functions/crt_prefix.json");m["functions"]["crt_prefix"]["size"]+=1
        with mock.patch.object(W.C,"compile_group") as compiler:
            with self.assertRaises(ValueError):W.build(m,"crt-prefix")
            compiler.assert_not_called()

    @unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1","requires completed ARM64 builds")
    def test_arm64_generated_artifacts_against_fresh_original_x86(self):
        runner=target_settings("aarch64")[3]
        for group,name,contract,adapter in GROUPS:
            for opt in ("O0","O2"):
                binary=W.BUILD/group/binary_name(opt,"aarch64")
                self.assertEqual(int.from_bytes(binary.read_bytes()[18:20],"little"),183)
                for mode in ("binary","flat"):
                    env=dict(os.environ);env.pop("PSYCHONAUTS_TEST_FLAT",None)
                    if mode=="flat":env["PSYCHONAUTS_TEST_FLAT"]="1"
                    for index in (0,5,7,8):
                        v,o,c=self.selected(group,contract,index)
                        n=S.native(binary,v,adapter.entry,extra_words=55,input_words=[0]*8,runner=runner,env=env)
                        self.assertEqual(adapter.compare(n,o,v,c,index),[])
            if group=="crt-prefix":
                v,o,c=self.selected(group,contract,0)
                for variable,code in (("PSYCHONAUTS_DISABLE_BOUNDARY",83),("PSYCHONAUTS_RAW_SEH_ABI",82)):
                    n=S.native(W.BUILD/group/binary_name("O0","aarch64"),v,K.CRT_HANDOFF,extra_words=55,
                               input_words=[0]*8,runner=runner,env=dict(os.environ,**{variable:"1"}))
                    self.assertEqual(n["exit_code"],code)


if __name__=="__main__":unittest.main()
