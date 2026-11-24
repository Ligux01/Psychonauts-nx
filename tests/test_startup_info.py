"""Independent STARTUPINFOA wire fixtures and original CRT continuation regressions."""
import copy
import ctypes
import os
from pathlib import Path
import struct
import unittest
from unittest import mock
from tools.contracts import startup_info_contract as N;from tools.contracts import startup_spec as K;from tools.contracts import guest_process as P
from tools.pipeline import function_manifest as M;from tools.validation import validate_manifest as W;from tools.validation import validate_sh2_backend as S
from tools.pipeline.arm64_audit import target_settings,binary_name
MANIFEST=W.V.ROOT/"manifests/functions/crt_startup.json"


class StartupInfoContractTests(unittest.TestCase):
    def test_explicit_32_bit_layout_and_golden_fixture(self):
        self.assertEqual(ctypes.sizeof(N.StartupInfo32),68)
        c={"flags":0x101,"show":5,"handles":[0x11112222,0x33334444,0x55556666]}
        # Manually specified byte fixture; no shared schema/serializer generation.
        golden=bytes.fromhex("44000000"+"00"*40+"01010000"+"05000000"+"00000000"+"22221111"+"44443333"+"66665555")
        self.assertEqual(len(golden),68);self.assertEqual(N.expected_buffer(c),golden)
        info=N.StartupInfo32();info.cb=68;info.dwFlags=0x101;info.wShowWindow=5
        info.hStdInput=0x11112222;info.hStdOutput=0x33334444;info.hStdError=0x55556666
        self.assertEqual(bytes(info),golden)

    def test_reserved_geometry_and_absent_handle_environment_are_explicit(self):
        raw=N.expected_buffer({"flags":1,"show":0xFFFF,"handles":[0x1111,0x2222,0x3333]})
        self.assertEqual(raw[4:44],bytes(40))
        self.assertEqual(raw[50:68],bytes(18))
        self.assertEqual(struct.unpack_from("<H",raw,48)[0],65535)

    def test_manifest_requires_both_original_calls_and_exact_abis(self):
        m=M.load(MANIFEST)
        self.assertEqual(set(m["imports"]),{"GetStartupInfoA","InterlockedCompareExchange"})
        self.assertEqual(m["functions"]["crt_startup"]["size"],68)
        for field,value in (("stack_arguments",0),("token","0xfe000090"),("iat","0x700024")):
            changed=copy.deepcopy(m);changed["imports"]["GetStartupInfoA"][field]=value
            with self.assertRaises(ValueError):M.validate(changed)

    def test_changed_range_identity_rejected_before_pe_read(self):
        for field,value in (("address","0x6ed49e"),("size",69),("sha256","0"*64)):
            m=M.load(MANIFEST);m["functions"]["crt_startup"][field]=value
            with mock.patch("pefile.PE") as parser:
                with self.assertRaises(ValueError):N.CONTINUATION.verify_imports(b"",m)
                parser.assert_not_called()

    def test_profiles_and_external_words_are_reproducible(self):
        self.assertEqual(len(N.CONTINUATION.cases()),16)
        for i in (0,15,143):
            c=N.CONTINUATION.make_case(i)
            self.assertEqual(c,N.CONTINUATION.make_case(i))
            self.assertEqual(len(N.CONTINUATION.services(c,i)),8)
            self.assertEqual(N.CONTINUATION.services(c,i),N.CONTINUATION.services(N.CONTINUATION.make_case(i),i))


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class StartupContinuationIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.report=W.run_group("crt-startup",MANIFEST,128)

    @staticmethod
    def original_maps():
        import pefile,capstone
        pe=pefile.PE(data=S.R.verify_input());md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
        code={a:pe.get_data(a-0x400000,n) for a,n in ((K.CRT_HANDOFF,68),(K.SEH_PROLOG,69))}
        pe.close();return code,{a:list(md.disasm(raw,a)) for a,raw in code.items()}

    def sample(self,index=3,*,target="native",opt="O0",env=None):
        code,ins=self.original_maps();v,o,c=W.vector_and_oracle("crt-startup-v1",index,code,ins)
        n=S.native(W.BUILD/"crt-startup"/binary_name(opt,target),v,K.CRT_HANDOFF,extra_words=67,
                   input_words=N.CONTINUATION.services(c,index),runner=target_settings(target)[3],env=env)
        return v,o,c,n

    def test_real_api_return_and_crt_fs_path_compile_execute_and_agree(self):
        r=self.report;self.assertTrue(r["success"],r["stage_error"])
        self.assertEqual(r["totals"],{"passed":576,"failed":0,"errors":0})
        self.assertEqual((r["translated_functions"],r["translated_instructions"]),(2,39))
        self.assertTrue(all(row["all_instructions_exercised"] and row["conditional_outcomes_covered"]==0 for row in r["results"]))
        v,o,c,n=self.sample()
        for address in (0x6ED498,0x6ED49E,0x6ED4AC,0x6ED4B2,0x6ED4BE):self.assertIn(address,o["trace"])
        self.assertEqual(o["stopped_eip"],0xFE000070)
        self.assertEqual(N.CONTINUATION.compare(n,o,v,c,3),[])

    def test_payload_fields_stdcall_clobbers_and_preserved_registers(self):
        for index in (0,1,2,3,5,6,7,8,9,12):
            v,o,c,n=self.sample(index);e=v[0][4];buffer=e-108
            offset=P.memory_offset(N.CONTINUATION.process(),buffer,68)
            raw=n["memory"][offset:offset+68]
            self.assertEqual(raw,N.expected_buffer(c))
            self.assertEqual(struct.unpack_from("<I",raw,0)[0],68)
            self.assertEqual(struct.unpack_from("<I",raw,44)[0],c["flags"])
            self.assertEqual(struct.unpack_from("<HH",raw,48),(c["show"],0))
            self.assertEqual(struct.unpack_from("<III",raw,56),tuple(c["handles"]) if c["flags"]&0x100 else (0,0,0))
            self.assertEqual(n["extra"][55:],o["after_return"])
            self.assertEqual(o["after_return"][2],e-124)
            self.assertEqual(o["after_return"][3:6],[c["eax"],c["ecx"],c["edx"]])
            self.assertEqual(o["after_return"][6:10],[0,v[0][6],v[0][7],e-4])
            self.assertEqual(N.CONTINUATION.compare(n,o,v,c,index),[])

    def test_identical_wrong_payload_and_trace_corruption_are_rejected(self):
        v,o,c,n=self.sample()
        wrong_n=copy.deepcopy(n);wrong_o=copy.deepcopy(o)
        for result in (wrong_n,wrong_o):
            m=bytearray(result["memory"]);offset=P.memory_offset(N.CONTINUATION.process(),v[0][4]-108,68)
            m[offset:offset+68]=bytes(68);result["memory"]=bytes(m)
        self.assertIn("independent_memory_contract",N.CONTINUATION.compare(wrong_n,wrong_o,v,c,3))
        for field in (5,6,7,8,9,13,14,15,16,17,18,19,20,45,47,55,56,57,58,59,60,61,62,63,64,65,66):
            damaged=copy.deepcopy(n);damaged["extra"][field]^=1
            self.assertIn("native_startup_return_or_boundary_trace",N.CONTINUATION.compare(damaged,o,v,c,3))
        wrong=copy.deepcopy(o);wrong["frame_states"]=wrong["frame_states"][2:]
        self.assertIn("original_frame_states",N.CONTINUATION.compare(n,wrong,v,c,3))
        wrong=copy.deepcopy(o);wrong["api_writes"]=[(v[0][4]-108,72)]
        self.assertIn("original_api_write_span",N.CONTINUATION.compare(n,wrong,v,c,3))

    def test_bad_or_mismatched_api_pointer_fails_without_fake_return(self):
        code,ins=self.original_maps();v,o,c,n=self.sample(0)
        for address in (0,K.TIB,0x400000,K.STACK+K.STACK_SIZE-64,K.STACK-4,0xFFFFFFFF):
            bad=dict(c,_bad_pointer=address)
            original=N.CONTINUATION.oracle(code,ins,v,bad,0)
            self.assertIn("error",original)
            native=S.native(W.BUILD/"crt-startup"/binary_name("O0"),v,K.CRT_HANDOFF,extra_words=67,
                            input_words=N.CONTINUATION.services(c,0),env=dict(os.environ,PSYCHONAUTS_STARTUP_BAD_POINTER=str(address)))
            self.assertEqual(native["exit_code"],93)

    def test_unknown_environment_and_imports_fail_closed(self):
        code,ins=self.original_maps();v,o,c,n=self.sample(0)
        for field,value in (("flags",4),("show",65536)):
            bad=dict(c,**{field:value})
            self.assertIn("error",N.CONTINUATION.oracle(code,ins,v,bad,0))
            native=S.native(W.BUILD/"crt-startup"/binary_name("O0"),v,K.CRT_HANDOFF,extra_words=67,
                            input_words=N.CONTINUATION.services(bad,0))
            self.assertEqual(native["exit_code"],91)
        for slot in (0x70001C,0x700020):
            memory=bytearray(v[3]);struct.pack_into("<I",memory,slot-N.CONTINUATION.process()["base"],0xFE000090)
            changed=(*v[:3],bytes(memory))
            self.assertIn("error",N.CONTINUATION.oracle(code,ins,changed,c,0))
            native=S.native(W.BUILD/"crt-startup"/binary_name("O0"),changed,K.CRT_HANDOFF,extra_words=67,
                            input_words=N.CONTINUATION.services(c,0))
            self.assertEqual(native["exit_code"],83)

    def test_actual_tib_owner_read_and_no_lock_or_global_state_effects(self):
        code,ins=self.original_maps();v,o,c,n=self.sample(3);p=N.CONTINUATION.process()
        memory=bytearray(v[3]);P.write32(p,memory,K.TIB+4,0xABCD0000)
        P.write32(p,memory,0x796148,0x87654321);P.write32(p,memory,0x796144,2)
        changed=(*v[:3],bytes(memory));original=N.CONTINUATION.oracle(code,ins,changed,c,3)
        native=S.native(W.BUILD/"crt-startup"/binary_name("O0"),changed,K.CRT_HANDOFF,extra_words=67,
                        input_words=N.CONTINUATION.services(c,3))
        self.assertEqual(original["events"][1][4],0xABCD0000)
        self.assertEqual(N.CONTINUATION.compare(native,original,changed,c,3),[])
        self.assertEqual(P.read32(p,native["memory"],0x796148),0x87654321)
        self.assertEqual(P.read32(p,native["memory"],0x796144),2)
        P.write32(p,memory,K.TIB+0x18,0);changed=(*v[:3],bytes(memory))
        self.assertIn("error",N.CONTINUATION.oracle(code,ins,changed,c,3))
        native=S.native(W.BUILD/"crt-startup"/binary_name("O0"),changed,K.CRT_HANDOFF,extra_words=67,
                        input_words=N.CONTINUATION.services(c,3))
        self.assertIn("error",native)

    def test_boundary_and_original_special_abi_failure_controls(self):
        v,o,c,n=self.sample(0)
        for variable,code in (("PSYCHONAUTS_DISABLE_BOUNDARY",83),("PSYCHONAUTS_RAW_SEH_ABI",82)):
            native=S.native(W.BUILD/"crt-startup"/binary_name("O0"),v,K.CRT_HANDOFF,extra_words=67,
                            input_words=N.CONTINUATION.services(c,0),env=dict(os.environ,**{variable:"1"}))
            self.assertEqual(native["exit_code"],code)

    @unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1","requires completed continuation ARM64 build")
    def test_arm64_generated_programs_against_fresh_original_x86(self):
        for opt in ("O0","O2"):
            for mode in ("binary","flat"):
                env=dict(os.environ);env.pop("PSYCHONAUTS_TEST_FLAT",None)
                if mode=="flat":env["PSYCHONAUTS_TEST_FLAT"]="1"
                for index in (0,3,11,12):
                    v,o,c,n=self.sample(index,target="aarch64",opt=opt,env=env)
                    self.assertEqual(N.CONTINUATION.compare(n,o,v,c,index),[])
        v,o,c,n=self.sample(0,target="aarch64")
        native=S.native(W.BUILD/"crt-startup"/binary_name("O0","aarch64"),v,K.CRT_HANDOFF,extra_words=67,
                        input_words=N.CONTINUATION.services(c,0),runner=target_settings("aarch64")[3],
                        env=dict(os.environ,PSYCHONAUTS_STARTUP_BAD_POINTER="0"))
        self.assertEqual(native["exit_code"],93)


if __name__=="__main__":unittest.main()
