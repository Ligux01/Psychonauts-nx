"""Protected PE fixture, strict import contracts, native failure probes and real execution."""
import copy
import json
import os
from pathlib import Path
import random
import struct
import tempfile
import unittest
from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K;from tools.contracts import cookie_contract as T
from tools.pipeline import function_manifest as M;from tools.validation import validate_manifest as W;from tools.validation import validate_recomp as V
from tools.validation import validate_sh2_backend as S;from tools.validation import validate_sh2_calls as C;from tools.pipeline import prepare_executable as E
from tools.pipeline.arm64_audit import target_settings,binary_name


class GuestProcessTests(unittest.TestCase):
    def fixture(self):
        root=V.ROOT/"build/test-work/process-tests";root.mkdir(parents=True,exist_ok=True)
        temp=tempfile.TemporaryDirectory(dir=root);self.addCleanup(temp.cleanup)
        p=Path(temp.name)/"fixture.exe";V.write_synthetic_pe(bytes.fromhex("c3"),p)
        return p.read_bytes()

    def test_original_headers_and_section_bytes_preserved(self):
        data=self.fixture();p=P.layout(data)
        import pefile
        pe=pefile.PE(data=data);headers=pe.OPTIONAL_HEADER.SizeOfHeaders;pe.close()
        self.assertEqual(p["image"][:headers],data[:headers])
        self.assertTrue(any(r["permissions"]==5 for r in p["regions"]))

    def test_stack_return_slot_and_all_register_inputs_initialized(self):
        p=P.layout(self.fixture());regs=[0x12345678]*8;regs[4]=K.ESP
        memory=P.initialize(p,regs,bytes([0xA5])*K.STACK_SIZE,{})
        self.assertEqual(P.read32(p,memory,K.ESP),K.RETURN)
        self.assertEqual(len(memory),p["size"]+K.STACK_SIZE)

    def test_permission_and_wrapping_boundaries(self):
        regions=[{"address":0x1000,"size":4096,"permissions":1}]
        self.assertTrue(P.accessible(regions,0x1FFC,4,1))
        for address,size,permission in ((0x1FFD,4,1),(0,4,1),(0x1000,4,2),(0xFFFFFFFF,4,1),(0x1000,0,1)):
            self.assertFalse(P.accessible(regions,address,size,permission))

    def test_invalid_stack_and_snapshot_rejected(self):
        p=P.layout(self.fixture());regs=[0]*8
        with self.assertRaises(ValueError):P.initialize(p,regs,bytes(K.STACK_SIZE),{})
        regs[4]=K.ESP
        with self.assertRaises(ValueError):P.initialize(p,regs,b"",{})

    def test_malformed_or_non_x86_pe_rejected(self):
        for data in (b"",b"MZ",bytes(512)):
            with self.assertRaises(ValueError):P.layout(data)

    def test_readonly_write_and_unmapped_pointer_rejected(self):
        p=P.layout(self.fixture());memory=bytearray(p["image"]+bytes(K.STACK_SIZE))
        with self.assertRaises(ValueError):P.write32(p,memory,p["base"],1)
        with self.assertRaises(ValueError):P.read32(p,memory,0x90000000)

    def test_import_catalog_mutation_rejected_before_build(self):
        good=M.load(V.ROOT/"manifests/functions/startup_cookie.json")
        for field,value in (("dll","UNKNOWN.dll"),("iat","0x700080"),("site","0x6ede96"),("stack_arguments",2),("token","0xfe000010")):
            m=copy.deepcopy(good);m["imports"]["GetTickCount"][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):M.validate(m)

    def test_expected_cookie_edge_rules_are_not_modern_crt_assumptions(self):
        # Independent invariants: this executable uses low16 replication, not 0x4711.
        self.assertEqual(K.DEFAULT_COOKIE+1,0xBB40E64F)
        self.assertEqual(len(T.cases()),28)
        self.assertEqual(T.services({"candidate":1},0),T.services({"candidate":1},0))


class HotpatchFrameRegression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
        from unicorn import x86_const as X
        root=V.ROOT/"build/test-work/hotpatch-regression";root.mkdir(parents=True,exist_ok=True)
        raw=bytes.fromhex("8bff558bec8b4500c9c3")
        V.write_synthetic_pe(raw,root/"fixture.exe");E.prepare_file(root/"fixture.exe",root/"fixture.xbe")
        cfg,xbe=E.configure(root/"fixture.xbe")
        db={V.CODE:{"start":hex(V.CODE),"end":V.CODE+len(raw),"size":len(raw),"_addr":V.CODE}}
        _,backend=S.load_backend();cls.results={}
        regs=[0x12345678]*8;regs[4]=V.ESP;regs[5]=0x87654321
        memory=bytearray(bytes([0xA5])*V.ARENA);memory[V.CODE:V.CODE+len(raw)]=raw
        struct.pack_into("<I",memory,V.ESP,V.STOP);vector=(regs,0x202,0x37F,bytes(memory))
        u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0,V.ARENA);u.mem_write(0,bytes(memory))
        ids=[getattr(X,"UC_X86_REG_"+n) for n in ("EAX","ECX","EDX","EBX","ESP","EBP","ESI","EDI")]
        for reg,value in zip(ids,regs):u.reg_write(reg,value)
        u.emu_start(V.CODE,V.STOP)
        cls.oracle_eax=u.reg_read(ids[0]);cls.oracle_memory=bytes(u.mem_read(0,V.ARENA))
        for fixed in (False,True):
            ft=S.make_translator(xbe.raw_data,db,abi_db={V.CODE:{"frame_type":"fpo_leaf"}},trace_functions={V.CODE},hotpatch_frame_fix=fixed)
            body=ft.translate_function(V.CODE,db[V.CODE])
            import re
            symbol=re.search(r"void\s+(\w+)\(void\)",body).group(1)
            destination=root/("fixed" if fixed else "control")
            config=("#define CALLER_DIRECT 0x10000u\n#define CALLER_INDIRECT 0u\n"
                    "#define CALLEE_CDECL 0u\n#define CALLEE_STDCALL 0u\n"
                    "#define CODE_LO 0x10000u\n#define CODE_HI 0x1000au\n"
                    "#define EXPECTED_CALLEE_ENTRIES 0\n#define EXPECTED_DEPTH 1\n")
            C.compile_group([(V.CODE,symbol,body)],backend,destination,config)
            cls.results[fixed]=[S.native(destination/binary_name(opt),vector,V.CODE,extra_words=4) for opt in ("O0","O2")]

    def test_synthetic_unfixed_prologue_preserves_the_failure(self):
        for n in self.results[False]:
            self.assertNotIn("error",n)
            self.assertEqual(n["registers"][0],0)
            self.assertNotEqual(n["memory"],self.oracle_memory)

    def test_classification_adapter_preserves_saved_frame_at_both_optimizations(self):
        for n in self.results[True]:
            self.assertEqual(n["registers"][0],self.oracle_eax)
            self.assertEqual(n["memory"],self.oracle_memory)


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class StartupCookieIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=W.run_group("startup-cookie",V.ROOT/"manifests/functions/startup_cookie.json",128)

    def test_cookie_native_generated_code_executes_and_agrees(self):
        r=self.report
        self.assertTrue(r["success"],r["stage_error"])
        self.assertEqual(r["totals"],{"passed":624,"failed":0,"errors":0})
        self.assertEqual(r["translated_instructions"],53)
        self.assertTrue(all(row["all_instructions_exercised"] and row["conditional_outcomes_covered"]==8 for row in r["results"]))

    def test_actual_pe_headers_sections_bss_and_import_binding(self):
        p=T.process()
        self.assertEqual((p["base"],p["size"]),(0x400000,0x40C000))
        vector=T.make_vector(T.make_case(0),0)
        for imp in K.IMPORTS.values():self.assertEqual(P.read32(p,vector[3],int(imp["iat"],16)),int(imp["token"],16))
        self.assertEqual(P.read32(p,vector[3],0x796144),0)

    def test_unknown_import_and_native_page_faults_fail_closed(self):
        vector=T.make_vector(T.make_case(0),0);words=T.services(T.make_case(0),0)
        binary=W.BUILD/"startup-cookie"/binary_name("O0")
        for probe in ("r:0","r:0x00ffffff","w:0x400000","w:0x6ede5e","w:0x700078","r:0x01010000"):
            with self.subTest(probe=probe):
                n=S.native(binary,vector,K.ENTRY,extra_words=45,input_words=words,env=dict(os.environ,PSYCHONAUTS_PROCESS_PROBE=probe))
                self.assertIn("error",n);self.assertNotEqual(n["exit_code"],0)
        memory=bytearray(vector[3]);struct.pack_into("<I",memory,int(K.IMPORTS["GetTickCount"]["iat"],16)-T.process()["base"],0xFE000090)
        bad=(*vector[:3],bytes(memory))
        n=S.native(binary,bad,K.ENTRY,extra_words=45,input_words=words)
        self.assertEqual(n["exit_code"],83)

    def test_bad_root_stack_and_return_slot_are_rejected(self):
        vector=T.make_vector(T.make_case(0),0);words=T.services(T.make_case(0),0)
        binary=W.BUILD/"startup-cookie"/binary_name("O0")
        regs=list(vector[0]);regs[4]=K.STACK+4
        native=S.native(binary,(regs,*vector[1:]),K.ENTRY,extra_words=45,input_words=words)
        self.assertEqual(native["exit_code"],92)
        memory=bytearray(vector[3])
        P.write32(T.process(),memory,vector[0][4],0xDEADBEEF)
        native=S.native(binary,(*vector[:3],bytes(memory)),K.ENTRY,extra_words=45,input_words=words)
        self.assertEqual(native["exit_code"],95)

    @unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1","requires built ARM64 startup-cookie artifacts")
    def test_arm64_artifacts_against_fresh_original_x86(self):
        import pefile,capstone
        pe=pefile.PE(data=S.R.verify_input())
        md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
        raw=pe.get_data(K.ENTRY-pe.OPTIONAL_HEADER.ImageBase,K.SIZE);pe.close()
        code={K.ENTRY:raw};ins={K.ENTRY:list(md.disasm(raw,K.ENTRY))}
        runner=target_settings("aarch64")[3]
        for opt in ("O0","O2"):
            binary=W.BUILD/"startup-cookie"/binary_name(opt,"aarch64")
            header=binary.read_bytes()[:20];self.assertEqual(int.from_bytes(header[18:20],"little"),183)
            for mode in ("binary","flat"):
                env=dict(os.environ);env.pop("PSYCHONAUTS_TEST_FLAT",None)
                if mode=="flat":env["PSYCHONAUTS_TEST_FLAT"]="1"
                for index in (0,2,15,24):
                    vector,original,case=W.vector_and_oracle("cookie-v1",index,code,ins)
                    native=S.native(binary,vector,K.ENTRY,extra_words=45,input_words=T.services(case,index),env=env,runner=runner)
                    self.assertEqual(T.compare(native,original,vector,case,index),[])


if __name__=="__main__":unittest.main()
