"""Synthetic proof of SH2 FS operations with a guarded guest TIB on both hosts."""
import json
import os
from pathlib import Path
import random
import re
import unittest
from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K;from tools.validation import validate_recomp as V
from tools.pipeline import prepare_executable as A;from tools.validation import validate_sh2_backend as S;from tools.validation import validate_sh2_calls as C
from tools.pipeline.arm64_audit import binary_name,target_settings
BUILD=V.ROOT/"build/test-work/thread-validation"
READ=bytes.fromhex("64 8b 01 c3")
CHAIN=bytes.fromhex("64 a1 00 00 00 00 89 44 24 f8 c7 44 24 fc 00 00 01 00 8d 54 24 f8 64 89 15 00 00 00 00 64 8b 0d 00 00 00 00 8b 11 64 89 15 00 00 00 00 c3")


class ThreadLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        BUILD.mkdir(exist_ok=True);V.write_synthetic_pe(READ,BUILD/"layout.exe")
        cls.process=P.with_thread(P.layout((BUILD/"layout.exe").read_bytes()))

    def test_tib_self_stack_and_chain_are_guest_values(self):
        p=self.process;regs=[0]*8;regs[4]=K.ESP
        m=P.initialize(p,regs,bytes(K.STACK_SIZE),{})
        self.assertEqual([P.read32(p,m,K.TIB+x) for x in (0,4,8,0x18)],
                         [0xFFFFFFFF,K.STACK+K.STACK_SIZE,K.STACK,K.TIB])
        self.assertEqual(len(m),p["size"]+K.STACK_SIZE+P.PAGE)

    def test_tib_guards_and_wrapping_offsets_rejected(self):
        p=self.process
        for address,size in ((K.TIB-1,1),(K.TIB+P.PAGE,1),(K.TIB+P.PAGE-3,4),(0xFFFFFFFF,4)):
            with self.subTest(address=address),self.assertRaises(ValueError):P.memory_offset(p,address,size)
        self.assertEqual(P.memory_offset(p,K.TIB+P.PAGE-4),p["size"]+K.STACK_SIZE+P.PAGE-4)

    def test_stack_boundaries_are_independent_of_tib(self):
        p=self.process;regs=[0]*8
        for esp in (K.STACK+47,K.STACK+K.STACK_SIZE,K.TIB):
            regs[4]=esp
            with self.assertRaises(ValueError):P.initialize(p,regs,bytes(K.STACK_SIZE),{})

    def test_second_thread_attachment_is_rejected(self):
        with self.assertRaises(ValueError):P.with_thread(self.process)


class ThreadExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import capstone
        BUILD.mkdir(exist_ok=True)
        raw=READ+bytes(64-len(READ))+CHAIN
        V.write_synthetic_pe(raw,BUILD/"fixture.exe");A.prepare_file(BUILD/"fixture.exe",BUILD/"fixture.xbe")
        cls.process=P.with_thread(P.layout((BUILD/"fixture.exe").read_bytes()))
        _,xbe=A.configure(BUILD/"fixture.xbe");_,backend=S.load_backend()
        db={a:{"start":hex(a),"_addr":a,"size":len(code),"end":a+len(code),"name":"fs_"+str(a)}
            for a,code in ((V.CODE,READ),(V.CODE+64,CHAIN))}
        ft=S.make_translator(xbe.raw_data,db,trace_functions=set(db))
        bodies=[]
        for a,info in db.items():
            body=ft.translate_function(a,info)
            if not body or ft.lifter.unimplemented:raise AssertionError("Unsupported synthetic FS translation.")
            bodies.append((a,re.search(r"void\s+(\w+)\(void\)",body).group(1),body))
        cls.targets=["native"]+(["aarch64"] if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else [])
        for target in cls.targets:
            dest=BUILD/target;dest.mkdir(exist_ok=True);P.write_config(cls.process,dest,imports={})
            config=("#define SH2_PROCESS_FIXTURE 1\n#define SH2_THREAD_FIXTURE 1\n"
                    "#define CALLER_DIRECT 0x10000u\n#define CALLER_INDIRECT 0x10040u\n"
                    "#define CALLEE_CDECL 0u\n#define CALLEE_STDCALL 0u\n"
                    "#define EXPECTED_DEPTH 1\n#define EXPECTED_CALLEE_ENTRIES 0\n"
                    "#define CODE_LO 0x10000u\n#define CODE_HI 0x%xu\n"%(V.CODE+len(raw)))
            C.compile_group(bodies,backend,dest,config,target=target)

    def vector(self,index,offset=0):
        rng=random.Random(0x50535939^index);r=[rng.getrandbits(32) for _ in range(8)]
        r[1]=offset;r[4]=K.ESP
        m=bytearray(P.initialize(self.process,r,rng.randbytes(K.STACK_SIZE),{}))
        P.write32(self.process,m,K.TIB,rng.getrandbits(32))
        P.write32(self.process,m,K.TIB+4092,0xA9000000|index)
        return r,0x202|(rng.getrandbits(12)&V.FULL_FLAGS),0x37F,bytes(m)

    def original(self,entry,v):
        from unicorn import UcError
        from unicorn import x86_const as X
        u,ids=P.unicorn_process(self.process,v,{})
        try:u.emu_start(entry,K.RETURN,count=30,timeout=1000000)
        except UcError:return {"error":True}
        return {"registers":[u.reg_read(r) for r in ids],"df":(u.reg_read(X.UC_X86_REG_EFLAGS)>>10)&1,
                "memory":P.unicorn_snapshot(u,self.process,len(v[3]))}

    def test_original_fs_reads_and_registration_restore(self):
        counts={}
        for target in self.targets:
            passed=0;runner=target_settings(target)[3]
            for opt in ("O0","O2"):
                for mode in ("binary","flat"):
                    env=dict(os.environ);env.pop("PSYCHONAUTS_TEST_FLAT",None)
                    if mode=="flat":env["PSYCHONAUTS_TEST_FLAT"]="1"
                    for entry in (V.CODE,V.CODE+64):
                        for index in range(32):
                            v=self.vector(index,(0,4,8,0x18,4092)[index%5]);o=self.original(entry,v)
                            n=S.native(BUILD/target/binary_name(opt,target),v,entry,extra_words=45,
                                       input_words=[0]*8,env=env,runner=runner)
                            self.assertNotIn("error",o);self.assertNotIn("error",n)
                            for field in ("registers","df","memory"):self.assertEqual(n[field],o[field],field)
                            if entry==V.CODE+64:
                                self.assertEqual(P.read32(self.process,n["memory"],K.TIB),P.read32(self.process,v[3],K.TIB))
                                self.assertEqual(P.read32(self.process,n["memory"],K.ESP-8),P.read32(self.process,v[3],K.TIB))
                                self.assertEqual(P.read32(self.process,n["memory"],K.ESP-4),V.CODE)
                            passed+=1
            counts[target]={"passed":passed,"failed":0,"errors":0}
        (BUILD/"results.json").write_text(json.dumps(counts,indent=2)+"\n")

    def test_wrapped_fs_alias_remains_an_explicit_segmentation_limit(self):
        # Neither current Unicorn nor the SH2 address model rejects this wrap.
        # Agreement here is not evidence that real x86 segment limits are modeled.
        v=self.vector(0,(self.process["base"]-K.TIB)&0xFFFFFFFF)
        original=self.original(V.CODE,v);self.assertNotIn("error",original)
        for target in self.targets:
            native=S.native(BUILD/target/binary_name("O0",target),v,V.CODE,extra_words=45,input_words=[0]*8,
                            runner=target_settings(target)[3])
            self.assertNotIn("error",native)
            self.assertEqual(native["registers"][0],original["registers"][0])

    def test_invalid_fs_offsets_fail_on_both_engines(self):
        for target in self.targets:
            runner=target_settings(target)[3]
            for opt in ("O0","O2"):
                for offset in (4093,4096,0xFFFFFFFC):
                    v=self.vector(0,offset)
                    self.assertIn("error",self.original(V.CODE,v))
                    n=S.native(BUILD/target/binary_name(opt,target),v,V.CODE,extra_words=45,input_words=[0]*8,runner=runner)
                    self.assertIn("error",n)


if __name__=="__main__":unittest.main()
