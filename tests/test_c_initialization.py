"""Real ordered C initialization, CPU probe regression and first C++ frontier."""
import copy
import json
import os
from pathlib import Path
import struct
import unittest
from unittest import mock
from tools.contracts import c_initialization_contract as T;from tools.contracts import c_initialization_spec as Q
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_sh2_backend as S;from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K
from tools.pipeline.arm64_audit import binary_name,target_settings
MANIFEST=W.V.ROOT/"manifests/functions/crt_c_initialization.json"

class CInitializationMetadata(unittest.TestCase):
    def test_bounded_catalog_provenance_and_exception_entries(self):
        m=M.load(MANIFEST);c=M.CONTRACTS["crt-c-initialization-v1"]
        self.assertEqual(len(m["functions"]),16)
        self.assertEqual(c["exception_entries"],{"sse_probe":[0x6ED9B0,0x6ED9CC]})
        self.assertNotIn(0x6EDA45,c["manual_functions"])
        self.assertIn(0x6ED435,c["manual_functions"])
        self.assertEqual(c["callback_dependencies"]["crt_initterm_e"],
                         ["first_initializer","second_initializer","filter_initializer"])

    def test_new_range_mutation_fails_before_execution(self):
        for field,value in (("size",79),("sha256","0"*64)):
            m=M.load(MANIFEST);m["functions"]["sse_probe"][field]=value
            with self.assertRaises(ValueError):T.INITIALIZER.verify_imports(b"",m)


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class OrderedCExecution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (W.V.ROOT/"build/fixtures/phase14").mkdir(parents=True,exist_ok=True)
        cls.report=W.run_group("crt-c-initialization",MANIFEST,32)
        cls.arm=W.run_group("crt-c-initialization",MANIFEST,32,target="aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else None
        import pefile,capstone
        p=pefile.PE(data=W.R.verify_input());md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
        m=M.load(MANIFEST)
        cls.code={int(f["address"],16):p.get_data(int(f["address"],16)-0x400000,f["size"]) for f in m["functions"].values()}
        p.close();cls.ins={a:list(md.disasm(raw,a)) for a,raw in cls.code.items()}
    def sample(self,index=0,target="native",opt="O0",env=None,vector=None,destination=None):
        c=T.INITIALIZER.make_case(index);v=T.INITIALIZER.make_vector(c,index) if vector is None else vector
        with mock.patch.dict(os.environ,env or {},clear=False):
            o=T.INITIALIZER.oracle(self.code,self.ins,v,c,index)
        dest=destination or W.BUILD/"crt-c-initialization"
        n=S.native(dest/binary_name(opt,target),v,K.CRT_HANDOFF,extra_words=T.INITIALIZER.EXTRA_WORDS,
            input_words=T.INITIALIZER.services(c,index),runner=target_settings(target)[3],env=env)
        return c,v,o,n

    def test_actual_three_callbacks_return_in_order_then_real_CRT_reaches_CPP(self):
        self.assertTrue(self.report["success"],self.report)
        self.assertEqual(self.report["totals"],{"passed":160,"failed":0,"errors":0})
        for index in range(8):
            c,v,o,n=self.sample(index)
            self.assertEqual(T.INITIALIZER.compare(n,o,v,c,index),[])
            self.assertEqual(o["initializer"][8:12],[4,3,1,0])
            self.assertEqual([d[0] for d in o["initializer_dispatches"]],[0x6ED6BE,0x6EDA45,0x6EDC0C,0x6ED435])
            self.assertIn(0x6ED514,o["trace"]);self.assertIn(0x6ED538,o["trace"])
            self.assertEqual(o["trace"][-1],0x6EDDDE)
            self.assertNotIn(0x6ED435,o["trace"])
            self.assertEqual(o["stop"][:2],[10,0x6ED435])
            self.assertEqual(P.read32(T.process(),n["memory"],0x796144),1)
            self.assertEqual(P.read32(T.process(),n["memory"],0x796148),c["owner"])
            self.assertEqual(len({a for a in self.code if a in o["trace"]}),14)

    def test_original_CPUID_SSE_and_nested_SEH_execute_without_exception_delivery(self):
        for index in (0,1,6):
            c,v,o,n=self.sample(index)
            self.assertEqual(T.INITIALIZER.compare(n,o,v,c,index),[])
            self.assertEqual(o["advance"][:3],[2,1,K.FILTER_CALLBACK])
            self.assertEqual(o["advance"][36:40],o["advance"][40:44])
            self.assertEqual(o["advance"][40:44],[P.read32(T.process(),v[3],0x02003050+4*i) for i in range(4)])
            self.assertEqual(o["fs_writes"],[(K.TIB,4,v[0][4]-20),(K.TIB,4,v[0][4]-200),(K.TIB,4,v[0][4]-20)])
            for a in (0x6ED9B0,0x6ED9CC,K.FILTER_CALLBACK):self.assertNotIn(a,o["trace"])
            self.assertEqual(o["advance"][24:26],[c["previous_filter"],K.FILTER_CALLBACK])

    def test_first_actual_unsupported_flag_instruction_can_stop_before_effects(self):
        for target in (("native","aarch64") if self.arm else ("native",)):
            env=dict(os.environ,PSYCHONAUTS_CRT_STAGE="flags-boundary")
            c,v,o,n=self.sample(target=target,env=env)
            self.assertNotIn("error",o);self.assertNotIn("error",n)
            self.assertEqual(o["stop"][:2],[9,0x6ED9F8])
            self.assertEqual(o["initializer"][8:12],[3,1,1,1])
            self.assertNotIn(0x6ED9F8,o["trace"])
            self.assertEqual(n["memory"],o["memory"])
            self.assertEqual(n["registers"],o["state"][:8])
            self.assertEqual(n["extra"][375:383],o["stop"])

    def test_upstream_fixed_PUSHFD_and_discarded_POPFD_remain_a_negative_control(self):
        private=W.V.ROOT/"build/fixtures/phase14/raw-CPU-control"
        with mock.patch.object(W,"BUILD",private),mock.patch.dict(os.environ,{"PSYCHONAUTS_RAW_CPU_PROBE":"1"}):
            W.build(M.load(MANIFEST),"crt-c-initialization")
        c,v,o,n=self.sample(destination=private/"crt-c-initialization")
        self.assertNotIn("error",n)
        self.assertEqual(P.read32(T.process(),n["memory"],0x79614C),0)
        self.assertIn("independent_SSE2_result",T.INITIALIZER.compare(n,o,v,c,0))
        self.assertEqual(n["extra"][717],0) # no CPUID happened under broken flag materialization

    def test_missing_CPP_boundary_and_raw_SEH_ABI_do_not_become_success(self):
        for variable,code in (("PSYCHONAUTS_DISABLE_BOUNDARY",83),("PSYCHONAUTS_RAW_SEH_ABI",82)):
            c,v,o,n=self.sample(env=dict(os.environ,**{variable:"1"}))
            self.assertEqual(n["exit_code"],code)
        c,v,o,n=self.sample()
        for i in (0,47,67,375,383,717,737,761,765):
            bad=copy.deepcopy(n);bad["extra"][i]^=1
            self.assertIn("native_full_execution_trace",T.INITIALIZER.compare(bad,o,v,c,0))
        # These two diagnostic flag fields carry XOR's undefined AF bit.
        masked=copy.deepcopy(n)
        for i in (720,722):masked["extra"][i]^=0x10
        self.assertEqual(T.INITIALIZER.compare(masked,o,v,c,0),[])
        badn=copy.deepcopy(n);bado=copy.deepcopy(o)
        for result in (badn,bado):
            m=bytearray(result["memory"]);P.write32(T.process(),m,0x79614C,0);result["memory"]=bytes(m)
        self.assertIn("independent_SSE2_result",T.INITIALIZER.compare(badn,bado,v,c,0))

    @unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1","requires local ARM64 toolchain/QEMU")
    def test_ARM64_O0_O2_and_both_generated_dispatch_modes(self):
        self.assertTrue(self.arm["success"],self.arm)
        self.assertEqual(self.arm["totals"],{"passed":160,"failed":0,"errors":0})
        for opt in ("O0","O2"):
            c,v,o,n=self.sample(1,target="aarch64",opt=opt)
            self.assertEqual(T.INITIALIZER.compare(n,o,v,c,1),[])
