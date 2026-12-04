"""Original application/window/package prefix through the existing SH2 harness."""
import copy,json,os,unittest
from pathlib import Path
from unittest import mock
from tools.pipeline import automatic_startup as B;from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M
from tools.validation import validate_recomp as V;from tools.contracts import guest_process as P;from tools.contracts import initializer_spec as J
from tools.graphics.window_host import WindowHost
from tests import test_automatic_startup as A
@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned game and installed SDL")
class OriginalWindowStartup(unittest.TestCase):
    sample=A.RealAutomaticCpp.sample
    @classmethod
    def setUpClass(cls):
        profile=json.loads((V.ROOT/"manifests/profiles/application_startup_profile.json").read_text())
        cls.budgets=dict(profile["budgets"],timing_profile="standard",continue_crt=True,
            steam_profile="client-unavailable",window_profile="creation-v1",
            extra_roots=tuple(int(a,0)for a in profile["extra_roots"]),indirect_edges=profile.get("indirect_edges",[]))
        cls.targets=("native","aarch64")if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1"else("native",)
        cls.host=WindowHost().__enter__();cls.addClassCleanup(cls.host.__exit__,None,None,None)
        plan,path=B.prepare(1648,**cls.budgets)
        cls.plan,cls.path=plan,path
        for target in cls.targets:W.build(M.load(path),plan["group"],target=target)
    def test_original_window_callbacks_and_resource_path_all_architectures_modes(self):
        for target in self.targets:
            for opt in("O0","O2"):
                for flat in(False,True):
                    env=dict(os.environ)
                    if flat:env["PSYCHONAUTS_TEST_FLAT"]="1"
                    else:env.pop("PSYCHONAUTS_TEST_FLAT",None)
                    with self.subTest(target=target,opt=opt,flat=flat):
                        t,plan,c,v,o,n=self.sample(1648,target=target,opt=opt,env=env,budgets=self.budgets)
                        self.assertEqual(t.compare(n,o,v,c,0),[],getattr(t,"last_wire_differences",None))
                        wire=o["window_wire"]
                        self.assertEqual(wire[:6],[1,1,4,4,0x10001,0x465e00])
                        self.assertNotEqual(wire[6],0)
                        self.assertEqual(wire[7],3) # Original WM_CREATE returns without DefWindowProc.
                        self.assertEqual([wire[8+12*i]for i in range(4)],[0x24,0x81,0x83,1])
                        self.assertEqual([wire[18+12*i]for i in range(4)],[0,1,0,0])
                        self.assertTrue(all(wire[19+12*i]==1 for i in range(4)))
                        self.assertEqual(o["function_counts"][0x465e00],[4,4])
                        self.assertEqual(o["file_wire"][1],0)
                        self.assertGreaterEqual(o["file_wire"][0],2)
                        self.assertGreaterEqual(o["file_wire"][3],2)
                        self.assertGreaterEqual(o["file_wire"][4]+(o["file_wire"][5]<<32),381648)
                        self.assertGreaterEqual(o["file_wire"][6],1)
                        self.assertTrue(t.execution_summary["all_callbacks_returned"])
                        self.assertEqual(t.execution_summary["crt_state"],2)
                        self.assertEqual(t.execution_summary["startup_lock"],"0x0")
                        self.assertEqual(t.execution_summary["blocker"],
                            dict(category="unsupported_instruction",address="0x6a626c",mnemonic="seto",phase="application"))
                        self.assertEqual(o["function_counts"][0x6a61c0],[1,0])
                        self.assertIn("0x6a8b70",t.execution_summary["returned_addresses"])

    def test_no_window_provider_cannot_return_a_synthetic_hwnd(self):
        for target in self.targets:
            env=dict(os.environ,PSYCHONAUTS_WINDOW_SOCKET=str(V.ROOT/"build/fixtures/phase21/absent-provider.sock"))
            t,plan,c,v,o,n=self.sample(1648,target=target,opt="O2",env=env,budgets=self.budgets)
            self.assertEqual(t.compare(n,o,v,c,0),[])
            self.assertEqual(o["stop"][:2],[8,int(t.imports["CreateWindowExA"]["token"],16)])
            self.assertEqual(o["window_wire"],[0]*56)
            self.assertEqual(o["function_counts"][0x465e00],[0,0])
    def test_required_default_message_service_stops_before_callback_return(self):
        plan,path=B.prepare(1648,**self.budgets);t=W.process_adapter(B.ID)
        for target in self.targets:
            env=dict(os.environ,PSYCHONAUTS_CPP_STOP_TOKEN=t.imports["DefWindowProcA"]["token"])
            t,plan,c,v,o,n=self.sample(1648,target=target,opt="O2",env=env,budgets=self.budgets)
            self.assertEqual(t.compare(n,o,v,c,0),[])
            self.assertEqual(o["window_wire"][:4],[1,0,1,0])
            self.assertEqual(o["function_counts"][0x465e00],[1,0])
    def test_callback_result_and_return_count_mutations_are_detected(self):
        t,plan,c,v,o,n=self.sample(1648,opt="O2",budgets=self.budgets)
        self.assertEqual(t.compare(n,o,v,c,0),[])
        for offset in(3,18+12):
            altered=copy.deepcopy(n)
            # File wire follows the original window wire.
            altered["extra"][-72-56+offset]^=1
            self.assertIn("native_full_execution_trace",t.compare(altered,o,v,c,0))
    def test_native_windows_reference_and_original_registration_provenance(self):
        observations=json.loads((V.ROOT/"build/fixtures/phase21/windows-creation.json").read_text())
        normal=observations["observations"][0]
        self.assertTrue(normal["created"])
        self.assertEqual([x["message"]for x in normal["creation"]],[0x24,0x81,0x83,1])
        self.assertFalse(observations["observations"][1]["created"])
        self.assertFalse(observations["observations"][2]["created"])
        self.assertEqual(self.plan["window_callback"],dict(owner=0x4659c0,store=0x465af7,register_site=0x465b43,target=0x465e00))
        manifest=M.load(self.path);name=next(n for n,f in manifest["functions"].items()if int(f["address"],16)==0x465e00)
        self.assertEqual(manifest["functions"][name]["abi"]["calling_convention"],"stdcall")
        self.assertEqual(manifest["functions"][name]["abi"]["stack_argument_slots"],4)
        bad=copy.deepcopy(manifest);bad["functions"][name]["abi"]["calling_convention"]="cdecl"
        with self.assertRaises(ValueError):M.validate(bad)
        self.assertNotIn(r"\nvoid",W.process_adapter(B.ID).preamble())
        crt=json.loads((V.ROOT/"build/fixtures/phase21/windows-crt.json").read_text())
        for row in crt["memmove"]:
            expected=bytearray(range(16));dst,src,count=(row[x]for x in("dst","src","count"))
            expected[dst:dst+count]=expected[src:src+count]
            self.assertEqual(row["buffer"],list(expected))
            self.assertEqual(row["result_offset"],dst)
        files=json.loads((V.ROOT/"build/fixtures/phase21/windows-file.json").read_text())
        self.assertEqual([row["returned"]for row in files["probes"]],[64,5,0])
        self.assertTrue(all(row["tail_unchanged"]for row in files["probes"]))
        self.assertEqual(files["seeks"][3]["last_error"],131)
        self.assertEqual(files["seeks"][4]["high_output"],1)

    def test_immutable_vtable_edge_cannot_select_another_original_target(self):
        from tools.pipeline.indirect_targets import verify
        edges=self.budgets["indirect_edges"]
        self.assertTrue(edges)
        funcs=self.plan["functions"]
        approved=verify(edges,funcs)
        self.assertTrue(approved)
        bad=copy.deepcopy(edges);bad[0]["target"]=hex(int(bad[0]["target"],0)+1)
        with self.assertRaises(ValueError):verify(bad,funcs)
    def test_raw_lifter_without_compulsory_instruction_trap_still_rejects_seto(self):
        plan,path=B.prepare(1648,**self.budgets);t=W.process_adapter(B.ID)
        self.assertEqual(t.instruction_stops[0x6a626c],"seto")
        value=t.instruction_stops.pop(0x6a626c)
        try:
            # A distinct cache context forces the actual pinned SH2 lifter.
            original=W.S.make_translator
            def raw(*args,**kwargs):
                kwargs["mul32_flags"]=False
                return original(*args,**kwargs)
            with mock.patch.dict(os.environ,PSYCHONAUTS_TEST_RAW_SETO="1"),mock.patch.object(W.S,"make_translator",side_effect=raw):
                with self.assertRaisesRegex(ValueError,"Unsupported instruction"):
                    W.build(M.load(path),plan["group"])
        finally:t.instruction_stops[0x6a626c]=value

    def test_switch_selector_and_writable_metadata_are_rejected(self):
        import pefile,capstone as C
        from tools.pipeline import bounded_switch as S
        pe=pefile.PE(data=W.R.verify_input());md=C.Cs(C.CS_ARCH_X86,C.CS_MODE_32);md.detail=True
        instructions=list(md.disasm(pe.get_data(0x465e00-pe.OPTIONAL_HEADER.ImageBase,359),0x465e00))
        xbe=self.path.parent/"Psychonauts.xbe";tables=S.recover(instructions,pe,xbe)
        self.assertEqual(len(tables),1);row=next(iter(tables.values()));self.assertEqual(len(row["targets"]),5)
        original=pe.get_data
        def wrong_selector(rva,n,*args,**kwargs):
            if rva==row["selector"]-pe.OPTIONAL_HEADER.ImageBase:return bytes([255])*n
            return original(rva,n,*args,**kwargs)
        with mock.patch.object(pe,"get_data",side_effect=wrong_selector),self.assertRaises(ValueError):
            S.recover(instructions,pe,xbe)
        section=next(s for s in pe.sections if pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress<=row["table"]<pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress+s.SizeOfRawData)
        section.Characteristics|=0x80000000
        with self.assertRaises(ValueError):S.recover(instructions,pe,xbe)
        pe.close()
