"""Original DLL failure evidence and only the process support it actually needs."""
import json,os,struct,tempfile,unittest
from pathlib import Path
from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K;from tools.validation import validate_recomp as V
from tools.contracts import steam_dependency as S

class DllProcessProfiles(unittest.TestCase):
    def fixture(self):
        directory=V.ROOT/"build/test-work/steam-tests";directory.mkdir(exist_ok=True)
        temp=tempfile.TemporaryDirectory(dir=directory);self.addCleanup(temp.cleanup)
        path=Path(temp.name)/"owned.exe"
        # Owned ISA fixture: MOVAPD XMM0,XMM1; RET.
        V.write_synthetic_pe(bytes.fromhex("66 0f 28 c1 c3"),path)
        return path.read_bytes()
    def test_high_module_layout_is_opt_in_and_retains_stack_guard(self):
        import pefile
        data=bytearray(self.fixture());pe=pefile.PE(data=data)
        offset=pe.OPTIONAL_HEADER.get_field_absolute_offset("ImageBase");pe.close()
        struct.pack_into("<I",data,offset,0x3B400000)
        with self.assertRaises(ValueError):P.layout(bytes(data))
        p=P.with_heap(P.with_crt(P.with_thread(P.layout(bytes(data),allow_high_image=True))))
        self.assertEqual(p["base"],0x3B400000)
        struct.pack_into("<I",data,offset,K.STACK)
        with self.assertRaises(ValueError):P.layout(bytes(data),allow_high_image=True)
        struct.pack_into("<I",data,offset,0xFFFFF000)
        with self.assertRaises(ValueError):P.layout(bytes(data),allow_high_image=True)
    def test_sse_os_state_executes_original_instruction_without_bypassing_fault_control(self):
        from unicorn import UcError,x86_const as X
        p=P.layout(self.fixture());p["cpu_model"]=X.UC_CPU_X86_QEMU32
        regs=[0x12345678]*8;regs[4]=K.ESP
        v=(regs,0x246,0x27F,P.initialize(p,regs,bytes(K.STACK_SIZE),{}))
        raw,_=P.unicorn_process(p,v,{})
        with self.assertRaises(UcError):raw.emu_start(V.CODE,V.CODE+4)
        p["osfxsr"]=True;u,ids=P.unicorn_process(p,v,{})
        operand=0x123456789ABCDEF0FEDCBA9876543210;u.reg_write(X.UC_X86_REG_XMM1,operand)
        u.emu_start(V.CODE,V.CODE+4)
        self.assertEqual(u.reg_read(X.UC_X86_REG_XMM0),operand)
        self.assertEqual([u.reg_read(r)for r in ids],regs)
        self.assertEqual(u.reg_read(X.UC_X86_REG_EFLAGS),0x246)
        self.assertEqual(P.unicorn_snapshot(u,p,len(v[3])),v[3])
        p["osfxsr"]=1
        with self.assertRaises(ValueError):P.unicorn_process(p,v,{})

@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned game and DLL")
class OriginalSteamDll(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory=V.ROOT/"build/fixtures/phase20"
        needed=("windows-nls.json","windows-case.json","windows-encode.json")
        if not all((cls.directory/n).is_file()for n in needed):
            raise unittest.SkipTest("requires local Windows API captures; use tools/windows/capture_windows_nls.py")
        cls.observation=S.observe(cls.directory)
    def test_original_attach_and_no_client_return_restore_real_frames(self):
        r=self.observation
        self.assertTrue(r["verified_client_unavailable"])
        attach,api=r["results"]
        self.assertEqual((attach["stop"]["eax"],attach["stop"]["esp"]),(1,K.ESP+16))
        self.assertEqual((api["stop"]["eax"],api["stop"]["esp"],api["last_error"]),(0,K.ESP+4,126))
        self.assertEqual(api["seh_head"],0xFFFFFFFF)
        self.assertGreater(attach["instructions"],20000)
    def test_actual_failed_lookup_precedes_client_interfaces_or_authentication(self):
        r=self.observation;events=[e for e in r["events"]if e["stage"]=="init"]
        self.assertEqual([e["name"]for e in events],
            ["RegOpenKeyExA","GetModuleHandleA","GetModuleFileNameA","OutputDebugStringA"])
        self.assertEqual(events[0]["result"],"0x2")
        self.assertEqual(events[0]["key"].lower(),'software\\valve\\steam\\activeprocess')
        self.assertEqual(events[1]["module"],"steamclient.dll")
        self.assertEqual(events[1]["result"],"0x0")
        self.assertIn("failed",events[-1]["diagnostic"].lower())
    def test_unknown_registry_provider_stops_without_a_steam_result(self):
        r=S.observe(self.directory,registry_profile="unknown")
        self.assertFalse(r["verified_client_unavailable"])
        self.assertEqual(r["results"][0]["stop"]["eax"],1)
        self.assertEqual(r["results"][1]["stop"]["unresolved"]["name"],"RegOpenKeyExA")
        self.assertNotIn("returned",r["results"][1]["stop"])
    def test_missing_sse_os_state_remains_an_original_instruction_fault(self):
        r=S.observe(self.directory,osfxsr=False)
        self.assertFalse(r["verified_client_unavailable"])
        self.assertEqual(len(r["results"]),1)
        self.assertEqual(r["results"][0]["stop"]["pc"],"0x3b410c27")
        self.assertIn("UC_ERR_INSN_INVALID",r["results"][0]["stop"]["error"])
