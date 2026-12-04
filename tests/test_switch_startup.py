"""Unit checks for clock units and the genuine SD PE-loader diagnostic."""
import json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
from tools.validation import validate_recomp as V;from tools.switch import prepare_switch_startup as S
from tools.pipeline.arm64_audit import target_settings
class PlatformClock(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build=V.ROOT/"build/fixtures/phase20/clock-tests";cls.build.mkdir(parents=True,exist_ok=True)
        cls.targets=("native","aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else ("native",)
        cls.commands={}
        for target in cls.targets:
            compiler,flags,ldflags,runner=target_settings(target);binary=cls.build/target
            subprocess.run([compiler,"-std=c11",*flags,"-O2","-I",str(V.ROOT/"diagnostics/switch_startup"),
                str(V.ROOT/"tests/recomp/platform_clock_host.c"),str(V.ROOT/"diagnostics/switch_startup/clock.c"),
                *ldflags,"-o",str(binary)],check=True,capture_output=True)
            cls.commands[target]=[*map(str,runner),str(binary)]
    def test_distinct_units_128_bit_arithmetic_and_modulo_tsc(self):
        for target,command in self.commands.items():
            for ns in (0,1,999999999,2**32-1,2**63-1-1000000000):
                with self.subTest(target=target,ns=ns):
                    row=list(map(int,subprocess.check_output([*command,str(ns)],text=True).split()))
                    self.assertEqual(row,[0,1000000000+ns,(5000000000+ns*2400000000//1000000000)%(1<<64)])
    def test_unsupported_qpc_epoch_overflow_preserves_outputs(self):
        for command in self.commands.values():
            for ns in (2**63,2**64-1):
                row=list(map(int,subprocess.check_output([*command,str(ns)],text=True).split()))
                self.assertEqual(row,[-1,17,19])
    def test_actual_monotonic_clock_progresses_without_synthetic_increments(self):
        for command in self.commands.values():
            rows=[list(map(int,line.split()))for line in subprocess.check_output(command,text=True).splitlines()]
            self.assertEqual(len(rows),3)
            self.assertTrue(all(b[0]>a[0]for a,b in zip(rows,rows[1:])))
            for ns,q,t in rows:self.assertEqual((q,t),(1000000000+ns,(5000000000+ns*24//10)%(1<<64)))

@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires prepared owned-PE diagnostic")
class SdPeLoader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.targets=("native","aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else ("native",)
        cls.commands={}
        for target in cls.targets:
            binary=S.BUILD/("preflight-"+target)/"psychonauts_startup"
            if not binary.exists():raise RuntimeError("Run tools/switch/prepare_switch_startup.py and preflight_switch_startup.py first")
            cls.commands[target]=[*map(str,target_settings(target)[3]),str(binary)]
        cls.profile=(S.GEN/"startup_profile.h").read_text()
    def run_image(self,path,**extra):
        results=[]
        for target,command in self.commands.items():
            env=dict(os.environ,PSYCHONAUTS_STARTUP_EXE=str(path),**extra)
            env.pop("PSYCHONAUTS_STARTUP_SNAPSHOT",None);env.pop("PSYCHONAUTS_STARTUP_REGISTERS",None)
            r=subprocess.run(command,env=env,cwd=V.ROOT,capture_output=True,text=True,timeout=30)
            results.append((target,r))
        return results
    def synthetic(self):
        section_match=re.search(r"startup_sections\[\]=\{(.*?)\};",self.profile)
        sections=[tuple(map(int,re.findall(r"(\d+)u",x)))for x in re.findall(r"\{([^}]+)\}",section_match[1])]
        length=max(off+raw for va,vs,raw,off,flags in sections)
        data=bytearray(length);data[:2]=b"MZ";struct.pack_into("<I",data,0x3c,0x80)
        data[0x80:0x84]=b"PE\0\0";struct.pack_into("<HH",data,0x84,0x14c,len(sections))
        struct.pack_into("<H",data,0x94,224);opt=0x98
        struct.pack_into("<H",data,opt,0x10b)
        entry=int(re.search(r"STARTUP_PE_ENTRY_RVA 0x([0-9a-f]+)",self.profile)[1],16)
        for offset,value in ((16,entry),(28,0x400000),(32,4096),(56,0x40c000),(60,1024)):
            struct.pack_into("<I",data,opt+offset,value)
        for i,(va,vs,raw,off,flags)in enumerate(sections):
            base=opt+224+40*i;struct.pack_into("<IIII",data,base+8,vs,va,raw,off);struct.pack_into("<I",data,base+36,flags)
        return data
    def test_real_sd_loader_driver_preserves_full_original_startup_frontier(self):
        for target,r in self.run_image(S.W.R.EXE):
            with self.subTest(target=target):
                self.assertEqual(r.returncode,0,r.stdout+r.stderr)
                for text in ("PE load: PASS","TIB: PASS","C callbacks: 3/3","C++ callbacks: 1648/1648",
                    "Startup state: 2  lock: 00000000","call=00534695","CRT diagnostic: PASS"):
                    self.assertIn(text,r.stdout)
    def test_synthetic_malformed_and_wrong_identity_never_run_guest_code(self):
        base=self.synthetic();cases={"truncated":b"MZ","no-pe":bytes(300)}
        for label,offset,value,width in (("bad-nt",0x3c,0xfffffff0,4),("x64",0x84,0x8664,2),
                ("wrong-base",0x98+28,0x500000,4),("huge-headers",0x98+60,0xfffffff0,4),
                ("section-outside",0x98+224+12,0xfffff000,4)):
            data=bytearray(base);struct.pack_into("<"+("I"if width==4 else"H"),data,offset,value);cases[label]=data
        cases["wrong-sha256"]=base
        with tempfile.TemporaryDirectory(dir=self.build_dir())as work:
            for label,data in cases.items():
                path=Path(work)/(label+".exe");path.write_bytes(data)
                for target,r in self.run_image(path):
                    with self.subTest(label=label,target=target):
                        self.assertNotEqual(r.returncode,0)
                        self.assertIn("CRT diagnostic: FAIL",r.stdout)
                        self.assertIn("Last original block/function: 00000000",r.stdout)
                        self.assertIn("PE load: pending",r.stdout)
    @staticmethod
    def build_dir():
        path=V.ROOT/"build/fixtures/phase20/loader-tests";path.mkdir(parents=True,exist_ok=True);return path
    def test_real_page_permissions_and_guard_faults_remain_fatal(self):
        for probe in ("w:0x401000","r:0x1000000-4"):
            # Parse addresses explicitly; strtoul does not evaluate arithmetic.
            if probe.endswith("-4"):probe="r:0xfffffc"
            for target,r in self.run_image(S.W.R.EXE,PSYCHONAUTS_PROCESS_PROBE=probe):
                with self.subTest(target=target,probe=probe):
                    self.assertNotEqual(r.returncode,0)
                    self.assertNotIn("CRT diagnostic: PASS",r.stdout)
