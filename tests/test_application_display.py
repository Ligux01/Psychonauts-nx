"""Compile the actual Switch application main against a delayed-exit UI model."""
import os,subprocess,unittest
from pathlib import Path
from tools.validation import validate_recomp as V
class ApplicationDisplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work=V.ROOT/"build/fixtures/phase22/display-test";cls.work.mkdir(parents=True,exist_ok=True)
        fixture=V.ROOT/"tests/recomp/switch_display"
        flags=["gcc","-std=c11","-D__SWITCH__","-DSH2_APPLICATION_DIAGNOSTIC","-I",str(fixture),"-I",str(V.ROOT/"diagnostics/switch_startup"),"-I",str(V.ROOT/"references/sh2-nx/src/runtime")]
        subprocess.run([*flags,"-Dmain=application_main","-c",str(V.ROOT/"diagnostics/switch_application/main.c"),"-o",str(cls.work/"main.o")],check=True)
        cls.binary=cls.work/"test-display"
        subprocess.run([*flags,str(fixture/"host.c"),str(cls.work/"main.o"),"-o",str(cls.binary)],check=True)
        (cls.work/"sdmc:/switch/psychonauts-nx").mkdir(parents=True,exist_ok=True)
    def run_case(self,n):
        result=subprocess.run([str(self.binary),str(n)],cwd=self.work,capture_output=True,text=True,timeout=5)
        log=self.work/"sdmc:/switch/psychonauts-nx/application-stderr.log"
        if log.exists():result.stderr+=log.read_text()
        return result
    def test_pass_waits_for_deliberate_plus_and_presents_120_idle_frames(self):
        result=self.run_case(0)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn("CRT diagnostic: PASS (status 0)",result.stdout)
        self.assertIn("frames=120 joined=1 released=1",result.stderr)
    def test_plus_before_start_does_not_start_worker_or_claim_pass(self):
        result=self.run_case(1)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertNotIn("CRT diagnostic: PASS",result.stdout)
        self.assertIn("frames=0 joined=0 released=0",result.stderr)
    def test_failed_join_release_or_console_init_cannot_report_pass(self):
        for case in (2,3,4):
            with self.subTest(case=case):
                result=self.run_case(case)
                self.assertEqual(result.returncode,70,result.stderr)
                self.assertNotIn("CRT diagnostic: PASS",result.stdout)
