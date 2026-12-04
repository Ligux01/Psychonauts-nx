"""The real Switch engine UI must join and wait for + without console reuse."""
import subprocess,unittest
from tools.validation import validate_recomp as V
class EngineDisplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work=V.ROOT/'build/fixtures/phase23/engine-display-test';cls.work.mkdir(parents=True,exist_ok=True)
        f=V.ROOT/'tests/recomp/switch_display'
        flags=['gcc','-std=c11','-D__SWITCH__','-DSH2_APPLICATION_DIAGNOSTIC','-DENGINE_DISPLAY_TEST','-I',str(f),'-I',str(V.ROOT/'diagnostics/switch_startup'),'-I',str(V.ROOT/'references/sh2-nx/src/runtime')]
        V.command([*flags,'-Dmain=application_main','-c',V.ROOT/'diagnostics/switch_engine/main.c','-o',cls.work/'main.o'],cls.work)
        cls.binary=cls.work/'engine-display';V.command([*flags,f/'host.c',cls.work/'main.o','-o',cls.binary],cls.work)
        (cls.work/'sdmc:/switch/psychonauts-nx').mkdir(parents=True,exist_ok=True)
    def run_case(self,case):
        path=self.work/'sdmc:/switch/psychonauts-nx/engine-startup.log';path.unlink(missing_ok=True)
        result=subprocess.run([str(self.binary),str(case)],cwd=self.work,capture_output=True,text=True,timeout=5)
        stderr=self.work/'sdmc:/switch/psychonauts-nx/engine-stderr.log'
        if stderr.exists():result.stderr+=stderr.read_text()
        return result,path.read_text() if path.exists() else ''
    def test_worker_joins_then_deliberate_exit_without_reentering_console(self):
        result,log=self.run_case(0);self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('frames=0 joined=1 released=0',result.stderr)
        self.assertIn('worker-joined-log-only-completion',log);self.assertIn('deliberate-exit',log)
        self.assertNotIn('CRT diagnostic: PASS',result.stdout)
    def test_plus_before_start_and_failed_join_do_not_claim_completion(self):
        result,log=self.run_case(1);self.assertEqual(result.returncode,0);self.assertEqual(log,'')
        result,log=self.run_case(2);self.assertEqual(result.returncode,70,result.stderr);self.assertEqual(log,'')
    def test_arena_cleanup_failure_prevents_deliberate_return_and_control_is_separate(self):
        result,log=self.run_case(5);self.assertEqual(result.returncode,70,result.stderr)
        self.assertIn('worker-joined-log-only-completion',log);self.assertNotIn('deliberate-exit',log)
        result,log=self.run_case(6);self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('memory_mode=2',log);self.assertIn('guest-arena-released',log)
