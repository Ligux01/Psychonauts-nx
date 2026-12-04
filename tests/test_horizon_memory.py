"""Existing SH2 arena adaptation: modeled SVC order and fail-closed audits."""
import os,subprocess,unittest
from pathlib import Path
from tools.pipeline import sh2_memory_adapter as A;from tools.validation import validate_recomp as V
from tools.pipeline.arm64_audit import target_settings
class Sh2MemoryPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work=V.ROOT/"build/test-work/horizon-memory/unit";cls.work.mkdir(parents=True,exist_ok=True)
        source=(A.S.SH2/"src/runtime/host.c").read_text();adapted=A.adapt(source)
        start=adapted.index("#define WINDOW");end=adapted.index("/* libnx calls this",start)
        (cls.work/"sh2_arena_test.inc").write_text(adapted[start:end])
        platform=(V.ROOT/"diagnostics/switch_startup/platform.c").read_text()
        start=platform.index("static void protect(");end=platform.index("static int region_contains",start)
        (cls.work/"horizon_audit_test.inc").write_text(platform[start:end])
        cls.commands={}
        targets=("native","aarch64")if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1"else("native",)
        for target in targets:
            cc,flags,ldflags,runner=target_settings(target);binary=cls.work/target
            command=[cc,"-std=c11",*flags,"-O2","-fwrapv","-I",str(cls.work),"-I",str(V.ROOT/"diagnostics/switch_startup"),
                str(V.ROOT/"tests/recomp/sh2_memory_host.c"),*ldflags,"-o",str(binary)]
            result=subprocess.run(command,capture_output=True,text=True)
            (cls.work/("compile-"+target+".log")).write_text(result.stdout+result.stderr)
            if result.returncode:raise RuntimeError("Memory policy unit compile failed; see private log")
            cls.commands[target]=[*map(str,runner),str(binary)]
    def execute(self,requested=1,legacy=0,failure=0,corrupt=0):
        return [subprocess.check_output([*command,str(requested),str(legacy),str(failure),str(corrupt)],text=True).strip()
                for command in self.commands.values()]
    def test_readonly_uses_sh2_code_mapping_at_final_address_without_rw_alias(self):
        for text in self.execute():self.assertEqual(text,"fatal=0 code_reserve=1 events=a,77,73")
    def test_writable_preserves_exact_sh2_shadow_and_process_alias_sequence(self):
        for text in self.execute(requested=3):self.assertEqual(text,"fatal=0 code_reserve=1 events=a,77,73,74")
    def test_legacy_alias_cannot_pass_readonly_audit(self):
        for text in self.execute(legacy=1):self.assertEqual(text,"fatal=90 code_reserve=0 events=a,77,73,74")
    def test_readonly_audit_rejects_rw_process_alias_even_after_successful_calls(self):
        for text in self.execute(corrupt=1):self.assertEqual(text,"fatal=90 code_reserve=1 events=a,77,73")
    def test_each_failed_mapping_or_permission_operation_stops_without_fallback(self):
        for requested in(1,3):
            for operation in((0x77,0x73)if requested==1 else(0x77,0x73,0x74)):
                expected={0x77:"a,77",0x73:"a,77,73",0x74:"a,77,73,74"}[operation]
                for text in self.execute(requested=requested,failure=operation):
                    self.assertEqual(text,"fatal=90 code_reserve=1 events="+expected)
    def test_unmodified_linux_backend_and_fail_closed_source_adaptation(self):
        source=(A.S.SH2/"src/runtime/host.c").read_text();adapted=A.adapt(source)
        marker="#else\n/* ======================================================================== Linux */"
        self.assertEqual(source.split(marker)[1],adapted.split(marker)[1])
        with self.assertRaises(ValueError):A.adapt(source.replace("Perm_Rw);","Perm_R);"))
