"""No-install ARM64 preflight and explicit non-success reporting."""
import unittest
import tempfile
from pathlib import Path
from unittest import mock
from tools.pipeline import arm64_audit as A
from tools.validation import validate_sh2_calls as C

class Arm64PreflightTests(unittest.TestCase):
    def test_missing_compiler_and_runner_do_not_start_compilation(self):
        existing=C.BUILD/"arm64-results.json"
        before=existing.read_bytes() if existing.exists() else None
        root=C.V.ROOT/"build/test-work/arm64-preflight-tests";root.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=root) as directory:
            with mock.patch.object(C,"BUILD",Path(directory)),mock.patch.object(A.shutil,"which",return_value=None),mock.patch.object(C,"build") as build:
                report=C.run_validation(0,target="aarch64")
            self.assertTrue((Path(directory)/"arm64-results.json").exists())
        self.assertEqual(existing.read_bytes() if existing.exists() else None,before)
        self.assertTrue(report["blocked"]);self.assertFalse(report["success"])
        self.assertFalse(report["compilation_attempted"]);self.assertFalse(report["execution_attempted"])
        self.assertEqual(report["totals"],{"passed":0,"failed":0,"errors":0})
        build.assert_not_called()

    def test_compiler_alone_is_not_an_execution_path(self):
        with mock.patch.object(A.shutil,"which",side_effect=lambda name:"/compiler" if name=="aarch64-linux-gnu-gcc" else None):
            with self.assertRaises(A.ToolchainUnavailable):A.target_settings("aarch64")

    def test_cross_target_has_no_x86_m64_flag_and_uses_static_linux_linking(self):
        paths={"aarch64-linux-gnu-gcc":"/compiler","qemu-aarch64":"/runner"}
        with mock.patch.object(A.shutil,"which",side_effect=paths.get):
            self.assertEqual(A.target_settings("aarch64"),("/compiler",[*A.FAST_FUNCTIONS],["-static"],["/runner"]))  # fast functions' header (tools/pipeline/fast_functions.py)
        self.assertEqual(A.binary_name("O2","aarch64"),"native-aarch64-O2")

    def test_native_target_keeps_existing_binary_names(self):
        self.assertEqual(A.binary_name("O0"),"native-O0")
        with mock.patch.object(A.shutil,"which",return_value="/gcc"):
            self.assertEqual(A.target_settings("native"),("/gcc",["-m64",*A.FAST_FUNCTIONS],[],[]))

if __name__=="__main__":unittest.main()
