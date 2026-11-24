"""Reached VC90 _CIatan2: captured bits, x87 convention and fail-closed domain."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.contracts import crt_atan2_contract as C
from tools.pipeline.arm64_audit import target_settings
from tools.contracts.crt_trig_contract import extended

ROOT = Path(__file__).resolve().parents[1]


class ReachedAtan2(unittest.TestCase):
    def test_every_capture_is_admitted_with_exact_bits(self):
        self.assertTrue(C.ROWS)
        for row in C.ROWS:
            y, x = (extended(C.double_bits(int(row[k], 16))) for k in "yx")
            self.assertEqual(C.reference(y, x, 0x27f), C.result(row))
            C.result_double_bits(row)

    def test_unadmitted_control_and_inputs_fail_closed(self):
        row = C.ROWS[0]
        y, x = (extended(C.double_bits(int(row[k], 16))) for k in "yx")
        with self.assertRaises(ValueError):
            C.reference(y, x, 0x37f)
        with self.assertRaises(ValueError):
            C.reference((y[0] ^ (1 << 11), y[1]), x, 0x27f)

    def test_native_and_arm64_match_windows_bits(self):
        targets = ("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)
        expected = ",".join("0x%016xull" % C.result_double_bits(row) for row in C.ROWS)
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as tmp:
            config = Path(tmp) / "config.h"
            config.write_text(C.config() + "\n#define CPP_ATAN2_EXPECTED " + expected + "\n")
            for target in targets:
                cc, flags, ld, runner = target_settings(target)
                for opt in ("O0", "O2"):
                    binary = Path(tmp) / (target + opt)
                    done = subprocess.run([cc, *flags, "-" + opt, "-std=c11", "-include", str(config),
                                           "-I", str(ROOT / "tests/recomp"), "-I", str(ROOT / "runtime/guest"),
                                           str(ROOT / "tests/recomp/crt_atan2_probe.c"),
                                           *ld, "-lm", "-o", str(binary)], capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=30)
                    with self.subTest(target=target, opt=opt):
                        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
