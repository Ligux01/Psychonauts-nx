"""The whole-game _CIatan2 against 500,000 results of the real msvcr90.dll, native and ARM64."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.pipeline.arm64_audit import target_settings

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = json.loads((ROOT / "manifests/windows/crt_atan2_bulk_reference.json").read_text())


class Atan2Bulk(unittest.TestCase):
    def test_reference(self):
        self.assertEqual(REFERENCE["count"], 500000)
        self.assertEqual(REFERENCE["equal_after_rounding_to_float"], 500000)
        self.assertEqual(REFERENCE["control_word"], "0x27f")

    def test_float_results_match_the_dll(self):
        targets = ("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)
        (ROOT / "build/tmp").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as tmp:
            for target in targets:
                cc, flags, ld, runner = target_settings(target)
                for opt in ("O0", "O2"):
                    binary = Path(tmp) / (target + opt)
                    done = subprocess.run([cc, *flags, "-" + opt, "-std=c11", "-Wall", "-Wextra", "-Werror", "-fno-fast-math",
                                           "-ffp-contract=off", f"-DATAN2_SEED={int(REFERENCE['seed'], 16)}u",
                                           f"-DATAN2_COUNT={REFERENCE['count']}u", f"-DATAN2_DIGEST=0x{REFERENCE['float_digest']}ull",
                                           str(ROOT / "tests/recomp/crt_atan2_bulk_probe.c"), *ld, "-lm", "-o", str(binary)],
                                          capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=600)
                    with self.subTest(target=target, opt=opt):
                        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
