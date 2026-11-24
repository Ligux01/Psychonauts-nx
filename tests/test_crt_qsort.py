"""VC90 qsort (runtime/guest/crt_qsort_fixture.h) against the real msvcr90.dll: the order of every
comparator call and the final arrays, native and ARM64."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.pipeline.arm64_audit import target_settings

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = json.loads((ROOT / "manifests/windows/crt_qsort_reference.json").read_text())


class Qsort(unittest.TestCase):
    def test_matches_the_dll(self):
        digest = (int(REFERENCE["digest"][0], 16) << 32) | int(REFERENCE["digest"][1], 16)
        targets = ("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)
        (ROOT / "build/tmp").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as tmp:
            for target in targets:
                cc, flags, ld, runner = target_settings(target)
                for opt in ("O0", "O2"):
                    binary = Path(tmp) / (target + opt)
                    done = subprocess.run([cc, *flags, "-" + opt, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                           f"-DQSORT_SEED={int(REFERENCE['seed'], 16)}u", f"-DQSORT_ARRAYS={REFERENCE['arrays']}u",
                                           f"-DQSORT_DIGEST={digest}ull", f"-DQSORT_CALLS={REFERENCE['comparator_calls']}u",
                                           str(ROOT / "tests/recomp/crt_qsort_probe.c"), *ld, "-o", str(binary)],
                                          capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=600)
                    with self.subTest(target=target, opt=opt):
                        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
