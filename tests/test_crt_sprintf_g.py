"""VC90 sprintf "%.16g" and "%f" against 300,000 results each of the real msvcr90.dll, native and ARM64."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.pipeline.arm64_audit import target_settings

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = json.loads((ROOT / "manifests/windows/crt_sprintf_g_reference.json").read_text())
REFERENCE_F = json.loads((ROOT / "manifests/windows/crt_sprintf_f_reference.json").read_text())


class SprintfG(unittest.TestCase):
    def test_reference(self):
        self.assertEqual((REFERENCE["format"], REFERENCE["control_word"], REFERENCE["count"]), ("%.16g", "0x27f", 300000))

    def test_text_matches_the_dll(self):
        targets = ("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)
        (ROOT / "build/tmp").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as tmp:
            for target in targets:
                cc, flags, ld, runner = target_settings(target)
                for opt in ("O0", "O2"):
                    binary = Path(tmp) / (target + opt)
                    done = subprocess.run([cc, *flags, "-" + opt, "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                                           "-fno-fast-math", "-ffp-contract=off", f"-DSPRINTF_SEED={int(REFERENCE['seed'], 16)}u",
                                           f"-DSPRINTF_COUNT={REFERENCE['count']}u", f"-DSPRINTF_DIGEST=0x{REFERENCE['text_digest']}ull",
                                           str(ROOT / "tests/recomp/crt_sprintf_g_probe.c"), *ld, "-lm", "-o", str(binary)],
                                          capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=600)
                    with self.subTest(target=target, opt=opt):
                        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


class SprintfF(unittest.TestCase):
    def test_reference(self):
        self.assertEqual((REFERENCE_F["format"], REFERENCE_F["control_word"], REFERENCE_F["count"]), ("%f", "0x27f", 300000))
        domain = REFERENCE_F["domain_below_1e10"]
        self.assertEqual(domain["count"], domain["equal_to_runtime_form"])

    def test_text_matches_the_dll_below_1e10(self):
        domain = REFERENCE_F["domain_below_1e10"]
        targets = ("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)
        (ROOT / "build/tmp").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as tmp:
            for target in targets:
                cc, flags, ld, runner = target_settings(target)
                for opt in ("O0", "O2"):
                    binary = Path(tmp) / (target + opt)
                    done = subprocess.run([cc, *flags, "-" + opt, "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                                           "-fno-fast-math", "-ffp-contract=off", f"-DSPRINTF_SEED={int(REFERENCE_F['seed'], 16)}u",
                                           f"-DSPRINTF_COUNT={REFERENCE_F['count']}u", f"-DSPRINTF_DIGEST=0x{domain['text_digest']}ull",
                                           f"-DSPRINTF_IN_DOMAIN={domain['count']}u",
                                           str(ROOT / "tests/recomp/crt_sprintf_f_probe.c"), *ld, "-lm", "-o", str(binary)],
                                          capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=600)
                    with self.subTest(target=target, opt=opt):
                        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
