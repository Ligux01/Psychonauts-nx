"""The whole-game _CIacos, _CIasin, _CIatan, _CIlog, _CIlog10, _CIexp and _CItan against 500,000 results each of
the real msvcr90.dll, native and ARM64."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.pipeline.arm64_audit import target_settings

ROOT = Path(__file__).resolve().parents[1]
KINDS = {"_CIacos": 0, "_CIasin": 1, "_CIatan": 2, "_CIlog": 3, "_CIlog10": 4}  # float arguments; _CIexp below


def reference(function):
    return json.loads((ROOT / ("manifests/windows/crt_%s_bulk_reference.json" % function.lstrip("_").lower())).read_text())


class UnaryBulk(unittest.TestCase):
    def test_references(self):
        for function in KINDS:
            data = reference(function)
            with self.subTest(function=function):
                self.assertEqual((data["function"], data["control_word"], data["count"]), (function, "0x27f", 500000))
                self.assertEqual(data["equal_after_rounding_to_float"], 500000)

    def test_float_results_match_the_dll(self):
        targets = ("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)
        (ROOT / "build/tmp").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as tmp:
            for function, kind in KINDS.items():
                data = reference(function)
                (Path(tmp) / "unary_generator.h").write_text(data["generator"] + "\n")
                for target in targets:
                    cc, flags, ld, runner = target_settings(target)
                    for opt in ("O0", "O2"):
                        binary = Path(tmp) / ("%s-%s-%s" % (function, target, opt))
                        done = subprocess.run([cc, *flags, "-" + opt, "-std=c11", "-Wall", "-Wextra", "-Werror", "-fno-fast-math",
                                               "-ffp-contract=off", "-Wno-parentheses", "-I", tmp, f"-DUNARY_KIND={kind}",
                                               f"-DUNARY_SEED={int(data['seed'], 16)}u", f"-DUNARY_COUNT={data['count']}u",
                                               f"-DUNARY_DIGEST=0x{data['float_digest']}ull",
                                               str(ROOT / "tests/recomp/crt_unary_bulk_probe.c"), *ld, "-lm", "-o", str(binary)],
                                              capture_output=True, text=True)
                        self.assertEqual(done.returncode, 0, done.stderr)
                        done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=600)
                        with self.subTest(function=function, target=target, opt=opt):
                            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_exp_matches_the_dll_except_the_listed_differences(self):
        self.check_listed("_CIexp", "CPP_UNARY_EXP", 1274)

    def test_tan_matches_the_dll_except_the_listed_differences(self):
        self.check_listed("_CItan", "CPP_UNARY_TAN", 709)

    def check_listed(self, function, kind, differences):
        data = reference(function)
        self.assertEqual((data["domain"], data["count"], len(data["differences"])), ("double", 500000, differences))
        targets = ("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)
        (ROOT / "build/tmp").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as tmp:
            (Path(tmp) / "exp_generator.h").write_text(data["generator"] + "\n")
            (Path(tmp) / "exp_differences.h").write_text(
                "".join("{%du,0x%sull}," % (index, bits) for index, bits in data["differences"]) + "\n")
            for target in targets:
                cc, flags, ld, runner = target_settings(target)
                for opt in ("O0", "O2"):
                    binary = Path(tmp) / ("%s-%s-%s" % (function, target, opt))
                    done = subprocess.run([cc, *flags, "-" + opt, "-std=c11", "-Wall", "-Wextra", "-Werror", "-fno-fast-math",
                                           "-ffp-contract=off", "-Wno-parentheses", "-I", tmp, f"-DEXP_KIND={kind}",
                                           f"-DEXP_SEED={int(data['seed'], 16)}u", f"-DEXP_COUNT={data['count']}u",
                                           f"-DEXP_DIGEST=0x{data['float_digest']}ull",
                                           str(ROOT / "tests/recomp/crt_exp_bulk_probe.c"), *ld, "-lm", "-o", str(binary)],
                                          capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=600)
                    with self.subTest(function=function, target=target, opt=opt):
                        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

if __name__ == "__main__":
    unittest.main()
