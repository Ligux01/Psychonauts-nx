"""Only the perspective projection reached by original camera initialization."""
import json
import os
from pathlib import Path
import subprocess
import time
import unittest
from tools.graphics import d3dx_projection as P
from tools.pipeline.arm64_audit import target_settings

ROOT = Path(__file__).resolve().parents[1]


class ReachedProjection(unittest.TestCase):
    def test_reference_and_input_guards(self):
        self.assertEqual(P.reference(P.INPUT, 0x27f), P.OUTPUT)
        self.assertEqual(P.OUTPUT[11], 0xbf800000)
        for index in range(4):
            words = list(P.INPUT)
            words[index] ^= 1
            with self.subTest(index=index), self.assertRaises(ValueError):
                P.reference(words, 0x27f)
        with self.assertRaises(ValueError):
            P.reference(P.INPUT, 0x37f)

    def test_profile_requires_expanded_startup(self):
        from tools.pipeline.automatic_startup import prepare
        for enabled, expanded in ((True, False), ("yes", True)):
            with self.subTest(enabled=enabled, expanded=expanded), self.assertRaisesRegex(ValueError, "D3DX projection"):
                prepare(d3dx_projection_services=enabled, expanded_startup=expanded)

    def test_native_arm64_result_bits_environment_and_negative_inputs(self):
        out = ROOT / "build/fixtures/phase53/projection-contracts"
        out.mkdir(parents=True, exist_ok=True)
        start = time.monotonic()
        records = []
        for target in (("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)):
            cc, flags, ld, runner = target_settings(target)
            for opt in ("O0", "O2"):
                binary = out / (target + "-" + opt + "-test")
                command = [cc, *flags, "-" + opt, "-std=c11", "-fno-fast-math",
                           "-ffp-contract=off", "-I", str(ROOT / "tests/recomp"), "-I", str(ROOT / "runtime/guest"),
                           str(ROOT / "tests/recomp/d3dx_projection_probe.c"),
                           *ld, "-lm", "-o", str(binary)]
                result = subprocess.run(command, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                result = subprocess.run([*runner, str(binary)], capture_output=True,
                                        text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                records.append(dict(target=target, opt=opt, command=command))
        (out / "test-result.json").write_text(json.dumps(dict(seconds=time.monotonic() - start,
                                                            cases=records), indent=2) + "\n")
