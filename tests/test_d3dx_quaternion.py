"""D3DXQuaternionRotationMatrix against a real-DLL digest, native and ARM64."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.pipeline.arm64_audit import target_settings

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = json.loads((ROOT / "manifests/windows/d3dx_quaternion_windows_reference.json").read_text())
RANDOM = REFERENCE["random_differential"]
DIGEST = (int(RANDOM["digest"][0], 16) << 32) | int(RANDOM["digest"][1], 16)


class QuaternionRotationMatrix(unittest.TestCase):
    def test_reference(self):
        self.assertTrue(RANDOM["control_stable"])
        self.assertEqual(RANDOM["count"], 65536)
        self.assertIn("0x200881", REFERENCE["selected_routine"])

    def test_c_service_replays_digest_native_and_arm64(self):
        targets = ("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)
        (ROOT / "build/tmp").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as tmp:
            for target in targets:
                cc, flags, ld, runner = target_settings(target)
                for opt in ("O0", "O2"):
                    binary = Path(tmp) / (target + opt)
                    done = subprocess.run([cc, *flags, "-" + opt, "-std=c11", "-Wall", "-Wextra", "-Werror", "-fno-fast-math",
                                           "-ffp-contract=off", f"-DQUATERNION_SEED={int(RANDOM['seed'], 16)}u",
                                           f"-DQUATERNION_COUNT={RANDOM['count']}u", f"-DQUATERNION_DIGEST={DIGEST}ull",
                                           str(ROOT / "tests/recomp/d3dx_quaternion_probe.c"), *ld, "-lm", "-o", str(binary)],
                                          capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=120)
                    with self.subTest(target=target, opt=opt):
                        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
