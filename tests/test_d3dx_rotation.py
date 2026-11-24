"""D3DXMatrixRotationQuaternion against a real-DLL digest, native and ARM64."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.graphics import d3dx_rotation as R
from tools.pipeline.arm64_audit import target_settings

ROOT = Path(__file__).resolve().parents[1]
RANDOM = R.REFERENCE["random_differential"]
DIGEST = (int(RANDOM["digest"][0], 16) << 32) | int(RANDOM["digest"][1], 16)


class RotationQuaternion(unittest.TestCase):
    def test_python_reference_matches_real_dll_digest(self):
        self.assertTrue(RANDOM["control_stable"])
        self.assertEqual(R.digest(int(RANDOM["seed"], 16), RANDOM["count"]), DIGEST)

    def test_identity(self):
        one = 0x3f800000
        self.assertEqual(R.reference([0, 0, 0, one], 0x27f),
                         (one, 0, 0, 0, 0, one, 0, 0, 0, 0, one, 0, 0, 0, 0, one))

    def test_fail_closed_domain(self):
        with self.assertRaises(ValueError):
            R.reference([0, 0, 0, 0x3f800000], 0x37f)
        for bad in (0x7f800000, 0xff800000, 0x7fc00000):
            with self.assertRaises(ValueError):
                R.reference([bad, 0, 0, 0], 0x27f)
        with self.assertRaises(ValueError):
            R.reference([0x7f7fffff, 0, 0, 0], 0x27f)

    def test_c_service_replays_digest_native_and_arm64(self):
        targets = ("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)
        (ROOT / "build/tmp").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as tmp:
            for target in targets:
                cc, flags, ld, runner = target_settings(target)
                for opt in ("O0", "O2"):
                    binary = Path(tmp) / (target + opt)
                    done = subprocess.run([cc, *flags, "-" + opt, "-std=c11", "-fno-fast-math",
                                           "-ffp-contract=off", "-I", str(ROOT / "tests/recomp"), "-I", str(ROOT / "runtime/guest"),
                                           f"-DROTATION_SEED={int(RANDOM['seed'], 16)}u",
                                           f"-DROTATION_COUNT={RANDOM['count']}u",
                                           f"-DROTATION_DIGEST={DIGEST}ull",
                                           str(ROOT / "tests/recomp/d3dx_rotation_probe.c"),
                                           *ld, "-lm", "-o", str(binary)],
                                          capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=60)
                    with self.subTest(target=target, opt=opt):
                        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
