"""runtime/guest/nonlocal_jump.h: the game's longjmp unwinds native frames and restores the
registers _setjmp3 saved, and refuses every case it cannot do exactly."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.pipeline.arm64_audit import ToolchainUnavailable, target_settings

ROOT = Path(__file__).resolve().parents[1]


class NonlocalJump(unittest.TestCase):
    def run_probe(self, target, optimization):
        try:
            compiler, cflags, ldflags, runner = target_settings(target)
        except ToolchainUnavailable as missing:
            self.skipTest(str(missing))
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "probe"
            subprocess.run([compiler, *cflags, "-std=gnu11", "-" + optimization, "-Wall", "-Wextra", "-Werror",
                            "-Wno-unused-function", str(ROOT / "tests/recomp/nonlocal_jump_probe.c"), *ldflags,
                            "-o", str(binary)], check=True)
            done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("nonlocal jump passed", done.stdout)

    def test_native_O0(self):
        self.run_probe("native", "O0")

    def test_native_O2(self):
        self.run_probe("native", "O2")

    def test_arm64_O2(self):
        self.run_probe("aarch64", "O2")


if __name__ == "__main__":
    unittest.main()
