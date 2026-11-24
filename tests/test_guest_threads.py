"""runtime/guest/guest_threads.h: threads take turns in a fixed order, critical sections make
a thread wait for another, and a deadlock stops the run instead of hanging it."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.pipeline.arm64_audit import ToolchainUnavailable, target_settings

ROOT = Path(__file__).resolve().parents[1]


class GuestThreads(unittest.TestCase):
    def build(self, target, optimization, folder):
        try:
            compiler, cflags, ldflags, runner = target_settings(target)
        except ToolchainUnavailable as missing:
            self.skipTest(str(missing))
        binary = Path(folder) / "probe"
        subprocess.run([compiler, *cflags, "-std=gnu11", "-" + optimization, "-pthread", "-Wall", "-Wextra", "-Werror",
                        "-Wno-unused-function", str(ROOT / "tests/recomp/guest_threads_probe.c"), *ldflags,
                        "-o", str(binary)], check=True)
        return [*runner, str(binary)]

    def check(self, target, optimization):
        with tempfile.TemporaryDirectory() as folder:
            command = self.build(target, optimization, folder)
            done = subprocess.run(command, capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertIn("guest threads passed", done.stdout)
            # The deadlock is found on the worker thread, which records the stop and exits.
            done = subprocess.run([*command, "deadlock"], capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 11, done.stdout + done.stderr)
            self.assertIn("stop 00009000", done.stdout)

    def test_native_O0(self):
        self.check("native", "O0")

    def test_native_O2(self):
        self.check("native", "O2")

    def test_arm64_O2(self):
        self.check("aarch64", "O2")


if __name__ == "__main__":
    unittest.main()
