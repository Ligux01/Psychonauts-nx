"""Compare the portable VC90 atoi with the real 32-bit DLL."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.pipeline.arm64_audit import ToolchainUnavailable, target_settings

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "manifests/windows/crt_atoi_windows_reference.json"


class GuestAtoi(unittest.TestCase):
    def check(self, target, optimization):
        try:
            compiler, cflags, ldflags, runner = target_settings(target)
        except ToolchainUnavailable as missing:
            self.skipTest(str(missing))
        rows = json.loads(REFERENCE.read_text())["rows"]
        self.assertGreater(len(rows), 300)
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "atoi_probe"
            subprocess.run(
                [compiler, *cflags, "-std=c11", "-" + optimization, "-Wall", "-Wextra", "-Werror",
                 "-I", str(ROOT / "runtime/crt"), str(ROOT / "runtime/crt/guest_atoi.c"),
                 str(ROOT / "tests/recomp/guest_atoi_probe.c"), *ldflags, "-o", str(binary)],
                check=True,
            )
            done = subprocess.run(
                [*runner, str(binary)], input="".join((row["input"] or "-") + "\n" for row in rows),
                text=True, capture_output=True, check=True, timeout=120,
            )
        for row, line in zip(rows, done.stdout.splitlines(), strict=True):
            value, errno_value = line.split()
            with self.subTest(text=bytes.fromhex(row["input"])[:60]):
                self.assertEqual((value, int(errno_value)), (row["value"], row["errno"]))

    def test_native_O0(self):
        self.check("native", "O0")

    def test_native_O2(self):
        self.check("native", "O2")

    def test_arm64_O0(self):
        self.check("aarch64", "O0")

    def test_arm64_O2(self):
        self.check("aarch64", "O2")


if __name__ == "__main__":
    unittest.main()
