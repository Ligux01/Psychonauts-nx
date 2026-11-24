"""ID3DXBuffer contract: bounded creation, accessors and provenance guards."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from tools.pipeline.arm64_audit import target_settings
from tools.graphics.d3dx_buffer import LIMIT, create, method
from tools.contracts.dinput_contract import Factory

ROOT = Path(__file__).resolve().parents[1]
POINTER, SIZE = 0xfd1f000c, 0xfd1f0010


class Buffer(unittest.TestCase):
    def setUp(self):
        self.registry = Factory(64)
        self.memory = bytearray(1 << 21)
        self.cursor = 64
        self.out = self.allocate(16)

    def allocate(self, n):
        a = self.cursor
        self.cursor += (n + 31) & ~31
        return a

    def read(self, a, n):
        return bytes(self.memory[a:a + n])

    def write(self, a, b):
        self.memory[a:a + len(b)] = b

    def access(self, a, n, flags):
        return 0 < a <= len(self.memory) - n

    def make(self, size=0x188):
        self.assertEqual(create(self.registry, [size, self.out], self.write, self.access, self.allocate), 0)
        return struct.unpack("<I", self.read(self.out, 4))[0]

    def call(self, obj, token):
        return method(self.registry, [obj], token, self.read, self.write, self.access)

    def test_accessors_report_storage_and_size(self):
        obj = self.make()
        pointer = self.call(obj, POINTER)
        self.assertEqual(pointer, self.registry.issued[obj]["storage"])
        self.assertTrue(self.access(pointer, 0x188, 3))
        self.assertEqual(self.call(obj, SIZE), 0x188)

    def test_release_invalidates_the_object(self):
        obj = self.make()
        self.assertEqual(self.call(obj, 0xfd1f0008), 0)
        with self.assertRaises(ValueError):
            self.call(obj, POINTER)

    def test_bad_requests_fail_closed_without_issuing(self):
        for size, out in ((0, self.out), (LIMIT + 1, self.out), (16, 0)):
            with self.subTest(size=size, out=out), self.assertRaises(ValueError):
                create(self.registry, [size, out], self.write, self.access, self.allocate)
        self.assertFalse(self.registry.issued)

    def test_unknown_method_fails_closed(self):
        with self.assertRaises(ValueError):
            self.call(self.make(), 0xfd1f0014)

    def test_c_guards_native_and_arm64(self):
        targets = ("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)
        (ROOT / "build/tmp").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as tmp:
            for target in targets:
                cc, flags, ld, runner = target_settings(target)
                for opt in ("O0", "O2"):
                    binary = Path(tmp) / (target + opt)
                    done = subprocess.run([cc, *flags, "-" + opt, "-std=c11", "-Wall", "-Wextra", "-Wno-clobbered",
                                           "-I", str(ROOT / "tests/recomp"), "-I", str(ROOT / "runtime/guest"), str(ROOT / "tests/recomp/d3dx_buffer_probe.c"),
                                           *ld, "-pthread", "-o", str(binary)], capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=30)
                    with self.subTest(target=target, opt=opt):
                        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                        self.assertIn("guards passed", done.stdout)


if __name__ == "__main__":
    unittest.main()
