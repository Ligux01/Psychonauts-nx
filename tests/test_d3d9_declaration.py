"""Vertex declarations: structural validation, COM ownership and fail-closed guards."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from tools.pipeline.arm64_audit import target_settings
from tools.graphics.d3d9_declaration import create, method
from tools.contracts.dinput_contract import Factory

ROOT = Path(__file__).resolve().parents[1]
CREATE = 0xfd180158
END = (255, 0, 17, 0, 0, 0)
GOOD = [(0, 0, 2, 0, 0, 0), (0, 12, 2, 0, 3, 0), (1, 0, 1, 0, 5, 0), END]


class Declaration(unittest.TestCase):
    def setUp(self):
        self.registry = Factory(64)
        self.memory = bytearray(1 << 20)
        self.cursor = 64
        self.device = self.registry.issue("IDirect3DDevice9", self.write, self.allocate)
        self.out = self.allocate(16)
        self.list = self.allocate(8 * 70)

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

    def create(self, rows):
        self.write(self.list, b"".join(struct.pack("<HHBBBB", *row) for row in rows))
        return create(self.registry, [self.device, self.list, self.out], CREATE, self.read, self.write,
                      self.access, self.allocate)

    def test_reached_declaration_holds_a_device_reference(self):
        self.assertEqual(self.create(GOOD), 0)
        obj = struct.unpack("<I", self.read(self.out, 4))[0]
        self.assertEqual(self.registry.issued[self.device]["references"], 2)
        self.assertEqual(self.registry.issued[obj]["elements"], self.read(self.list, 32))
        self.assertEqual(method(self.registry, [obj], 0xfd200008, self.read, self.write, self.access), 0)
        self.assertEqual(self.registry.issued[self.device]["references"], 1)

    def test_malformed_lists_fail_closed_without_issuing(self):
        cases = [
            [END], GOOD[:3] + [(255, 1, 17, 0, 0, 0)], [(16, 0, 2, 0, 0, 0), END], [(0, 0, 17, 0, 0, 0), END],
            [(0, 0, 2, 7, 0, 0), END], [(0, 0, 2, 0, 14, 0), END], [(0, 0, 2, 0, 0, 16), END],
            [(0, 0, 2, 0, 0, 0), (0, 4, 2, 0, 0, 0), END],
            [(0, 0, 2, 0, i % 14, i % 16) for i in range(65)],
        ]
        before = len(self.registry.issued)
        for rows in cases:
            with self.subTest(rows=rows[:2]), self.assertRaises(ValueError):
                self.create(rows)
        self.assertEqual(len(self.registry.issued), before)

    def test_unadmitted_methods_fail_closed(self):
        self.create(GOOD)
        obj = struct.unpack("<I", self.read(self.out, 4))[0]
        for token in (0xfd20000c, 0xfd200010):
            with self.subTest(token=hex(token)), self.assertRaises(ValueError):
                method(self.registry, [obj], token, self.read, self.write, self.access)

    def test_c_guards_native_and_arm64(self):
        targets = ("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)
        (ROOT / "build/tmp").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as tmp:
            for target in targets:
                cc, flags, ld, runner = target_settings(target)
                for opt in ("O0", "O2"):
                    binary = Path(tmp) / (target + opt)
                    done = subprocess.run([cc, *flags, "-" + opt, "-std=c11", "-Wall", "-Wextra", "-Wno-clobbered",
                                           "-I", str(ROOT / "tests/recomp"), "-I", str(ROOT / "runtime/guest"), str(ROOT / "tests/recomp/d3d9_decl_call_probe.c"),
                                           *ld, "-pthread", "-o", str(binary)], capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=30)
                    with self.subTest(target=target, opt=opt):
                        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                        self.assertIn("guards passed", done.stdout)


if __name__ == "__main__":
    unittest.main()
