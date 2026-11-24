"""ID3DXConstantTable: measured DLL behavior, parsing and fail-closed guards."""
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from tools.pipeline.arm64_audit import target_settings
from tools.graphics.d3dx_constant_table import NO_TABLE, create, method
from tools.contracts.dinput_contract import Factory

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ctab_capture", ROOT / "tools/windows/capture_d3dx_constant_table.py")
capture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)
REFERENCE = json.loads((ROOT / "manifests/windows/d3dx_constant_table_windows_reference.json").read_text())["cases"]
GET_DESC, GET_CONSTANT, RELEASE = 0xfd230014, 0xfd230020, 0xfd230008


class ConstantTable(unittest.TestCase):
    def setUp(self):
        self.registry = Factory(64)
        self.memory = bytearray(1 << 20)
        self.cursor = 64
        self.out = self.allocate(16)
        self.desc = self.allocate(16)
        self.code = self.allocate(4 * 17000)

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

    def put(self, words):
        self.write(self.code, bytes(4 * 17000))
        self.write(self.code, struct.pack("<%dI" % len(words), *words))

    def create(self):
        self.write(self.out, struct.pack("<I", 0x1234))
        return create(self.registry, [self.code, self.out], self.read, self.write, self.access, self.allocate)

    def call(self, obj, token, *args):
        return method(self.registry, [obj, *args], token, self.read, self.write, self.access)

    def made(self):
        self.put(capture.GOOD)
        self.assertEqual(self.create(), 0)
        return struct.unpack("<I", self.read(self.out, 4))[0]

    def test_matches_measured_shader_with_table(self):
        case = REFERENCE["with_table"]
        obj = self.made()
        self.assertEqual(int(case["hr"], 16), 0)
        self.assertEqual(self.call(obj, GET_DESC, self.desc), int(case["desc_hr"], 16))
        creator, version, constants = struct.unpack("<3I", self.read(self.desc, 12))
        self.assertEqual((version, constants), (int(case["version"], 16), int(case["constants"], 16)))
        self.assertEqual(self.read(creator, len(case["creator"]) + 1), case["creator"].encode() + b"\0")
        handles = [self.call(obj, GET_CONSTANT, 0, i) for i in range(4)]
        self.assertEqual([bool(h) for h in handles], case["handles"])
        self.assertEqual(len(set(handles[:2])), 2)

    def test_matches_measured_shader_without_table(self):
        case = REFERENCE["no_table"]
        self.put(capture.PLAIN)
        self.assertEqual(self.create(), int(case["hr"], 16))
        self.assertEqual(NO_TABLE, int(case["hr"], 16))
        self.assertTrue(case["table_null"])
        self.assertEqual(self.read(self.out, 4), bytes(4))
        self.assertFalse(self.registry.issued)

    def test_matches_measured_empty_table(self):
        case = REFERENCE["empty_table"]
        self.put(capture.EMPTY)
        self.assertEqual(self.create(), int(case["hr"], 16))
        obj = struct.unpack("<I", self.read(self.out, 4))[0]
        self.assertEqual(self.call(obj, GET_DESC, self.desc), int(case["desc_hr"], 16))
        creator, version, constants = struct.unpack("<3I", self.read(self.desc, 12))
        self.assertEqual((version, constants), (int(case["version"], 16), int(case["constants"], 16)))
        self.assertEqual(self.read(creator, len(case["creator"]) + 1), case["creator"].encode() + b"\0")
        self.assertEqual([bool(self.call(obj, GET_CONSTANT, 0, i)) for i in range(4)], case["handles"])

    def test_table_is_a_private_copy(self):
        obj = self.made()
        self.put([0] * len(capture.GOOD))
        self.call(obj, GET_DESC, self.desc)
        creator = struct.unpack("<I", self.read(self.desc, 4))[0]
        self.assertEqual(self.read(creator, 9), b"authored\0")

    def test_malformed_shaders_fail_closed(self):
        for words in (capture.BAD, [0xfffe0300, 0xffff], [0xfffe0200, 0x0200001f]):
            self.put(words + [0] * 20)
            with self.subTest(words=words[:2]), self.assertRaises(ValueError):
                self.create()
        self.assertFalse(self.registry.issued)

    def test_unadmitted_methods_fail_closed(self):
        obj = self.made()
        first = self.call(obj, GET_CONSTANT, 0, 0)
        with self.assertRaises(ValueError):
            self.call(obj, GET_CONSTANT, first, 0)
        for token in (0xfd230024, 0xfd23002c, 0xfd23000c):
            with self.subTest(token=hex(token)), self.assertRaises(ValueError):
                self.call(obj, token)

    def test_release_invalidates(self):
        obj = self.made()
        self.assertEqual(self.call(obj, RELEASE), 0)
        with self.assertRaises(ValueError):
            self.call(obj, GET_DESC, self.desc)

    def test_c_guards_native_and_arm64(self):
        targets = ("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)
        (ROOT / "build/tmp").mkdir(parents=True, exist_ok=True)
        fmt = lambda name, words: "static const uint32_t %s[]={%s};" % (name, ",".join("0x%xu" % x for x in words))
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as tmp:
            Path(tmp, "ctab_shaders.h").write_text("#include <stdint.h>\n" + "\n".join((fmt("good", capture.GOOD), fmt("plain", capture.PLAIN), fmt("bad_table", capture.BAD), fmt("empty", capture.EMPTY))) + "\n")
            for target in targets:
                cc, flags, ld, runner = target_settings(target)
                for opt in ("O0", "O2"):
                    binary = Path(tmp) / (target + opt)
                    done = subprocess.run([cc, *flags, "-" + opt, "-std=c11", "-Wall", "-Wextra", "-Wno-clobbered", "-I", tmp,
                                           "-I", str(ROOT / "tests/recomp"), "-I", str(ROOT / "runtime/guest"), str(ROOT / "tests/recomp/d3dx_constant_call_probe.c"),
                                           *ld, "-pthread", "-o", str(binary)], capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=30)
                    with self.subTest(target=target, opt=opt):
                        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                        self.assertIn("guards passed", done.stdout)


if __name__ == "__main__":
    unittest.main()
