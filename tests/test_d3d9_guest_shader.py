"""Guest shader objects: bytecode walking, COM ownership, real translator and GL."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest

from tools.graphics.d3d9_guest_shader import create, method, scan
from tools.contracts.dinput_contract import Factory

ROOT = Path(__file__).resolve().parents[1]
VS, PS = 0xfd18016c, 0xfd1801a8
GOOD = [0xfffe0200, 0x0200001f, 0x80000000, 0x900f0000, 0x02000001, 0xc00f0000, 0x90e40000, 0xffff]


class Host:
    def __init__(self):
        self.created, self.released = [], []

    def create_shader(self, data):
        self.created.append(data)
        return 40 + len(self.created)

    def release_shader(self, handle):
        self.released.append(handle)


class GuestShader(unittest.TestCase):
    def setUp(self):
        self.registry = Factory(64)
        self.memory = bytearray(1 << 20)
        self.cursor = 64
        self.host = Host()
        self.device = self.registry.issue("IDirect3DDevice9", self.write, self.allocate)
        self.out = self.allocate(16)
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
        self.write(self.code, struct.pack("<%dI" % len(words), *words))

    def create(self, token=VS):
        return create(self.registry, [self.device, self.code, self.out], token, self.read, self.write,
                      self.access, self.allocate, self.host)

    def test_created_shader_uses_exact_bytecode_and_releases_host_object(self):
        self.put(GOOD)
        self.assertEqual(self.create(), 0)
        self.assertEqual(self.host.created, [struct.pack("<8I", *GOOD)])
        obj = struct.unpack("<I", self.read(self.out, 4))[0]
        self.assertEqual(self.registry.issued[self.device]["references"], 2)
        self.assertEqual(method(self.registry, [obj], 0xfd210008, self.read, self.write, self.access), 0)
        self.assertEqual(self.host.released, [41])
        self.assertEqual(self.registry.issued[self.device]["references"], 1)

    def test_comments_are_skipped_when_finding_the_end(self):
        words = [0xfffe0200, 0x0002fffe, 0xffff, 0xffff, 0xffff]
        self.put(words)
        self.assertEqual(scan(self.code, False, self.read, self.access), struct.pack("<5I", *words))

    def test_bad_bytecode_fails_closed_without_reaching_the_host(self):
        cases = [(VS, [0xfffe0300, 0xffff]), (VS, [0xffff0200, 0xffff]), (PS, GOOD), (VS, [0xfffe0200] + [0] * 16384)]
        for token, words in cases:
            self.put(words)
            with self.subTest(words=words[:2]), self.assertRaises(ValueError):
                self.create(token)
        self.assertFalse(self.host.created)

    def test_translator_refusal_issues_no_object(self):
        def refuse(data):
            raise ValueError("translator refused")
        self.host.create_shader = refuse
        self.put(GOOD)
        before = len(self.registry.issued)
        with self.assertRaises(ValueError):
            self.create()
        self.assertEqual(len(self.registry.issued), before)
        self.assertEqual(self.registry.issued[self.device]["references"], 1)

    def get_function(self, obj, data, size_pointer):
        return method(self.registry, [obj, data, size_pointer], 0xfd210010, self.read, self.write, self.access)

    def made(self):
        self.put(GOOD)
        self.create()
        return struct.unpack("<I", self.read(self.out, 4))[0]

    def test_get_function_stays_guarded(self):
        # Test ID retained: GetDevice remains guarded now that GetFunction is admitted.
        with self.assertRaises(ValueError):
            method(self.registry, [self.made()], 0xfd21000c, self.read, self.write, self.access)

    def test_get_function_reports_size_then_copies_exact_bytes(self):
        obj = self.made()
        size_pointer = self.allocate(4)
        self.assertEqual(self.get_function(obj, 0, size_pointer), 0)
        self.assertEqual(struct.unpack("<I", self.read(size_pointer, 4))[0], 32)
        target = self.allocate(32)
        self.assertEqual(self.get_function(obj, target, size_pointer), 0)
        self.assertEqual(self.read(target, 32), struct.pack("<8I", *GOOD))

    def test_get_function_survives_the_guest_freeing_its_copy(self):
        obj = self.made()
        self.put([0] * 8)
        size_pointer, target = self.allocate(4), self.allocate(32)
        self.write(size_pointer, struct.pack("<I", 32))
        self.get_function(obj, target, size_pointer)
        self.assertEqual(self.read(target, 32), struct.pack("<8I", *GOOD))

    def test_get_function_bad_buffers_fail_closed(self):
        obj = self.made()
        size_pointer, target = self.allocate(4), self.allocate(32)
        for size in (31, 33):
            self.write(size_pointer, struct.pack("<I", size))
            with self.subTest(size=size), self.assertRaises(ValueError):
                self.get_function(obj, target, size_pointer)
        self.write(size_pointer, struct.pack("<I", 32))
        with self.assertRaises(ValueError):
            self.get_function(obj, size_pointer - 16, size_pointer)
        with self.assertRaises(ValueError):
            self.get_function(obj, target, 0)

    def test_real_translator_gl_compile_release_and_refusals(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
        done = subprocess.run([sys.executable, str(ROOT / "tests/recomp/guest_shader_probe.py")], cwd=ROOT,
                              capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        result = json.loads(done.stdout)
        self.assertEqual((result["created"], result["refused"]), (3, 1))  # vs_2_0 twice plus ps_1_1; oversize is refused before the host


if __name__ == "__main__":
    unittest.main()
