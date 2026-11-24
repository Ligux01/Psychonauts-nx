"""Expanded managed vertex buffers: admitted bounds and fail-closed parameters."""
import struct
import unittest

from tools.graphics.d3d9_buffer import create, method
from tools.contracts.dinput_contract import Factory


class ManagedBuffer(unittest.TestCase):
    def setUp(self):
        self.registry = Factory(64)
        self.memory = bytearray(1048576)
        self.cursor = 64
        self.events = []
        self.device = self.registry.issue("IDirect3DDevice9", self.write, self.allocate)
        self.out = self.allocate(32)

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

    def create(self, size, usage, fvf, pool, shared=0, allow=True):
        class Host:
            def request(host, *args):
                self.events.append(args)
                return 7
        return create(self.registry, [self.device, size, usage, fvf, pool, self.out, shared], 0xfd180068,
                      self.read, self.write, self.access, self.allocate, Host(), allow_managed=allow)

    def test_reached_managed_buffer_is_admitted(self):
        self.assertEqual(self.create(24, 0, 0x100, 1), 0)
        self.assertEqual(self.events, [(21, 24, 3)])
        self.assertTrue(struct.unpack("<I", self.read(self.out, 4))[0])

    def test_well_formed_fvf_is_admitted(self):
        self.assertEqual(self.create(0x534, 0, 0x40, 1), 0)
        self.assertEqual(self.events, [(21, 0x534, 3)])

    def test_parameters_outside_the_contract_fail_closed(self):
        for row in ((24, 0, 0x777, 1), (24, 0, 0x900, 1), (24, 0, 0x1000, 1), (393217, 0, 0x100, 1), (24, 1, 0x100, 1), (24, 0, 0x100, 2)):
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.create(*row)

    def test_shared_handle_fails_closed(self):
        with self.assertRaises(ValueError):
            self.create(24, 0, 0x100, 1, shared=1)

    def create_index(self, size, usage=8, fmt=101, pool=1, allow=True):
        class Host:
            def request(host, *args):
                self.events.append(args)
                return 7
        return create(self.registry, [self.device, size, usage, fmt, pool, self.out, 0], 0xfd18006c,
                      self.read, self.write, self.access, self.allocate, Host(), allow_managed=allow)

    def test_reached_managed_index_buffer_is_admitted(self):
        self.assertEqual(self.create_index(6), 0)
        self.assertEqual(self.events, [(21, 6, 4)])

    def test_index_parameters_outside_the_contract_fail_closed(self):
        for row in ((7, 8, 101, 1), (393218, 8, 101, 1), (6, 0, 101, 1), (6, 8, 102, 1), (6, 8, 101, 2)):
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.create_index(*row)
        with self.assertRaises(ValueError):
            self.create_index(6, allow=False)

    def lock(self, obj, offset, size, flags):
        return method(self.registry, [obj, offset, size, self.out + 8, flags], 0xfd1d002c,
                      self.read, self.write, self.access, None)

    def dynamic(self, allow=True):
        self.assertEqual(self.create(96, 0x208, 0x12, 0, allow=allow), 0)
        return struct.unpack("<I", self.read(self.out, 4))[0]

    def test_partial_discard_lock_on_dynamic_buffer(self):
        obj = self.dynamic()
        self.assertEqual(self.lock(obj, 0, 48, 0x2000), 0)
        self.assertTrue(struct.unpack("<I", self.read(self.out + 8, 4))[0])
        with self.assertRaises(ValueError):
            self.lock(obj, 0, 48, 0x2000)

    def test_partial_lock_outside_the_contract_fails_closed(self):
        for row in ((0, 97, 0x2000), (4, 48, 0x2000), (0, 48, 0x1000), (0, 48, 0)):
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.lock(self.dynamic(), *row)
        with self.assertRaises(ValueError):
            self.lock(self.dynamic(allow=False), 0, 48, 0x2000)

    def test_discard_needs_a_dynamic_buffer(self):
        self.assertEqual(self.create(96, 0, 0x12, 1), 0)
        obj = struct.unpack("<I", self.read(self.out, 4))[0]
        with self.assertRaises(ValueError):
            self.lock(obj, 0, 48, 0x2000)

    def test_default_profile_keeps_the_exact_allowlist(self):
        with self.assertRaises(ValueError):
            self.create(24, 0, 0x100, 1, allow=False)
        self.assertEqual(self.create(144, 0, 0x12, 1, allow=False), 0)


if __name__ == "__main__":
    unittest.main()
