"""Silent OpenAL: the device lifecycle the game needs, with fail-closed refusals."""
import struct
import unittest

from tools.contracts import guest_openal as A

OPEN, CLOSE, CREATE, DESTROY, CURRENT, EXTENSION, GENERATE, DELETE, ERROR = (A.TOKEN_BASE + 4 * i for i in range(1, 10))


class Silent(unittest.TestCase):
    def setUp(self):
        self.state = A.Silent()
        self.memory = bytearray(4096)
        self.memory[64:78] = b"DirectSound3D\0"
        self.cursor = 1024

    def allocate(self, count):
        address = self.cursor
        self.cursor += count
        return address

    def text(self, address):
        return bytes(self.memory[address:self.memory.index(0, address)])

    def read(self, address, count):
        return bytes(self.memory[address:address + count])

    def write(self, address, data):
        self.memory[address:address + len(data)] = data

    def access(self, address, count, flags):
        return 0 < address and address + count <= len(self.memory)

    def call(self, token, first=0, second=0):
        return self.state.call(token, [first, second, 0], self.text, self.read, self.write, self.access, self.allocate)

    def opened(self):
        return self.call(OPEN, 64)

    def test_export_tokens_are_stable_and_distinct(self):
        tokens = [A.token(name) for name in A.EXPORTS]
        self.assertEqual(len(set(tokens)), 10)
        self.assertEqual(A.token(b"alcOpenDevice"), 0xfdf00004)
        self.assertIsNone(A.token(b"alSourcePlay"))

    def test_full_lifecycle(self):
        device = self.opened()
        self.assertEqual(device, A.DEVICE)
        context = self.call(CREATE, device)
        self.assertEqual(context, A.CONTEXT)
        self.assertEqual(self.call(CURRENT, context), 1)
        self.assertEqual(self.call(GENERATE, 3, 256), 0)
        self.assertEqual(struct.unpack("<3I", self.read(256, 12)), (1, 2, 3))
        self.assertEqual(self.call(ERROR), 0)
        self.assertEqual(self.call(DELETE, 3, 256), 0)
        self.assertEqual(self.call(DESTROY, context), 0)
        self.assertEqual(self.call(CLOSE, device), 1)

    def test_every_device_name_the_game_tries_opens(self):
        for name, address in ((b"DirectSound\0", 128), (None, 0)):
            self.state = A.Silent()
            if name:
                self.write(address, name)
            self.assertEqual(self.call(OPEN, address), A.DEVICE)

    def test_device_queries_report_nothing(self):
        for query in (0x1004, 0x1005):
            self.assertEqual(self.call(A.TOKEN_BASE, 0, query), 0)

    def test_open_device_reports_its_name(self):
        device = self.opened()
        name = self.call(A.TOKEN_BASE, device, 0x1005)
        self.assertEqual(self.text(name), b"DirectSound3D")

    def test_name_is_allocated_once_across_reopens(self):
        device = self.opened()
        name = self.call(A.TOKEN_BASE, device, 0x1005)
        self.call(A.TOKEN_BASE + 8, device)
        self.opened()
        self.assertEqual(self.call(A.TOKEN_BASE, device, 0x1005), name)
        self.assertEqual(self.cursor, 1024 + 14)

    def test_extensions_are_absent(self):
        self.assertEqual(self.call(EXTENSION, 64), 0)

    def test_refusals(self):
        self.write(128, b"Generic Hardware\0")
        with self.assertRaises(ValueError):
            self.call(OPEN, 128)
        self.opened()
        for token, first, second in ((OPEN, 64, 0), (CREATE, 5, 0), (CREATE, A.DEVICE, 4), (CURRENT, 9, 0), (DESTROY, 9, 0),
                                     (GENERATE, 0, 256), (GENERATE, 65, 256), (GENERATE, 1, 0), (DELETE, 1, 256),
                                     (EXTENSION, 0, 0), (A.TOKEN_BASE, 0, 0x1006), (A.TOKEN_BASE, A.DEVICE, 0x1004), (A.TOKEN_BASE, 9, 0x1005), (A.TOKEN_BASE + 40, 0, 0), (A.TOKEN_BASE + 2, 0, 0)):
            with self.subTest(token=hex(token), first=first), self.assertRaises(ValueError):
                self.call(token, first, second)

    def test_closing_with_a_live_context_fails_closed(self):
        self.call(CREATE, self.opened())
        with self.assertRaises(ValueError):
            self.call(CLOSE, A.DEVICE)


if __name__ == "__main__":
    unittest.main()
