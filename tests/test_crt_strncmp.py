"""strncmp against real msvcr90 results, plus fail-closed bounds."""
import json
from pathlib import Path
import unittest

from tools.contracts.crt_strncmp import LIMIT, compare

ROWS = json.loads((Path(__file__).resolve().parents[1] / "manifests/windows/crt_strncmp_windows_reference.json").read_text())["rows"]


class Strncmp(unittest.TestCase):
    def run_row(self, first, second, count):
        memory = bytearray(4096)
        memory[64:64 + len(first)] = first
        memory[1024:1024 + len(second)] = second
        return compare(64, 1024, count, lambda a, n: bytes(memory[a:a + n]),
                       lambda a, n, f: 0 < a and a + n <= len(memory))

    def test_matches_every_measured_row(self):
        self.assertGreaterEqual(len(ROWS), 20)
        for row in ROWS:
            with self.subTest(row=row):
                self.assertEqual(self.run_row(bytes.fromhex(row["first"]), bytes.fromhex(row["second"]), row["count"]),
                                 int(row["result"], 16))

    def test_unreadable_bytes_fail_closed(self):
        memory = bytearray(16)
        read = lambda a, n: bytes(memory[a:a + n])
        access = lambda a, n, f: 0 < a and a + n <= len(memory)
        memory[8:16] = b"abcdefgh"
        with self.assertRaises(ValueError):
            compare(8, 8, 32, read, access)

    def test_stops_before_unreadable_bytes_at_nul(self):
        memory = bytearray(16)
        memory[8:11] = b"ab\0"
        self.assertEqual(compare(8, 8, 1000, lambda a, n: bytes(memory[a:a + n]),
                                 lambda a, n, f: 0 < a and a + n <= len(memory)), 0)

    def test_oversized_count_fails_closed(self):
        with self.assertRaises(ValueError):
            compare(8, 8, LIMIT + 1, lambda a, n: bytes(n), lambda a, n, f: True)

    def test_zero_length_touches_nothing(self):
        self.assertEqual(compare(0, 0, 0, None, None), 0)


if __name__ == "__main__":
    unittest.main()
