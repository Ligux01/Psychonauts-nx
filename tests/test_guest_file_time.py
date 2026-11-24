"""GetFileTime conversion: exact Windows FILETIME ticks from host timestamps."""
import unittest

from tools.contracts.guest_file_time import EPOCH_DELTA, filetime


class FileTime(unittest.TestCase):
    def test_unix_epoch(self):
        self.assertEqual(filetime(0), (EPOCH_DELTA & 0xffffffff, EPOCH_DELTA >> 32))

    def test_sub_tick_nanoseconds_truncate(self):
        self.assertEqual(filetime(199), filetime(100))
        self.assertNotEqual(filetime(200), filetime(100))

    def test_words_recombine(self):
        low, high = filetime(1_700_000_000_123_456_789)
        self.assertEqual(high << 32 | low, 1_700_000_000_123_456_789 // 100 + EPOCH_DELTA)
        self.assertLess(low, 1 << 32)

    def test_pre_epoch_fails_closed(self):
        with self.assertRaises(ValueError):
            filetime(-1)


if __name__ == "__main__":
    unittest.main()
